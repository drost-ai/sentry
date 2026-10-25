package localctl

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// composeArtifacts digests everything a Compose start executes: the
// manifest (services, privileges, mounts, ports), the Dockerfile and the
// build context the Dockerfile copies from. A reviewed plan binds these, so
// changing any of them changes the plan digest, and start refuses to run
// inputs that differ from the applied plan. Inputs the plan cannot bind are
// refused, at plan and again at start, rather than left unbound.
func composeArtifacts(p *Profile) (map[string]string, error) {
	manifest := composeFile(p)
	m, err := fileDigest(manifest)
	if err != nil {
		return nil, fmt.Errorf("compose manifest: %w", err)
	}
	ctxRel, dockerfileRel, err := composeBuild(manifest)
	if err != nil {
		return nil, err
	}
	ctxDir := filepath.Join(filepath.Dir(manifest), ctxRel)
	dockerfile := filepath.Join(ctxDir, dockerfileRel)
	d, err := fileDigest(dockerfile)
	if err != nil {
		return nil, fmt.Errorf("compose Dockerfile: %w", err)
	}
	// BuildKit reads <Dockerfile>.dockerignore, next to the Dockerfile,
	// instead of the context's .dockerignore when it exists; the legacy
	// builder does not. The effective context would depend on the builder,
	// so the plan binds only the context's allowlist and refuses the
	// override.
	if _, err := os.Lstat(dockerfile + ".dockerignore"); err == nil {
		return nil, fmt.Errorf("%s overrides the build context's .dockerignore; the plan binds only the context's allowlist .dockerignore, so this override is not supported", filepath.Base(dockerfile)+".dockerignore")
	} else if !errors.Is(err, fs.ErrNotExist) {
		return nil, fmt.Errorf("compose Dockerfile ignore file: %w", err)
	}
	tree, err := contextDigest(ctxDir)
	if err != nil {
		return nil, err
	}
	return map[string]string{
		"compose-manifest": m,
		"dockerfile":       d,
		"build-context":    tree,
	}, nil
}

// unboundManifestKeys make Compose or the builder read inputs beyond the
// manifest, the Dockerfile and its context (other files, inline or extra
// build contexts, host secrets and agents). The manifest scanner does not
// interpret them, so a manifest that uses one is refused.
var unboundManifestKeys = []string{"dockerfile_inline", "additional_contexts", "include", "extends", "env_file", "secrets", "configs", "ssh"}

// composeBuild reads build.context and build.dockerfile from the manifest.
// Every service must build from the same declared context and Dockerfile;
// anything else is not bindable and is refused. This is a line scanner for
// the shipped manifest's shape, not a Compose interpreter: the manifest's
// bytes are bound whole, and keys that pull in other inputs are refused.
func composeBuild(manifest string) (context, dockerfile string, err error) {
	f, err := os.Open(manifest)
	if err != nil {
		return "", "", err
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := strings.TrimPrefix(strings.TrimSpace(sc.Text()), "- ")
		if strings.HasPrefix(line, "#") {
			continue
		}
		for _, key := range unboundManifestKeys {
			if strings.HasPrefix(line, key+":") {
				return "", "", fmt.Errorf("compose manifest uses %s, which reads inputs the plan cannot bind; it is not supported", key)
			}
		}
		for key, dst := range map[string]*string{"context:": &context, "dockerfile:": &dockerfile} {
			if v, ok := strings.CutPrefix(line, key); ok {
				v = strings.Trim(strings.TrimSpace(v), `"'`)
				if *dst != "" && *dst != v {
					return "", "", fmt.Errorf("compose manifest declares more than one build %s; the plan cannot bind it", strings.TrimSuffix(key, ":"))
				}
				*dst = v
			}
		}
	}
	if err := sc.Err(); err != nil {
		return "", "", err
	}
	if context == "" || dockerfile == "" {
		return "", "", errors.New("compose manifest must declare build.context and build.dockerfile so the plan can bind the build inputs")
	}
	return context, dockerfile, nil
}

// contextDigest digests the files a build can read from the context. The
// context's .dockerignore must be an allowlist ("*" followed by "!path"
// entries), which is what Sentry ships; the digest covers the .dockerignore
// and every allowed file's path, mode and content.
func contextDigest(dir string) (string, error) {
	data, err := os.ReadFile(filepath.Join(dir, ".dockerignore"))
	if err != nil {
		return "", fmt.Errorf("build context %s needs an allowlist .dockerignore: %w", dir, err)
	}
	var allowed []string
	denyAll := false
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		switch {
		case line == "" || strings.HasPrefix(line, "#"):
		case line == "*":
			denyAll = true
		case strings.HasPrefix(line, "!") && denyAll:
			allowed = append(allowed, filepath.Clean(strings.TrimPrefix(line, "!")))
		default:
			return "", fmt.Errorf("build context .dockerignore entry %q is not an allowlist entry; the plan cannot bind the build inputs", line)
		}
	}
	if !denyAll || len(allowed) == 0 {
		return "", errors.New("build context .dockerignore must start with * and allow specific paths")
	}
	h := sha256.New()
	fmt.Fprintf(h, ".dockerignore\x00%x\x00", sha256.Sum256(data))
	var files []string
	for _, a := range allowed {
		root := filepath.Join(dir, a)
		if err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if d.Type()&fs.ModeSymlink != 0 {
				return fmt.Errorf("build context contains a symlink (%s); the plan cannot bind it", path)
			}
			if !d.IsDir() {
				files = append(files, path)
			}
			return nil
		}); err != nil {
			return "", fmt.Errorf("build context: %w", err)
		}
	}
	sort.Strings(files)
	for _, path := range files {
		info, err := os.Stat(path)
		if err != nil {
			return "", err
		}
		sum, err := fileDigest(path)
		if err != nil {
			return "", err
		}
		rel, _ := filepath.Rel(dir, path)
		fmt.Fprintf(h, "%s\x00%o\x00%s\x00", filepath.ToSlash(rel), info.Mode().Perm(), sum)
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// ErrArtifactDrift means an executable input changed after the plan that
// recorded it was applied.
var ErrArtifactDrift = errors.New("artifact drift")

// checkArtifacts compares the current executable inputs with those recorded
// when the reviewed plan was applied.
func checkArtifacts(owned *Owned, plan *Plan) error {
	var drift []string
	compare := func(want, got map[string]string) {
		for name, digest := range want {
			if got[name] != digest {
				drift = append(drift, name)
			}
		}
		for name := range got {
			if _, ok := want[name]; !ok {
				drift = append(drift, name)
			}
		}
	}
	compare(owned.Binaries, plan.Binaries)
	compare(owned.Artifacts, plan.Artifacts)
	if len(drift) == 0 {
		return nil
	}
	sort.Strings(drift)
	return fmt.Errorf("%w: %s changed since the reviewed plan was applied; nothing was started. Run drostctl local plan, review it, and apply it", ErrArtifactDrift, strings.Join(drift, ", "))
}
