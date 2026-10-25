package localctl

import (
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
// generated manifest (services, privileges, mounts, ports; see compose.go),
// the Dockerfile and the build context the Dockerfile copies from. A
// reviewed plan binds these, so changing any of them changes the plan
// digest, and start refuses to run inputs that differ from the applied
// plan. Inputs the plan cannot bind are refused, at plan and again at
// start, rather than left unbound.
func composeArtifacts(p *Profile) (map[string]string, error) {
	sum := sha256.Sum256(renderComposeManifest(p))
	dockerfile := composeDockerfile(p)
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
	tree, err := contextDigest(composeContext(p))
	if err != nil {
		return nil, err
	}
	return map[string]string{
		"compose-manifest": hex.EncodeToString(sum[:]),
		"dockerfile":       d,
		"build-context":    tree,
	}, nil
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
