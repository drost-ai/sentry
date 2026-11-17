package deps

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

// Acquisition modes of an installation.
const (
	// ModeUpstream pulls a missing component from its origin by digest.
	ModeUpstream = "upstream"
	// ModeOffline never contacts a registry: a missing component is
	// loaded from the customer's cache directory or the operation stops.
	ModeOffline = "offline"
)

// Docker runs the docker CLI; tests replace it.
var Docker = func(ctx context.Context, out io.Writer, args ...string) ([]byte, error) {
	cmd := exec.CommandContext(ctx, "docker", args...)
	var stdout bytes.Buffer
	cmd.Stdout = &stdout
	if out != nil {
		cmd.Stderr = out
	}
	err := cmd.Run()
	return stdout.Bytes(), err
}

// ImageID returns the configuration digest of an image the engine holds
// under ref ("" when it holds none).
func ImageID(ctx context.Context, ref string) string {
	out, err := Docker(ctx, nil, "image", "inspect", "--format", "{{.Id}}", ref)
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(out))
}

// pinned reports whether an engine image ID is the pinned platform image:
// its configuration digest, which the classic image store uses as the image
// ID, or its platform manifest digest, which Docker's containerd image store
// uses (preview contract 2026-11-16.1); release.CheckImage accepts the same
// two for released images.
func pinned(id string, p Platform) bool {
	return id != "" && (id == p.ConfigDigest || id == p.ManifestDigest)
}

// Held reports whether the engine holds the pinned image of a component
// for a platform, under its local tag, its configuration digest (classic
// store) or its pull reference (containerd store).
func Held(ctx context.Context, c Component, p Platform) bool {
	for _, ref := range []string{c.LocalReference(p), p.ConfigDigest, c.PullReference(p)} {
		if pinned(ImageID(ctx, ref), p) {
			return true
		}
	}
	return false
}

// Ensure makes the pinned image of a component available to the engine
// under its local reference and returns what it did. An image the engine
// already holds is used only when its configuration digest is the pinned
// one. A missing image is pulled by digest (upstream) or loaded from the
// cache (offline); anything else stops with what to do.
func Ensure(ctx context.Context, c Component, p Platform, mode, cacheDir string, out io.Writer) (string, error) {
	local := c.LocalReference(p)
	if pinned(ImageID(ctx, local), p) {
		return local + " present (configuration " + short(p.ConfigDigest) + ")", nil
	}
	// Held untagged: by its configuration digest (classic store) or by the
	// pull reference's manifest digest (containerd store).
	for _, ref := range []string{p.ConfigDigest, c.PullReference(p)} {
		if pinned(ImageID(ctx, ref), p) {
			if _, err := Docker(ctx, out, "tag", ref, local); err != nil {
				return "", fmt.Errorf("tag %s: %w", local, err)
			}
			return local + " present in the engine (configuration " + short(p.ConfigDigest) + "), tagged", nil
		}
	}
	switch mode {
	case ModeOffline:
		if cacheDir == "" {
			return "", fmt.Errorf("dependency %s for linux/%s (configuration %s) is not in the Docker engine and acquisition is offline: run drostctl deps fetch -out DIR on a connected host, carry DIR here, then drostctl deps load -cache DIR (or set dependencies.cache_dir)", c.Name, p.Arch, p.ConfigDigest)
		}
		if err := LoadCached(ctx, c, p, cacheDir, out); err != nil {
			return "", err
		}
		return local + " loaded from the cache " + cacheDir + " and verified", nil
	case ModeUpstream, "":
		if err := Pull(ctx, c, p, out); err != nil {
			return "", err
		}
		return local + " pulled from " + c.PullReference(p) + " and verified", nil
	}
	return "", fmt.Errorf("dependencies.acquisition must be %s or %s", ModeUpstream, ModeOffline)
}

// Pull fetches the platform image by its manifest digest, verifies the
// configuration digest and tags it with the local reference. An
// unavailable pin is an error; nothing else is tried.
func Pull(ctx context.Context, c Component, p Platform, out io.Writer) error {
	ref := c.PullReference(p)
	if _, err := Docker(ctx, out, "pull", "--platform", p.OS+"/"+p.Arch, ref); err != nil {
		return fmt.Errorf("pinned dependency %s (%s) could not be pulled: %w; no other tag or version is substituted", c.Name, ref, err)
	}
	if got := ImageID(ctx, ref); !pinned(got, p) {
		return fmt.Errorf("pulled %s is image %s, neither the pinned configuration %s nor the pinned manifest %s; refusing it", ref, got, p.ConfigDigest, p.ManifestDigest)
	}
	if _, err := Docker(ctx, out, "tag", ref, c.LocalReference(p)); err != nil {
		return fmt.Errorf("tag %s: %w", c.LocalReference(p), err)
	}
	return nil
}

// CacheFormat identifies a customer dependency cache index.
const CacheFormat = "drost.sentry.dependency-cache.v1"

// CacheIndexFile is the index file of a cache directory.
const CacheIndexFile = "dependency-cache.json"

// CacheIndex lists the archives of a customer cache. It is a convenience,
// not a trust root: every archive is verified against the dependency
// manifest itself.
type CacheIndex struct {
	Format    string       `json:"format"`
	CreatedAt time.Time    `json:"created_at"`
	Entries   []CacheEntry `json:"entries"`
}

// CacheEntry is one archived platform image.
type CacheEntry struct {
	Component      string `json:"component"`
	Arch           string `json:"arch"`
	File           string `json:"file"`
	SHA256         string `json:"sha256"`
	Size           int64  `json:"size"`
	ConfigDigest   string `json:"config_digest"`
	ManifestDigest string `json:"manifest_digest"`
	PulledFrom     string `json:"pulled_from"`
}

// DecodeCacheIndex reads a cache index strictly.
func DecodeCacheIndex(data []byte) (*CacheIndex, error) {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	var idx CacheIndex
	if err := dec.Decode(&idx); err != nil {
		return nil, fmt.Errorf("dependency cache index: %w", err)
	}
	if dec.More() || idx.Format != CacheFormat {
		return nil, fmt.Errorf("dependency cache index must be one %s document", CacheFormat)
	}
	for _, e := range idx.Entries {
		if !namePattern.MatchString(e.Component) || (e.Arch != "amd64" && e.Arch != "arm64") || e.File == "" || filepath.Base(e.File) != e.File || strings.HasPrefix(e.File, ".") {
			return nil, fmt.Errorf("dependency cache entry %q/%q/%q is malformed", e.Component, e.Arch, e.File)
		}
	}
	return &idx, nil
}

// Fetch pulls each pinned platform image (by digest) and archives it into
// dir with docker save, verifying each archive before recording it in the
// index. Existing entries for other components or architectures are kept.
func Fetch(ctx context.Context, m *Manifest, names, arches []string, dir string, out io.Writer) (*CacheIndex, error) {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return nil, err
	}
	idx := &CacheIndex{Format: CacheFormat}
	if data, err := os.ReadFile(filepath.Join(dir, CacheIndexFile)); err == nil {
		if idx, err = DecodeCacheIndex(data); err != nil {
			return nil, err
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	for _, name := range names {
		for _, arch := range arches {
			c, p, err := m.Find(name, arch)
			if err != nil {
				return nil, err
			}
			if err := Pull(ctx, c, p, out); err != nil {
				return nil, err
			}
			file := c.Name + "_" + arch + "_" + strings.TrimPrefix(p.ConfigDigest, "sha256:")[:12] + ".tar"
			tmp := filepath.Join(dir, "."+file+".partial")
			if _, err := Docker(ctx, out, "save", "-o", tmp, c.LocalReference(p)); err != nil {
				os.Remove(tmp)
				return nil, fmt.Errorf("save %s: %w", c.LocalReference(p), err)
			}
			if _, err := VerifyArchive(tmp, p); err != nil {
				os.Remove(tmp)
				return nil, err
			}
			sum, size, err := fileSHA256(tmp)
			if err != nil {
				return nil, err
			}
			if err := os.Rename(tmp, filepath.Join(dir, file)); err != nil {
				return nil, err
			}
			entry := CacheEntry{Component: c.Name, Arch: arch, File: file, SHA256: sum, Size: size, ConfigDigest: p.ConfigDigest, ManifestDigest: p.ManifestDigest, PulledFrom: c.PullReference(p)}
			kept := idx.Entries[:0]
			for _, e := range idx.Entries {
				if e.Component != c.Name || e.Arch != arch {
					kept = append(kept, e)
				}
			}
			idx.Entries = append(kept, entry)
		}
	}
	idx.CreatedAt = time.Now().UTC()
	data, _ := json.MarshalIndent(idx, "", "  ")
	if err := os.WriteFile(filepath.Join(dir, CacheIndexFile), append(data, '\n'), 0o644); err != nil {
		return nil, err
	}
	return idx, nil
}

// CacheCheck is the verification of one cached archive.
type CacheCheck struct {
	Component string `json:"component"`
	Arch      string `json:"arch"`
	File      string `json:"file"`
	Verified  bool   `json:"verified"`
	Problem   string `json:"problem,omitempty"`
}

// VerifyCache checks every archive of a cache against the manifest,
// without an engine. It reports each entry; the error is set when any
// entry fails.
func VerifyCache(m *Manifest, dir string) ([]CacheCheck, error) {
	data, err := os.ReadFile(filepath.Join(dir, CacheIndexFile))
	if err != nil {
		return nil, err
	}
	idx, err := DecodeCacheIndex(data)
	if err != nil {
		return nil, err
	}
	var out []CacheCheck
	failed := 0
	for _, e := range idx.Entries {
		chk := CacheCheck{Component: e.Component, Arch: e.Arch, File: e.File}
		if err := verifyEntry(m, dir, e); err != nil {
			chk.Problem = err.Error()
			failed++
		} else {
			chk.Verified = true
		}
		out = append(out, chk)
	}
	if failed > 0 {
		return out, fmt.Errorf("%d of %d cached archives failed verification", failed, len(out))
	}
	return out, nil
}

func verifyEntry(m *Manifest, dir string, e CacheEntry) error {
	_, p, err := m.Find(e.Component, e.Arch)
	if err != nil {
		return err
	}
	if e.ConfigDigest != p.ConfigDigest || e.ManifestDigest != p.ManifestDigest {
		return fmt.Errorf("the index names configuration %s, the manifest pins %s", e.ConfigDigest, p.ConfigDigest)
	}
	file := filepath.Join(dir, e.File)
	if sum, _, err := fileSHA256(file); err != nil {
		return err
	} else if sum != e.SHA256 {
		return fmt.Errorf("%s changed since it was cached (sha256 %s, index %s)", e.File, sum, e.SHA256)
	}
	_, err = VerifyArchive(file, p)
	return err
}

// LoadCached verifies a component's cached archive and loads it into the
// engine, then checks what the engine holds.
func LoadCached(ctx context.Context, c Component, p Platform, dir string, out io.Writer) error {
	data, err := os.ReadFile(filepath.Join(dir, CacheIndexFile))
	if err != nil {
		return fmt.Errorf("dependency cache %s: %w", dir, err)
	}
	idx, err := DecodeCacheIndex(data)
	if err != nil {
		return err
	}
	for _, e := range idx.Entries {
		if e.Component != c.Name || e.Arch != p.Arch {
			continue
		}
		m := &Manifest{Format: ManifestFormat, Components: []Component{c}}
		if err := verifyEntry(m, dir, e); err != nil {
			return fmt.Errorf("cached %s linux/%s refused: %w", c.Name, p.Arch, err)
		}
		if _, err := Docker(ctx, out, "load", "-i", filepath.Join(dir, e.File)); err != nil {
			return fmt.Errorf("load %s: %w", e.File, err)
		}
		// The archive carries the local tag it was saved under. Either store
		// must then hold the pinned image; an archive made with the other
		// store can load into Docker's containerd image store under a new
		// manifest digest, which is refused rather than trusted.
		found := ""
		for _, ref := range []string{c.LocalReference(p), p.ConfigDigest} {
			if pinned(ImageID(ctx, ref), p) {
				found = ref
				break
			}
		}
		if found == "" {
			return fmt.Errorf("after loading %s the engine holds no image with the pinned configuration %s or manifest %s (a cache made with another image store can load into Docker's containerd image store under a new manifest digest; use upstream acquisition there or a cache made with that store)", e.File, p.ConfigDigest, p.ManifestDigest)
		}
		if found != c.LocalReference(p) {
			if _, err := Docker(ctx, out, "tag", found, c.LocalReference(p)); err != nil {
				return fmt.Errorf("tag %s: %w", c.LocalReference(p), err)
			}
		}
		return nil
	}
	return fmt.Errorf("dependency cache %s holds no %s for linux/%s", dir, c.Name, p.Arch)
}

func fileSHA256(path string) (string, int64, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", 0, err
	}
	defer f.Close()
	h := newHash()
	n, err := io.Copy(h, f)
	if err != nil {
		return "", 0, err
	}
	return h.hex(), n, nil
}

func short(d string) string {
	d = strings.TrimPrefix(d, "sha256:")
	if len(d) > 12 {
		return d[:12]
	}
	return d
}
