package localctl

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"path/filepath"
	"regexp"

	"github.com/drost-ai/sentry/internal/durable"
)

var artifactDigestRE = regexp.MustCompile(`^[0-9a-f]{64}$`)

// Builds may atomically replace bin/sentry-platform during an operation. Copy
// reviewed bytes once to an owner-only content-addressed artifact and execute
// that same artifact throughout inspection, migration and startup. This is not
// protection against a privileged actor deliberately modifying owned state.
func (p *Profile) pinPlatform(expected string) (string, error) {
	if !artifactDigestRE.MatchString(expected) {
		return "", errors.New("platform artifact has no reviewed digest")
	}
	root, err := canonicalOperationRoot(p)
	if err != nil {
		return "", err
	}
	dir := filepath.Join(root, "upgrade-artifacts", expected)
	if err := os.MkdirAll(dir, 0700); err != nil {
		return "", err
	}
	for _, d := range []string{filepath.Dir(dir), dir} {
		info, err := os.Lstat(d)
		if err != nil {
			return "", err
		}
		if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 || info.Mode().Perm()&0077 != 0 {
			return "", errors.New("platform artifact directory is not owner-only")
		}
	}
	dest := filepath.Join(dir, "sentry-platform")
	verify := func() (string, error) {
		info, err := os.Lstat(dest)
		if err != nil {
			return "", err
		}
		if !info.Mode().IsRegular() || info.Mode().Perm() != 0500 {
			return "", errors.New("pinned platform artifact mode changed")
		}
		sum, err := fileDigest(dest)
		if err != nil {
			return "", err
		}
		if sum != expected {
			return "", errors.New("pinned platform artifact changed")
		}
		return dest, nil
	}
	if _, err := os.Lstat(dest); err == nil {
		return verify()
	} else if !errors.Is(err, os.ErrNotExist) {
		return "", err
	}
	src, err := os.Open(filepath.Join(p.Bins(), "sentry-platform"))
	if err != nil {
		return "", err
	}
	defer src.Close()
	f, err := os.CreateTemp(dir, ".platform-*.pending")
	if err != nil {
		return "", err
	}
	tmp := f.Name()
	defer os.Remove(tmp)
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(io.MultiWriter(f, h), src); err != nil {
		return "", err
	}
	if hex.EncodeToString(h.Sum(nil)) != expected {
		return "", ErrArtifactDrift
	}
	if err := f.Chmod(0500); err != nil {
		return "", err
	}
	if err := durable.Push([]*os.File{f}); err != nil {
		return "", err
	}
	if err := f.Close(); err != nil {
		return "", err
	}
	if err := os.Link(tmp, dest); err != nil && !errors.Is(err, os.ErrExist) {
		return "", err
	}
	if err := durable.SyncDirs([]string{dir, filepath.Dir(dir), root}); err != nil {
		return "", err
	}
	return verify()
}

func (p *Profile) startPlatformArtifact() (string, error) {
	owned, err := LoadOwned(p)
	if err != nil {
		return "", err
	}
	return p.pinPlatform(owned.Binaries["sentry-platform"])
}
