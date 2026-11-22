// Package keyinit stages a CloudWatch audit Pod's existing spool key for the
// normal owner-only key loader. It does not issue or rotate keys.
package keyinit

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"github.com/drost-ai/sentry/internal/seal"
)

const (
	Argument      = "prepare-audit-spool-key"
	ProjectionDir = "/etc/drost-sentry/sensor-projected-key"
	PrivateDir    = "/etc/drost-sentry/sensor-key"
	StateDir      = "/var/lib/drost-sentry/sensor"

	keyName = "spool.key"
	keyMax  = 4096 // a serialized local key is a small JSON document
)

// Prepare copies the fixed projected key into the private memory-backed
// volume. The CloudWatch installer runs this before starting the agent.
func Prepare() error {
	if os.Geteuid() == 0 {
		return errors.New("audit spool key staging requires the non-root audit user")
	}
	if err := requireMemory(PrivateDir); err != nil {
		return err
	}
	if err := prepare(ProjectionDir, PrivateDir); err != nil {
		return err
	}
	return restorePrivateSpool(StateDir)
}

func prepare(projection, destination string) error {
	// Kubernetes projects Secret keys through ..data symlinks. OpenRoot
	// follows them within the mounted Secret and refuses an escaping link.
	source, err := os.OpenRoot(projection)
	if err != nil {
		return fmt.Errorf("audit spool key projection: %w", err)
	}
	defer source.Close()
	expected, err := source.Stat(keyName)
	if err != nil {
		return fmt.Errorf("audit spool key projection: %w", err)
	}
	if !expected.Mode().IsRegular() {
		return errors.New("audit spool key projection is not a regular file")
	}
	sourceKey, err := source.Open(keyName)
	if err != nil {
		return fmt.Errorf("audit spool key projection: %w", err)
	}
	defer sourceKey.Close()
	info, err := sourceKey.Stat()
	if err != nil {
		return err
	}
	mode := info.Mode()
	if !os.SameFile(expected, info) || !mode.IsRegular() || (mode.Perm() != 0o440 && mode.Perm() != 0o400) ||
		info.Size() == 0 || info.Size() > keyMax {
		return errors.New("audit spool key projection must be a bounded read-only Secret file")
	}
	data, err := io.ReadAll(io.LimitReader(sourceKey, keyMax+1))
	if err != nil {
		return err
	}
	defer clear(data)
	if len(data) == 0 || len(data) > keyMax {
		return errors.New("audit spool key projection has an invalid size")
	}

	temp, err := os.CreateTemp(destination, ".spool-key-")
	if err != nil {
		return err
	}
	defer os.Remove(temp.Name())
	_, writeErr := temp.Write(data)
	if err := errors.Join(writeErr, temp.Close()); err != nil {
		return err
	}
	// Validate the staged bytes with the same strict loader used by the spool.
	if _, err := seal.LoadKeyFile(temp.Name()); err != nil {
		return err
	}
	final := filepath.Join(destination, keyName)
	if err := os.Link(temp.Name(), final); err != nil {
		if !errors.Is(err, os.ErrExist) {
			return err
		}
		// A restarted init may find its already published key. Never overwrite
		// that key or adopt a non-private file or symlink.
		info, err := os.Lstat(final)
		if err != nil {
			return err
		}
		if !info.Mode().IsRegular() || info.Mode().Perm() != 0o600 || info.Size() != int64(len(data)) {
			return errors.New("staged audit spool key is not the expected private file")
		}
		existing, err := os.ReadFile(final)
		if err != nil {
			return err
		}
		defer clear(existing)
		if !bytes.Equal(data, existing) {
			return errors.New("projected audit spool key changed during the same Pod lifetime")
		}
	}
	return nil
}

// Some volume plugins apply fsGroup even when a restored volume's root did
// not match. Reinstate the spool's existing owner-only modes before the
// strict reader opens its data. The init precedes the singleton writer.
func restorePrivateSpool(state string) error {
	root, err := os.OpenRoot(state)
	if err != nil {
		return err
	}
	defer root.Close()
	if err := tighten(root, "spool", true, 0o700); err != nil {
		return err
	}
	return tighten(root, "spool/spool.db", false, 0o600)
}

func tighten(root *os.Root, name string, directory bool, private os.FileMode) error {
	info, err := root.Lstat(name)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if directory && !info.IsDir() || !directory && !info.Mode().IsRegular() {
		return errors.New("audit spool path is not the expected directory or file")
	}
	if info.Mode().Perm() == private {
		return nil
	}
	file, err := root.Open(name)
	if err != nil {
		return err
	}
	defer file.Close()
	actual, err := file.Stat()
	if err != nil {
		return err
	}
	if !os.SameFile(info, actual) {
		return errors.New("audit spool path changed before securing its permissions")
	}
	return file.Chmod(private)
}
