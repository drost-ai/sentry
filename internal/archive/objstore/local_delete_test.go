package objstore

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"testing"
)

func deletionFixture(t *testing.T) (*Local, *Local, Version, string) {
	t.Helper()
	root := t.TempDir()
	w, err := OpenLocal(root, "test", RoleWriter)
	if err != nil {
		t.Fatal(err)
	}
	d, err := OpenLocal(root, "test", RoleDeleter)
	if err != nil {
		t.Fatal(err)
	}
	body := []byte("complete synthetic evidence bytes")
	h := sha256.Sum256(body)
	v, err := w.PutIfAbsent(context.Background(), "object", bytes.NewReader(body), int64(len(body)), base64.StdEncoding.EncodeToString(h[:]))
	if err != nil {
		t.Fatal(err)
	}
	m, _, err := d.find(v.Key, v.VersionID)
	if err != nil {
		t.Fatal(err)
	}
	base := filepath.Join(d.keyDir(v.Key), fmt.Sprintf("%08d-%s", m.Seq, m.VersionID))
	return w, d, v, base
}
func TestLocalDeleteDoesNotForgetUnremovedBytes(t *testing.T) {
	_, d, v, base := deletionFixture(t)
	data := base + ".data"
	saved := base + ".saved"
	if err := os.Rename(data, saved); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(data, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(data, "occupied"), []byte("still present"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := d.DeleteVersion(context.Background(), v.Key, v.VersionID); err == nil {
		t.Fatal("reported deletion success while the data path could not be removed")
	}
	if _, err := os.Stat(base + ".meta"); err != nil {
		t.Fatal("discarded the retry manifest before removing the data", err)
	}
	// Move aside this test's obstruction without removing its contents, restore
	// the original bytes, and verify that the same deletion can finish.
	if err := os.Rename(data, base+".obstruction"); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(saved, data); err != nil {
		t.Fatal(err)
	}
	if err := d.DeleteVersion(context.Background(), v.Key, v.VersionID); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{data, base + ".meta"} {
		if _, err := os.Stat(name); !errors.Is(err, os.ErrNotExist) {
			t.Fatal("retry did not remove the version", name, err)
		}
	}
}

func TestLocalDeleteReportsLegacyOrphanData(t *testing.T) {
	_, d, v, base := deletionFixture(t)
	if err := os.Remove(base + ".meta"); err != nil {
		t.Fatal(err)
	}
	unrelated := filepath.Join(filepath.Dir(base), "00000099-unrelated.data")
	if err := os.WriteFile(unrelated, []byte("unrelated version"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := d.DeleteVersion(context.Background(), v.Key, v.VersionID); err == nil {
		t.Fatal("orphan bytes were silently declared erased")
	}
	if _, err := os.Stat(base + ".data"); err != nil {
		t.Fatal("unknown former lock was bypassed", err)
	}
	if _, err := os.Stat(unrelated); err != nil {
		t.Fatal("another version was touched", err)
	}
}
func TestLocalDeleteRetriesManifestRemovalAndDirectorySync(t *testing.T) {
	for _, phase := range []string{"metadata", "data-sync", "sync"} {
		t.Run(phase, func(t *testing.T) {
			_, d, v, base := deletionFixture(t)
			failure := errors.New("test filesystem failure")
			failed := false
			syncs := 0
			d.deleteRemove = func(path string) error {
				if phase == "metadata" && path == base+".meta" && !failed {
					failed = true
					return failure
				}
				return os.Remove(path)
			}
			d.deleteSync = func(path string) error {
				syncs++
				if (phase == "sync" && syncs == 2 || phase == "data-sync" && syncs == 1) && !failed {
					failed = true
					return failure
				}
				return nil
			}
			if err := d.DeleteVersion(context.Background(), v.Key, v.VersionID); !errors.Is(err, failure) {
				t.Fatal("deletion failure hidden", err)
			}
			if _, err := os.Stat(base + ".data"); !errors.Is(err, os.ErrNotExist) {
				t.Fatal("data removal ordering", err)
			}
			if phase == "metadata" || phase == "data-sync" {
				if _, err := os.Stat(base + ".meta"); err != nil {
					t.Fatal("retry lost metadata", err)
				}
			}
			if err := d.DeleteVersion(context.Background(), v.Key, v.VersionID); err != nil {
				t.Fatal(err)
			}
			// The absent retry must finish the old version-directory barrier
			// and the new parent barrier after removing that empty directory.
			if phase == "sync" && syncs != 4 {
				t.Fatal("already-absent retry skipped the durability barrier", syncs)
			}
			if _, err := os.Stat(base + ".meta"); !errors.Is(err, os.ErrNotExist) {
				t.Fatal("manifest remains after successful retry", err)
			}
		})
	}
}

func TestLocalDeleteRequiresExactVersion(t *testing.T) {
	w, d, v, _ := deletionFixture(t)
	if err := d.DeleteVersion(context.Background(), v.Key, ""); err == nil {
		t.Fatal("empty version selected the current object for deletion")
	}
	if got, err := w.Head(context.Background(), v.Key, v.VersionID); err != nil || got.VersionID != v.VersionID {
		t.Fatal("refused deletion changed the object", got, err)
	}
	if err := d.DeleteVersion(context.Background(), v.Key, "unknown-exact-version"); err != nil {
		t.Fatal(err)
	}
	if _, err := w.Head(context.Background(), v.Key, v.VersionID); err != nil {
		t.Fatal("unknown version deleted the current one", err)
	}
}
