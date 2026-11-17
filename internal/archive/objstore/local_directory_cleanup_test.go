package objstore

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestLocalFinalVersionDeleteReclaimsKeyDirectory(t *testing.T) {
	_, d, v, _ := deletionFixture(t)
	if err := d.DeleteVersion(context.Background(), v.Key, v.VersionID); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(d.keyDir(v.Key)); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("last exact version left its unique key directory", err)
	}
}

func TestLocalEmptyKeyDeletePreservesStructuralObjectsDirectory(t *testing.T) {
	d, err := OpenLocal(t.TempDir(), "test", RoleDeleter)
	if err != nil {
		t.Fatal(err)
	}
	if err := d.DeleteVersion(context.Background(), "", "unknown-exact-version"); err != nil {
		t.Fatal(err)
	}
	if info, err := os.Stat(filepath.Join(d.root, "objects")); err != nil || !info.IsDir() {
		t.Fatal("empty key removed the structural objects directory", err)
	}
	r, err := OpenLocal(d.root, "test", RoleReader)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := r.Head(context.Background(), "unrelated", "absent"); !errors.Is(err, ErrNotFound) {
		t.Fatal("structural cleanup broke absent-object lookup", err)
	}
	if _, err := d.ListVersions(context.Background(), ""); err != nil {
		t.Fatal("structural cleanup broke version listing", err)
	}
}

func TestLocalKeyDirectoryCleanupPreservesOtherContents(t *testing.T) {
	for _, other := range []string{"version", "unfinished-file"} {
		t.Run(other, func(t *testing.T) {
			w, d, v, _ := deletionFixture(t)
			var next localMeta
			var err error
			path := filepath.Join(d.keyDir(v.Key), "unfinished.tmp")
			if other == "version" {
				unlock, lockErr := w.lock()
				if lockErr != nil {
					t.Fatal(lockErr)
				}
				next, err = w.writeVersion(v.Key, localVersionInput{parts: []localBodyPart{{reader: bytes.NewBufferString("second immutable version"), size: int64(len("second immutable version"))}}})
				unlock()
			} else {
				err = os.WriteFile(path, []byte("unfinished content"), 0600)
			}
			if err != nil {
				t.Fatal(err)
			}
			if err := d.DeleteVersion(context.Background(), v.Key, v.VersionID); err != nil {
				t.Fatal(err)
			}
			if other == "version" {
				if _, err := w.Head(context.Background(), v.Key, next.VersionID); err != nil {
					t.Fatal("deleting one version touched the other", err)
				}
			} else if got, err := os.ReadFile(path); err != nil || string(got) != "unfinished content" {
				t.Fatal("key cleanup removed unfinished contents", err)
			}
		})
	}
}

func TestLocalRemovedKeyDirectoryRetriesParentDurability(t *testing.T) {
	_, d, v, _ := deletionFixture(t)
	parent := filepath.Dir(d.keyDir(v.Key))
	failure := errors.New("parent barrier failure")
	parentSyncs := 0
	d.deleteSync = func(path string) error {
		if path == parent {
			parentSyncs++
			if parentSyncs == 1 {
				return failure
			}
		}
		return nil
	}
	if err := d.DeleteVersion(context.Background(), v.Key, v.VersionID); !errors.Is(err, failure) {
		t.Fatal("successful erasure reported without durable key-directory removal", err)
	}
	if _, err := os.Stat(d.keyDir(v.Key)); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("fixture did not reach removed-directory boundary", err)
	}
	if err := d.DeleteVersion(context.Background(), v.Key, v.VersionID); err != nil || parentSyncs != 2 {
		t.Fatal("already-absent retry skipped the objects-directory barrier", parentSyncs, err)
	}
}
