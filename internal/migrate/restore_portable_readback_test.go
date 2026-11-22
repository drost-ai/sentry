package migrate

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/drost-ai/sentry/internal/catalog"
	"github.com/drost-ai/sentry/internal/catalog/boltcat"
	"github.com/drost-ai/sentry/internal/seal"
	"github.com/drost-ai/sentry/internal/store"
)

func TestRestorePortableReadbackKeepsInventoryAndFreshDestination(t *testing.T) {
	ctx := t.Context()
	root := t.TempDir()
	key := filepath.Join(root, "platform.key")
	if _, err := seal.GenerateKeyFile(key, "portable restore test"); err != nil {
		t.Fatal(err)
	}
	origin, err := store.Open(store.Options{Dir: filepath.Join(root, "origin"), KeyFile: key, Installation: "portable-fixture"})
	if err != nil {
		t.Fatal(err)
	}
	defer origin.Close()
	if err := origin.Update(func(tx *store.Tx) error { return tx.PutRaw("fixture", "kept", []byte("through portable restore")) }); err != nil {
		t.Fatal(err)
	}
	backup := filepath.Join(root, "backup")
	m, err := Backup(ctx, SnapshotSource{Store: origin}, backup)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(backup, snapshotFile)
	originalSHA, err := FileSHA256(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, open := range []func(string) (*boltcat.Backend, error){boltcat.OpenReadOnly, boltcat.OpenBackupReadOnly} {
		snapshot, err := open(path)
		if err != nil {
			t.Fatal(err)
		}
		got, verifyErr := Inspect(ctx, snapshot, filepath.Join(backup, blobsDir))
		closeErr := snapshot.Close()
		if verifyErr != nil || closeErr != nil || got.ContentSHA256 != m.Inventory.ContentSHA256 || got.BlobSHA256 != m.Inventory.BlobSHA256 {
			t.Fatalf("portable inventory differs: %+v (%v, %v)", got, verifyErr, closeErr)
		}
	}
	t.Run("restore fresh", func(t *testing.T) {
		state := filepath.Join(root, "restored")
		db, err := boltcat.Open(filepath.Join(root, "fresh.db"))
		if err != nil {
			t.Fatal(err)
		}
		defer db.Close()
		_, restored, report, err := RestoreCopy(ctx, backup, Destination{Backend: db, StateDir: state, Open: func() (*store.Store, error) {
			return store.Open(store.Options{Dir: state, KeyFile: key, Installation: "portable-fixture", Catalog: db})
		}})
		if err != nil || restored == nil || !report.Copying {
			t.Fatal(report, err)
		}
		defer restored.Close()
		if err := restored.View(func(tx *store.Tx) error {
			if string(tx.GetRaw("fixture", "kept")) != "through portable restore" {
				t.Fatal("lost portable row")
			}
			return nil
		}); err != nil {
			t.Fatal(err)
		}
	})
	t.Run("refuse occupied", func(t *testing.T) {
		db, err := boltcat.Open(filepath.Join(root, "occupied.db"))
		if err != nil {
			t.Fatal(err)
		}
		defer db.Close()
		if err := db.Update(ctx, func(tx catalog.Tx) error { return tx.Put("fixture", []byte("occupied"), []byte("untouched")) }); err != nil {
			t.Fatal(err)
		}
		_, after, report, err := RestoreCopy(ctx, backup, Destination{Backend: db, StateDir: filepath.Join(root, "occupied-state")})
		if err == nil || !strings.Contains(err.Error(), "not empty") || after != nil || report.Copying {
			t.Fatal(report, err)
		}
		if err := db.View(ctx, func(tx catalog.Tx) error {
			v, err := tx.Get("fixture", []byte("occupied"))
			if err != nil || string(v) != "untouched" {
				t.Fatal("occupied state changed", err)
			}
			return nil
		}); err != nil {
			t.Fatal(err)
		}
	})
	t.Run("refuse corrupt", func(t *testing.T) {
		bad := filepath.Join(root, "altered")
		if err := os.Mkdir(bad, 0o700); err != nil {
			t.Fatal(err)
		}
		for _, name := range []string{snapshotFile, manifestFile} {
			raw, err := os.ReadFile(filepath.Join(backup, name))
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(bad, name), raw, 0o600); err != nil {
				t.Fatal(err)
			}
		}
		altered, err := boltcat.Open(filepath.Join(bad, snapshotFile))
		if err != nil {
			t.Fatal(err)
		}
		if err := altered.Update(ctx, func(tx catalog.Tx) error { return tx.Put("fixture", []byte("wrong"), []byte("invalid copy")) }); err != nil {
			t.Fatal(err)
		}
		if err := altered.Close(); err != nil {
			t.Fatal(err)
		}
		db, err := boltcat.Open(filepath.Join(root, "refused.db"))
		if err != nil {
			t.Fatal(err)
		}
		defer db.Close()
		_, after, report, err := RestoreCopy(ctx, bad, Destination{Backend: db, StateDir: filepath.Join(root, "refused-state")})
		if err == nil || !strings.Contains(err.Error(), "does not match its manifest") || after != nil || report.Copying {
			t.Fatal(report, err)
		}
		if entries, err := Entries(ctx, db); err != nil || entries != 0 {
			t.Fatal("refused destination was populated", entries, err)
		}
	})
	if after, err := FileSHA256(path); err != nil || after != originalSHA {
		t.Fatal("original backup mutated", err)
	}
}
