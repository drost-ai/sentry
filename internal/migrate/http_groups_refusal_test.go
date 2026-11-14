package migrate_test

import (
	"context"
	"errors"
	"path/filepath"
	"testing"

	"github.com/drost-ai/sentry/internal/catalog"
	"github.com/drost-ai/sentry/internal/catalog/boltcat"
	"github.com/drost-ai/sentry/internal/migrate"
	"github.com/drost-ai/sentry/internal/store"
)

// Planning and applying an offline migration inspect their stopped source
// catalog first. Migration has not been taken through HTTP evidence groups,
// so a source durably marked as one that may hold them is refused there,
// whatever else it contains. Inspecting a backend directly, as backup and
// restore do with a snapshot, is not refused: those paths carry HTTP groups.
func TestMigrationRefusesACatalogThatMayHoldHTTPGroups(t *testing.T) {
	ctx := context.Background()
	file := filepath.Join(t.TempDir(), "catalog.db")
	put := func(key, value string) {
		t.Helper()
		b, err := boltcat.Open(file)
		if err != nil {
			t.Fatal(err)
		}
		defer b.Close()
		if err := b.Update(ctx, func(tx catalog.Tx) error { return tx.Put("meta", []byte(key), []byte(value)) }); err != nil {
			t.Fatal(err)
		}
	}
	put("schema_version", "31")
	if _, err := migrate.InspectBolt(ctx, file, t.TempDir()); err != nil {
		t.Fatal("an unmarked catalog must be plannable:", err)
	}
	put("http_evidence_groups", "v1")
	if _, err := migrate.InspectBolt(ctx, file, t.TempDir()); !errors.Is(err, store.ErrHTTPGroupsUnsupported) {
		t.Fatal("migration planning on a marked catalog:", err)
	}
	b, err := boltcat.OpenReadOnly(file)
	if err != nil {
		t.Fatal(err)
	}
	defer b.Close()
	if _, err := migrate.Inspect(ctx, b, t.TempDir()); err != nil {
		t.Fatal("a marked snapshot must be inspectable, as backup and restore need:", err)
	}
}
