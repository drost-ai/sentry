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

// Planning and applying an offline migration, and restoring a backup, all
// inspect their source catalog first. None of them understands HTTP evidence
// groups, so a source durably marked as one that may hold them is refused at
// that inspection, whatever else it contains.
func TestInspectionRefusesACatalogThatMayHoldHTTPGroups(t *testing.T) {
	ctx := context.Background()
	file := filepath.Join(t.TempDir(), "catalog.db")
	b, err := boltcat.Open(file)
	if err != nil {
		t.Fatal(err)
	}
	put := func(key, value string) {
		t.Helper()
		if err := b.Update(ctx, func(tx catalog.Tx) error { return tx.Put("meta", []byte(key), []byte(value)) }); err != nil {
			t.Fatal(err)
		}
	}
	put("schema_version", "31")
	if _, err := migrate.Inspect(ctx, b, t.TempDir()); err != nil {
		t.Fatal("an unmarked catalog must be inspectable:", err)
	}
	put("http_evidence_groups", "v1")
	if _, err := migrate.Inspect(ctx, b, t.TempDir()); !errors.Is(err, store.ErrHTTPGroupsUnsupported) {
		t.Fatal("inspection of a marked catalog:", err)
	}
	if err := b.Close(); err != nil {
		t.Fatal(err)
	}
	// The offline migration planner reads the stopped source through the
	// same inspection.
	if _, err := migrate.InspectBolt(ctx, file, t.TempDir()); !errors.Is(err, store.ErrHTTPGroupsUnsupported) {
		t.Fatal("migration planning on a marked catalog:", err)
	}
}
