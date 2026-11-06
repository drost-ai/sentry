package migrate_test

import (
	"context"
	"github.com/drost-ai/sentry/internal/catalog"
	"github.com/drost-ai/sentry/internal/catalog/boltcat"
	"github.com/drost-ai/sentry/internal/catalog/pgcat"
	"github.com/drost-ai/sentry/internal/migrate"
	"github.com/drost-ai/sentry/internal/pgtest"
	"path/filepath"
	"testing"
)

func TestGroupedInventoryAndAbortedDestinationWipe(t *testing.T) {
	for _, kind := range []string{"bbolt", "postgresql"} {
		t.Run(kind, func(t *testing.T) {
			ctx := context.Background()
			root := t.TempDir()
			var b catalog.Backend
			var err error
			if kind == "bbolt" {
				b, err = boltcat.Open(filepath.Join(root, "catalog.db"))
			} else {
				db := pgtest.Shared(t).NewDatabase(t)
				if _, err = pgcat.Migrate(ctx, pgcat.MigrateOptions{OwnerDSN: db.OwnerDSN, Schema: "migration_group", RuntimeRole: "sentry_runtime", AllowInsecureLocal: true}); err == nil {
					b, err = pgcat.Open(ctx, pgcat.Options{DSN: db.RuntimeDSN, Schema: "migration_group", AllowInsecureLocal: true})
				}
			}
			if err != nil {
				t.Fatal(err)
			}
			defer b.Close()
			if err := b.Update(ctx, func(tx catalog.Tx) error {
				g := tx.(catalog.GroupTx)
				if err := g.PrepareGroupSlots(4); err != nil {
					return err
				}
				for _, id := range []string{"one", "two"} {
					if err := g.CreateGroup(id); err != nil {
						return err
					}
					if err := g.PutGroup(id, "records", []byte(id), []byte("data")); err != nil {
						return err
					}
				}
				return tx.Put("meta", []byte("installation"), []byte("test"))
			}); err != nil {
				t.Fatal(err)
			}
			inv, err := migrate.Inspect(ctx, b, filepath.Join(root, "blobs"))
			if err != nil {
				t.Fatal(err)
			}
			if inv.Buckets["records"] != 2 || inv.Buckets["__catalog_groups"] != 2 || len(inv.Buckets) != 3 {
				t.Fatal("inventory omitted or exploded grouped namespaces", inv.Buckets)
			}
			if err := migrate.Wipe(ctx, b); err != nil {
				t.Fatal(err)
			}
			n, err := migrate.Entries(ctx, b)
			if err != nil || n != 0 {
				t.Fatal("aborted destination not empty", n, err)
			}
			if err := b.View(ctx, func(tx catalog.Tx) error {
				groups, err := tx.(catalog.GroupTx).Groups(true)
				if len(groups) != 0 {
					t.Fatal("native groups survived destination wipe", groups)
				}
				return err
			}); err != nil {
				t.Fatal(err)
			}
		})
	}
}
