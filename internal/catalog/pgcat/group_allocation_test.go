package pgcat

import (
	"testing"

	"github.com/drost-ai/sentry/internal/catalog"
	"github.com/jackc/pgx/v5"
)

func TestGroupAllocationMigrationCountsExistingRetiredSlots(t *testing.T) {
	_, db := setup(t)
	b := open(t, db)
	if err := b.Update(ctx, func(tx catalog.Tx) error {
		g := tx.(catalog.GroupTx)
		if err := g.PrepareGroupSlots(8); err != nil {
			return err
		}
		for _, id := range []string{"live", "retired"} {
			if err := g.CreateGroup(id); err != nil {
				return err
			}
		}
		return g.RetireGroup("retired")
	}); err != nil {
		t.Fatal(err)
	}
	b.Close()
	owner, err := pgx.Connect(ctx, db.OwnerDSN)
	if err != nil {
		t.Fatal(err)
	}
	defer owner.Close(ctx)
	removeMembershipFixture(t, owner)
	// Recreate the exact v4 catalog surface, preserving its real native data.
	for _, sql := range []string{
		"DROP TRIGGER group_allocation_changed ON sentry_cat.catalog_groups",
		"DROP FUNCTION sentry_cat.group_allocation_changed()",
		"DROP TABLE sentry_cat.catalog_group_allocation",
		"DELETE FROM sentry_cat.schema_migrations WHERE version=5",
	} {
		if _, err := owner.Exec(ctx, sql); err != nil {
			t.Fatal(err)
		}
	}
	rep, err := Migrate(ctx, MigrateOptions{OwnerDSN: db.OwnerDSN, Schema: "sentry_cat", RuntimeRole: "sentry_runtime", AllowInsecureLocal: true})
	if err != nil || rep.From != 4 || rep.To != SchemaVersion {
		t.Fatal(rep, err)
	}
	b = open(t, db)
	defer b.Close()
	if err := b.View(ctx, func(tx catalog.Tx) error {
		n, err := tx.(catalog.GroupTx).AllocatedGroupCount()
		if n != 2 {
			t.Fatal("migration omitted an occupied retired slot", n)
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
	// Runtime can read the native count but cannot forge it directly.
	if err := b.Update(ctx, func(raw catalog.Tx) error {
		tx := raw.(*ptx)
		_, err := tx.tx.Exec(tx.ctx, "UPDATE sentry_cat.catalog_group_allocation SET allocated=0 WHERE id=1")
		return err
	}); err == nil {
		t.Fatal("runtime role can bypass native allocation accounting")
	}
}
