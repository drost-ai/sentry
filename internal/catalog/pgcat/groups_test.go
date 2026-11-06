package pgcat

import (
	"github.com/drost-ai/sentry/internal/catalog"
	"github.com/drost-ai/sentry/internal/catalog/catalogtest"
	"github.com/jackc/pgx/v5"
	"testing"
)

func TestNativeGroups(t *testing.T) {
	catalogtest.RunGroups(t, func(t *testing.T) catalog.Backend { _, db := setup(t); return open(t, db) })
}

func TestNativeGroupFunctionsKeepRuntimePrivilegesScoped(t *testing.T) {
	_, db := setup(t)
	b := open(t, db)
	defer b.Close()
	if err := b.Update(ctx, func(tx catalog.Tx) error {
		g := tx.(catalog.GroupTx)
		if err := g.PrepareGroupSlots(2); err != nil {
			return err
		}
		if err := g.CreateGroup("active"); err != nil {
			return err
		}
		return g.PutGroup("active", "payload", []byte("key"), []byte("retained"))
	}); err != nil {
		t.Fatal(err)
	}
	c, err := pgx.Connect(ctx, db.RuntimeDSN)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close(ctx)
	var permitted bool
	for _, q := range []string{"SELECT has_schema_privilege(current_user,'sentry_cat','CREATE')", "SELECT has_table_privilege(current_user,'sentry_cat.group_data_0','TRUNCATE')"} {
		if err := c.QueryRow(ctx, q).Scan(&permitted); err != nil {
			t.Fatal(err)
		}
		if permitted {
			t.Fatal("broad runtime DDL privilege", q)
		}
	}
	for _, q := range []string{"CREATE TABLE sentry_cat.unreviewed(x int)", "TRUNCATE sentry_cat.group_data_0", "SELECT sentry_cat.group_slots_prepare(-1)", "SELECT sentry_cat.group_slots_prepare(4097)", "SELECT sentry_cat.group_slot_drop('active')"} {
		if _, err := c.Exec(ctx, q); err == nil {
			t.Fatal("unsafe runtime operation accepted", q)
		}
	}
	if err := b.View(ctx, func(tx catalog.Tx) error {
		v, err := tx.(catalog.GroupTx).GetGroup("active", "payload", []byte("key"))
		if string(v) != "retained" {
			t.Fatal("denied operation changed data")
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
	var slots int
	if err := c.QueryRow(ctx, "SELECT count(*) FROM sentry_cat.catalog_group_slots").Scan(&slots); err != nil || slots != 2 {
		t.Fatal("invalid capacity changed partitions", slots, err)
	}
}
