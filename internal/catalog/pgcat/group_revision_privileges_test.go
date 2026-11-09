package pgcat

import (
	"github.com/drost-ai/sentry/internal/catalog"
	"github.com/jackc/pgx/v5"
	"strings"
	"testing"
)

func TestRuntimeCannotRewindNativeRevisionFences(t *testing.T) {
	_, db := setup(t)
	b := open(t, db)
	defer b.Close()
	var before catalog.GroupState
	if err := b.Update(ctx, func(raw catalog.Tx) error {
		g := raw.(catalog.GroupTx)
		if err := g.PrepareGroupSlots(2); err != nil {
			return err
		}
		if err := g.CreateGroup("revision_guard"); err != nil {
			return err
		}
		if err := g.PutGroup("revision_guard", "records", []byte("id"), []byte("original")); err != nil {
			return err
		}
		var err error
		before, _, err = g.GroupState("revision_guard")
		return err
	}); err != nil {
		t.Fatal(err)
	}
	conn, err := pgx.Connect(ctx, db.RuntimeDSN)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close(ctx)
	for _, sql := range []string{
		"UPDATE sentry_cat.catalog_groups SET value_revision=0 WHERE group_id='revision_guard'",
		"UPDATE sentry_cat.catalog_groups SET key_revision=0 WHERE group_id='revision_guard'",
		"INSERT INTO sentry_cat.catalog_groups(group_id,slot,generation,retired,value_revision) VALUES('forged',1,1,false,0)",
		"INSERT INTO sentry_cat.catalog_groups(group_id,slot,generation,retired,key_revision) VALUES('forged',1,1,false,0)",
		"DELETE FROM sentry_cat.catalog_groups WHERE group_id='revision_guard'",
		"DELETE FROM sentry_cat.catalog_group_slots WHERE group_id='revision_guard'",
	} {
		if _, err := conn.Exec(ctx, sql); err == nil {
			t.Fatal("runtime bypassed native mutation fence", sql)
		}
	}
	// Ordinary record DML is still allowed and atomically advances the value
	// fence through the definer-owned trigger. This is not admin rollback proof.
	if _, err := conn.Exec(ctx, "UPDATE sentry_cat.catalog_group_entries SET value=$1 WHERE slot=$2 AND bucket='records' AND key=$3", []byte("updated"), before.Slot, []byte("id")); err != nil {
		t.Fatal(err)
	}
	if err := b.View(ctx, func(raw catalog.Tx) error {
		after, _, err := raw.(catalog.GroupTx).GroupState("revision_guard")
		if err != nil {
			return err
		}
		if after.ValueRevision <= before.ValueRevision || after.KeyRevision != before.KeyRevision {
			t.Fatal("permitted record write escaped revision fence", before, after)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}

func TestOpenRefusesExplicitNativeRevisionColumnGrantBeforeOwnerChange(t *testing.T) {
	_, db := setup(t)
	owner, err := pgx.Connect(ctx, db.OwnerDSN)
	if err != nil {
		t.Fatal(err)
	}
	defer owner.Close(ctx)
	var before int64
	if err := owner.QueryRow(ctx, "SELECT generation FROM sentry_cat.catalog_owner WHERE id=1").Scan(&before); err != nil {
		t.Fatal(err)
	}
	if _, err := owner.Exec(ctx, "GRANT UPDATE(value_revision) ON sentry_cat.catalog_groups TO sentry_runtime"); err != nil {
		t.Fatal(err)
	}
	b, err := Open(ctx, Options{DSN: db.RuntimeDSN, Schema: "sentry_cat", AllowInsecureLocal: true})
	if b != nil {
		b.Close()
	}
	if err == nil || !strings.Contains(err.Error(), "native revision fences") {
		t.Fatal("unsafe revision role accepted", err)
	}
	var after int64
	if err := owner.QueryRow(ctx, "SELECT generation FROM sentry_cat.catalog_owner WHERE id=1").Scan(&after); err != nil {
		t.Fatal(err)
	}
	if after != before {
		t.Fatal("unsafe role acquired ownership", before, after)
	}
	if _, err := Migrate(ctx, MigrateOptions{OwnerDSN: db.OwnerDSN, Schema: "sentry_cat", RuntimeRole: "sentry_runtime", AllowInsecureLocal: true}); err != nil {
		t.Fatal(err)
	}
	b = open(t, db)
	b.Close()
}
