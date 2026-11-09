package pgcat

import (
	"fmt"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"
)

func TestReaderProtocolMigrationLeaseLossRollsBackStep(t *testing.T) {
	_, db := setup(t)
	removeReaderProtocolMarker(t, db.OwnerDSN)
	owner, err := pgx.Connect(ctx, db.OwnerDSN)
	if err != nil {
		t.Fatal(err)
	}
	defer owner.Close(ctx)
	if _, err := owner.Exec(ctx, "INSERT INTO sentry_cat.catalog_counters(bucket,value) VALUES('lease_loss_baseline',7)"); err != nil {
		t.Fatal(err)
	}
	original := migrations[8]
	defer func() { migrations[8] = original }()
	key := uint64(lockKey("sentry_cat"))
	migrations[8].stmts = []string{
		"UPDATE sentry_cat.catalog_counters SET value=8 WHERE bucket='lease_loss_baseline'",
		"INSERT INTO sentry_cat.catalog_counters(bucket,value) VALUES('lease_loss_insert',1)",
		fmt.Sprintf("SELECT pg_terminate_backend(pid,1000) FROM pg_locks WHERE locktype='advisory' AND granted AND classid=%d::oid AND objid=%d::oid AND objsubid=1 AND database=(SELECT oid FROM pg_database WHERE datname=current_database())", key>>32, key&0xffffffff),
	}
	rep, err := Migrate(ctx, MigrateOptions{OwnerDSN: db.OwnerDSN, Schema: "sentry_cat", RuntimeRole: "sentry_runtime", AllowInsecureLocal: true})
	if err == nil || len(rep.Applied) != 0 {
		t.Fatal("lease loss committed migration step", rep, err)
	}
	var baseline int64
	if err := owner.QueryRow(ctx, "SELECT value FROM sentry_cat.catalog_counters WHERE bucket='lease_loss_baseline'").Scan(&baseline); err != nil {
		t.Fatal(err)
	}
	var inserted int
	if err := owner.QueryRow(ctx, "SELECT count(*) FROM sentry_cat.catalog_counters WHERE bucket='lease_loss_insert'").Scan(&inserted); err != nil {
		t.Fatal(err)
	}
	if baseline != 7 || inserted != 0 || protocolMarkerCount(t, db.OwnerDSN) != 0 {
		t.Fatal("lease loss left partial schema/data", baseline, inserted)
	}
	migrations[8] = original
	if _, err := Migrate(ctx, MigrateOptions{OwnerDSN: db.OwnerDSN, Schema: "sentry_cat", RuntimeRole: "sentry_runtime", AllowInsecureLocal: true}); err != nil {
		t.Fatal("offline retry failed", err)
	}
}

func removeReaderProtocolMarker(t *testing.T, ownerDSN string) {
	t.Helper()
	owner, err := pgx.Connect(ctx, ownerDSN)
	if err != nil {
		t.Fatal(err)
	}
	defer owner.Close(ctx)
	// Recreate the pre-v9 value surface too; deleting markers alone leaves
	// the v11 column in place and is not an older-schema fixture.
	for _, stmt := range []string{migrations[7].stmts[0], migrations[7].stmts[1], migrations[6].stmts[2]} {
		if _, err := owner.Exec(ctx, strings.ReplaceAll(stmt, "{{schema}}", "sentry_cat")); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := owner.Exec(ctx, "ALTER TABLE sentry_cat.catalog_groups DROP COLUMN value_revision"); err != nil {
		t.Fatal(err)
	}
	if _, err := owner.Exec(ctx, "DELETE FROM sentry_cat.schema_migrations WHERE version>=9"); err != nil {
		t.Fatal(err)
	}
}

func protocolMarkerCount(t *testing.T, ownerDSN string) int {
	t.Helper()
	owner, err := pgx.Connect(ctx, ownerDSN)
	if err != nil {
		t.Fatal(err)
	}
	defer owner.Close(ctx)
	var n int
	if err := owner.QueryRow(ctx, "SELECT count(*) FROM sentry_cat.schema_migrations WHERE version=9").Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

func TestReaderProtocolMigrationRefusesLiveOwnerWithoutMarker(t *testing.T) {
	_, db := setup(t)
	b := open(t, db)
	defer b.Close()
	removeReaderProtocolMarker(t, db.OwnerDSN)
	_, err := Migrate(ctx, MigrateOptions{OwnerDSN: db.OwnerDSN, Schema: "sentry_cat", RuntimeRole: "sentry_runtime", AllowInsecureLocal: true})
	if err == nil || !strings.Contains(err.Error(), "owner lease is active") {
		t.Fatal("hot protocol migration was not refused", err)
	}
	if n := protocolMarkerCount(t, db.OwnerDSN); n != 0 {
		t.Fatal("refused migration wrote marker", n)
	}
}

func TestReaderProtocolMigrationRefusesLeaseFreeRuntimeConnection(t *testing.T) {
	_, db := setup(t)
	removeReaderProtocolMarker(t, db.OwnerDSN)
	legacy, err := pgx.Connect(ctx, db.RuntimeDSN)
	if err != nil {
		t.Fatal(err)
	}
	defer legacy.Close(ctx)
	_, err = Migrate(ctx, MigrateOptions{OwnerDSN: db.OwnerDSN, Schema: "sentry_cat", RuntimeRole: "sentry_runtime", AllowInsecureLocal: true})
	if err == nil || !strings.Contains(err.Error(), "close all old runtime connections") {
		t.Fatal("lease-free legacy session crossed migration", err)
	}
	if n := protocolMarkerCount(t, db.OwnerDSN); n != 0 {
		t.Fatal("refused session check wrote marker", n)
	}
	if err := legacy.Close(ctx); err != nil {
		t.Fatal(err)
	}
	rep, err := Migrate(ctx, MigrateOptions{OwnerDSN: db.OwnerDSN, Schema: "sentry_cat", RuntimeRole: "sentry_runtime", AllowInsecureLocal: true})
	if err != nil || rep.From != 8 || rep.To != SchemaVersion {
		t.Fatal("offline migration did not resume", rep, err)
	}
	if n := protocolMarkerCount(t, db.OwnerDSN); n != 1 {
		t.Fatal("offline migration omitted marker", n)
	}
}
