package pgtest

import (
	"context"
	"os"
	"reflect"
	"testing"

	"github.com/jackc/pgx/v5"
)

func TestResourceProfileKeepsDefaultAndRejectsDrift(t *testing.T) {
	t.Setenv("SENTRY_PGTEST_SQL_STATEMENTS", "")
	saved := resourceProfile
	resourceProfile = ""
	t.Cleanup(func() { resourceProfile = saved })
	t.Setenv("SENTRY_PGTEST_RESOURCE_PROFILE", "")
	if args, err := resourceSettings(); err != nil || len(args) != 0 {
		t.Fatalf("default changed: %v %v", args, err)
	}
	t.Setenv("SENTRY_PGTEST_RESOURCE_PROFILE", "capacity-4c8g-v1")
	want := []string{"-c", "shared_buffers=1GB", "-c", "max_wal_size=8GB"}
	if args, err := resourceSettings(); err != nil || !reflect.DeepEqual(args, want) {
		t.Fatalf("profile %+v %v", args, err)
	}
	t.Setenv("SENTRY_PGTEST_RESOURCE_PROFILE", "capacity-4c8g-v2")
	wantV2 := []string{"-c", "shared_buffers=2GB", "-c", "max_wal_size=16GB", "-c", "checkpoint_timeout=15min", "-c", "wal_compression=lz4"}
	if args, err := resourceSettings(); err != nil || !reflect.DeepEqual(args, wantV2) {
		t.Fatalf("second profile %+v %v", args, err)
	}
	// Adding a profile must leave the first one's settings exactly as they were.
	t.Setenv("SENTRY_PGTEST_RESOURCE_PROFILE", "capacity-4c8g-v1")
	if args, err := resourceSettings(); err != nil || !reflect.DeepEqual(args, want) {
		t.Fatalf("first profile changed %+v %v", args, err)
	}
	resourceProfile = "default"
	if _, err := resourceSettings(); err == nil {
		t.Fatal("linked artifact silently changed profile")
	}
	resourceProfile = ""
	t.Setenv("SENTRY_PGTEST_RESOURCE_PROFILE", "arbitrary")
	if _, err := resourceSettings(); err == nil {
		t.Fatal("unknown resource profile accepted")
	}
}
func TestCapacityResourceProfilePreservesDurability(t *testing.T) {
	if os.Getenv("SENTRY_PGTEST_RESOURCE_PROFILE") != "capacity-4c8g-v1" {
		t.Skip("explicit resource profile")
	}
	s := Shared(t)
	db := s.NewDatabase(t)
	conn, err := pgx.Connect(t.Context(), db.OwnerDSN)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close(context.Background())
	var memory, wal int64
	var fsync, full, sync, level string
	err = conn.QueryRow(t.Context(), "SELECT pg_size_bytes(current_setting('shared_buffers')),pg_size_bytes(current_setting('max_wal_size')),current_setting('fsync'),current_setting('full_page_writes'),current_setting('synchronous_commit'),current_setting('wal_level')").Scan(&memory, &wal, &fsync, &full, &sync, &level)
	if err != nil || memory != 1<<30 || wal != 8<<30 || fsync != "on" || full != "on" || sync != "on" || level != "replica" {
		t.Fatalf("resource/durability %d %d %s %s %s %s: %v", memory, wal, fsync, full, sync, level, err)
	}
	tx, err := conn.BeginTx(t.Context(), pgx.TxOptions{IsoLevel: pgx.Serializable})
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(context.Background())
	var isolation string
	if err := tx.QueryRow(t.Context(), "SHOW transaction_isolation").Scan(&isolation); err != nil || isolation != "serializable" {
		t.Fatalf("isolation %q %v", isolation, err)
	}
}
