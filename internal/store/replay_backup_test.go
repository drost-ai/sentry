package store_test

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/drost-ai/sentry/internal/catalog/boltcat"
	"github.com/drost-ai/sentry/internal/contract"
	"github.com/drost-ai/sentry/internal/migrate"
	"github.com/drost-ai/sentry/internal/store"
)

// TestReplayFloorRewindsWithItsRestore (E03 #1257): a restore rewinds an
// epoch's replay floor with the rows it fences. A settlement issued before
// the restore and delivered after it is refused. The producer then
// reconciles: what it cannot resend it declares lost, under the restored
// incarnation. Runs on the configured catalog.
func TestReplayFloorRewindsWithItsRestore(t *testing.T) {
	x := store.NewTestEnv(t)
	s := x.Open(t)
	defer s.Close()
	for _, seq := range []uint64{1, 3} {
		store.CommitSensorForTest(t, s, seq)
	}
	if _, err := store.SettleSensorForTest(s, 3, "settle-b001", "", contract.AbsentInterval{From: 2, To: 2, Reason: contract.AbsentRejected}); err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	backup := filepath.Join(t.TempDir(), "backup")
	if _, err := migrate.Backup(ctx, migrate.SnapshotSource{Store: s}, backup); err != nil {
		t.Fatal(err)
	}
	// After the backup: more records and a further settlement.
	for _, seq := range []uint64{4, 6} {
		store.CommitSensorForTest(t, s, seq)
	}
	late := []contract.AbsentInterval{{From: 5, To: 5, Reason: contract.AbsentLost}}
	if _, err := store.SettleSensorForTest(s, 6, "settle-b002", "", late...); err != nil {
		t.Fatal(err)
	}

	dst := filepath.Join(t.TempDir(), "restored")
	if err := os.MkdirAll(dst, 0o700); err != nil {
		t.Fatal(err)
	}
	bc, err := boltcat.Open(filepath.Join(dst, "catalog.db"))
	if err != nil {
		t.Fatal(err)
	}
	_, rs, _, err := migrate.RestoreCopy(ctx, backup, migrate.Destination{Backend: bc, StateDir: dst,
		Discard: func(context.Context) error { return nil },
		Open: func() (*store.Store, error) {
			return store.Open(store.Options{Dir: dst, KeyFile: x.KeyFile(), Installation: x.Installation(), Catalog: bc})
		}})
	if err != nil {
		t.Fatal(err)
	}
	defer rs.Close()
	if err := rs.Update(func(tx *store.Tx) error {
		_, err := tx.BeginRestoreGeneration(store.RestorePoint{RestoreID: "rs_rewind"})
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if f := store.SensorReplayFloorForTest(t, rs); f != 3 {
		t.Fatalf("restored floor %d, want the backup's 3", f)
	}
	if code := store.APICodeForTest(store.CommitSensorErrForTest(rs, 2)); code != "replay_below_floor" {
		t.Fatalf("the backup's absent sequence after the restore: %s", code)
	}
	// The pre-restore settlement, delivered late, is refused.
	if _, err := store.SettleSensorForTest(rs, 6, "settle-b002", "", late...); store.APICodeForTest(err) != "conflict/stale_incarnation" {
		t.Fatalf("a pre-restore settlement after the restore: %v", err)
	}
	// Reconciling under the restore: 4 and 6 are not in the restored
	// history, so they must be resent or declared lost.
	if _, err := store.SettleSensorForTest(rs, 6, "settle-b003", "rs_rewind", late...); store.APICodeForTest(err) != "conflict/settlement_incomplete" {
		t.Fatalf("a settlement over sequences the restore lost: %v", err)
	}
	r, err := store.SettleSensorForTest(rs, 6, "settle-b004", "rs_rewind", contract.AbsentInterval{From: 4, To: 6, Reason: contract.AbsentLost})
	if err != nil || r.ReplayFloor != 6 || r.Absent != 3 || r.RestoreIncarnation != "rs_rewind" {
		t.Fatalf("the reconciled settlement: %+v %v", r, err)
	}
	store.NoProblemsForTest(t, rs)
}
