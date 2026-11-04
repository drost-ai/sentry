package retention_test

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"github.com/drost-ai/sentry/internal/catalog/boltcat"
	"github.com/drost-ai/sentry/internal/contract"
	"github.com/drost-ai/sentry/internal/migrate"
	"github.com/drost-ai/sentry/internal/store"
)

func TestBoundedSettlementBackupPreservesLatestFormatAndRestoreFence(t *testing.T) {
	e, _ := terminalFixture(t, 4, false)
	req := contract.ProducerSettlement{Format: contract.FormatProducerSettlementV2, Epoch: e.epoch, SettledThrough: 4, IdempotencyKey: contract.BoundedSettlementKey(4), RestoreIncarnation: e.st.Incarnation()}
	first, err := e.st.Settle(e.binding, req)
	if err != nil {
		t.Fatal(err)
	}
	backup := filepath.Join(t.TempDir(), "backup")
	if _, err := migrate.Backup(ctx, migrate.SnapshotSource{Store: e.st}, backup); err != nil {
		t.Fatal(err)
	}
	dst := filepath.Join(t.TempDir(), "restored")
	if err := os.Mkdir(dst, 0700); err != nil {
		t.Fatal(err)
	}
	bc, err := boltcat.Open(filepath.Join(dst, "catalog.db"))
	if err != nil {
		t.Fatal(err)
	}
	_, restored, _, err := migrate.RestoreCopy(ctx, backup, migrate.Destination{Backend: bc, StateDir: dst, Discard: func(context.Context) error { return nil }, Open: func() (*store.Store, error) {
		return store.Open(store.Options{Dir: dst, KeyFile: e.keyFile, Installation: inst, Catalog: bc, Clock: e.now})
	}})
	if err != nil {
		t.Fatal(err)
	}
	defer restored.Close()
	// Before recovery publication, the copy contains the exact original receipt.
	got, err := restored.Settle(e.binding, req)
	first.Duplicate = true
	if err != nil || !reflect.DeepEqual(got, first) {
		t.Fatalf("snapshot lost receipt format: %+v %v", got, err)
	}
	if err := restored.Update(func(tx *store.Tx) error {
		_, err := tx.BeginRestoreGeneration(store.RestorePoint{RestoreID: contract.NewID("mg")})
		return err
	}); err != nil {
		t.Fatal(err)
	}
	_, err = restored.Settle(e.binding, req)
	var api *contract.APIError
	if !errors.As(err, &api) || api.Details["reason"] != "stale_incarnation" {
		t.Fatalf("old settlement crossed restore: %v", err)
	}
	req.RestoreIncarnation = restored.Incarnation()
	req.SettledThrough = 5
	req.IdempotencyKey = contract.BoundedSettlementKey(5)
	req.Absent = []contract.AbsentInterval{{From: 5, To: 5, Reason: contract.AbsentLost}}
	if got, err := restored.Settle(e.binding, req); err != nil || got.ReplayFloor != 5 || got.Absent != 1 {
		t.Fatalf("new history could not reconcile: %+v %v", got, err)
	}
	if err := restored.View(func(tx *store.Tx) error {
		return tx.ForEach("settlement_keys", "", "", func(_ string, _ []byte) error { t.Error("bounded backup grew permanent retry rows"); return nil })
	}); err != nil {
		t.Fatal(err)
	}
}
