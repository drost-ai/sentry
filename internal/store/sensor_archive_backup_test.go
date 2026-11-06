package store_test

import (
	"context"
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"github.com/drost-ai/sentry/internal/catalog/boltcat"
	"github.com/drost-ai/sentry/internal/migrate"
	"github.com/drost-ai/sentry/internal/store"
)

func TestSensorCustodyProjectionSurvivesBackupRestore(t *testing.T) {
	ctx := context.Background()
	x := store.NewTestEnv(t)
	s := x.Open(t)
	defer s.Close()
	store.CommitSensorForTest(t, s, 1)
	id := store.CommitLinkedSensorForTest(t, s, 2)
	before, found, err := s.SensorObservation(id)
	if err != nil || !found {
		t.Fatal(found, err)
	}
	original := store.EnvelopeForTest(t, s, id)
	backup := filepath.Join(t.TempDir(), "backup")
	if _, err := migrate.Backup(ctx, migrate.SnapshotSource{Store: s}, backup); err != nil {
		t.Fatal(err)
	}
	dest := filepath.Join(t.TempDir(), "restored")
	if err := os.MkdirAll(dest, 0o700); err != nil {
		t.Fatal(err)
	}
	db, err := boltcat.Open(filepath.Join(dest, "catalog.db"))
	if err != nil {
		t.Fatal(err)
	}
	_, restored, _, err := migrate.RestoreCopy(ctx, backup, migrate.Destination{Backend: db, StateDir: dest, Discard: func(context.Context) error { return nil }, Open: func() (*store.Store, error) {
		return store.Open(store.Options{Dir: dest, KeyFile: x.KeyFile(), Installation: x.Installation(), Catalog: db})
	}})
	if err != nil {
		t.Fatal(err)
	}
	defer restored.Close()
	after, found, err := restored.SensorObservation(id)
	if err != nil || !found || !reflect.DeepEqual(before, after) {
		t.Fatal("custody projection changed across restore", before, after, err)
	}
	if string(store.EnvelopeForTest(t, restored, id)) != string(original) {
		t.Fatal("raw source changed")
	}
	store.NoProblemsForTest(t, restored)
}
