package store_test

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/drost-ai/sentry/internal/catalog/boltcat"
	"github.com/drost-ai/sentry/internal/migrate"
	"github.com/drost-ai/sentry/internal/store"
)

func TestLifecycleRecordCohortsSurviveBackupRestore(t *testing.T) {
	ctx := context.Background()
	x := store.NewTestEnv(t)
	s := x.Open(t)
	defer s.Close()
	ids := []string{store.CommitSensorForTest(t, s, 1), store.CommitSensorForTest(t, s, 2)}
	live := store.StageAndCommitForTest(t, s, 1, []byte("mixed legacy backup body")).EvidenceID
	_, _, _ = store.InstallRecordCohortForTest(t, s, ids)
	original := store.EnvelopeForTest(t, s, live)
	var before []store.MetadataRecord
	if err := s.View(func(tx *store.Tx) error {
		for _, id := range ids {
			r, err := tx.MetadataRecord(id)
			if err != nil {
				return err
			}
			before = append(before, r)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	backup := filepath.Join(t.TempDir(), "backup")
	if _, err := migrate.Backup(ctx, migrate.SnapshotSource{Store: s}, backup); err != nil {
		t.Fatal(err)
	}
	destination := filepath.Join(t.TempDir(), "restore")
	if err := os.MkdirAll(destination, 0700); err != nil {
		t.Fatal(err)
	}
	db, err := boltcat.Open(filepath.Join(destination, "catalog.db"))
	if err != nil {
		t.Fatal(err)
	}
	_, restored, _, err := migrate.RestoreCopy(ctx, backup, migrate.Destination{Backend: db, StateDir: destination, Discard: func(context.Context) error { return nil }, Open: func() (*store.Store, error) {
		return store.Open(store.Options{Dir: destination, KeyFile: x.KeyFile(), Installation: x.Installation(), Catalog: db})
	}})
	if err != nil {
		t.Fatal(err)
	}
	defer restored.Close()
	if err := restored.View(func(tx *store.Tx) error {
		for i, id := range ids {
			got, err := tx.MetadataRecord(id)
			if err != nil {
				return err
			}
			if got.Identity != before[i].Identity || got.Target != before[i].Target || got.Kind != before[i].Kind || !got.ObservedAt.Equal(before[i].ObservedAt) || got.RawExpiredAt == nil || !got.RawExpiredAt.Equal(*before[i].RawExpiredAt) || got.DerivedExpiredAt == nil || !got.DerivedExpiredAt.Equal(*before[i].DerivedExpiredAt) {
				return errors.New("cohort metadata changed on restore")
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if string(store.EnvelopeForTest(t, restored, live)) != string(original) {
		t.Fatal("legacy bytes changed")
	}
	store.NoProblemsForTest(t, restored)
}
