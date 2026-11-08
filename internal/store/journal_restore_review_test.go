package store_test

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"github.com/drost-ai/sentry/internal/catalog"
	"github.com/drost-ai/sentry/internal/catalog/boltcat"
	"github.com/drost-ai/sentry/internal/contract"
	"github.com/drost-ai/sentry/internal/migrate"
	"github.com/drost-ai/sentry/internal/store"
)

func TestReviewJournalCertificateBackupForks(t *testing.T) {
	x := store.NewTestEnv(t)
	s := x.Open(t)
	defer s.Close()
	cfg := store.GroupRetention{BucketSeconds: 1, RawSeconds: 60, DerivedSeconds: 60, JournalSeconds: 600, HistorySeconds: 180, Slots: 256, MaxRecords: 1, MaxSources: 8, MaxProtectedRecords: 16, MaxProtectedBytes: 1 << 20}
	if err := s.ConfigureEvidenceGroups(cfg); err != nil {
		t.Fatal(err)
	}
	for range 4 {
		if err := s.Update(func(tx *store.Tx) error {
			_, err := tx.AppendEvent(contract.Event{Type: "test.control", Target: "demo-web", Data: json.RawMessage(`{}`)})
			return err
		}); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.Update(func(tx *store.Tx) error { return tx.MaintainJournal(64) }); err != nil {
		t.Fatal(err)
	}
	if err := s.EnableGroupKeyRouting(); err != nil {
		t.Fatal(err)
	}
	var groups []store.JournalGroup
	if err := s.View(func(tx *store.Tx) error { var err error; groups, err = tx.JournalRangeCandidates("", 64); return err }); err != nil {
		t.Fatal(err)
	}
	certified := 0
	for _, g := range groups {
		p, err := s.PrepareJournalRange(t.Context(), g.ID)
		if err != nil {
			t.Fatal(err)
		}
		if p != nil {
			if err := s.PublishJournalRange(p, func(*store.Tx) error { return nil }); err != nil {
				t.Fatal(err)
			}
			certified++
		}
	}
	if certified == 0 {
		t.Fatal("fixture certified no real journal group")
	}
	want, _, _, _, err := s.ReadEvents(0, 100, 100, nil)
	if err != nil {
		t.Fatal(err)
	}
	backup := filepath.Join(t.TempDir(), "backup")
	if _, err := migrate.Backup(t.Context(), migrate.SnapshotSource{Store: s}, backup); err != nil {
		t.Fatal(err)
	}
	for _, fork := range []string{"one", "two"} {
		dir := filepath.Join(t.TempDir(), fork)
		if err := os.MkdirAll(dir, 0700); err != nil {
			t.Fatal(err)
		}
		db, err := boltcat.Open(filepath.Join(dir, "catalog.db"))
		if err != nil {
			t.Fatal(err)
		}
		_, restored, _, err := migrate.RestoreCopy(t.Context(), backup, migrate.Destination{Backend: db, StateDir: dir, Discard: func(context.Context) error { return nil }, Open: func() (*store.Store, error) {
			return store.Open(store.Options{Dir: dir, KeyFile: x.KeyFile(), Installation: x.Installation(), Catalog: db})
		}})
		if err != nil {
			t.Fatal(err)
		}
		if err := restored.EnableGroupKeyRouting(); err != nil {
			t.Fatal(err)
		}
		delayed, err := restored.PrepareJournalRange(t.Context(), groups[0].ID)
		if err != nil || delayed == nil {
			t.Fatal("restored binding did not require fresh certification", delayed, err)
		}
		if err := restored.Update(func(tx *store.Tx) error {
			_, err := tx.BeginRestoreGeneration(store.RestorePoint{RestoreID: "rs_journalreview_" + fork})
			return err
		}); err != nil {
			t.Fatal(err)
		}
		if err := restored.PublishJournalRange(delayed, func(*store.Tx) error { return nil }); !errors.Is(err, catalog.ErrGroupChanged) {
			t.Fatal("prepared discarded history published in fork", fork, err)
		}
		current, err := restored.PrepareJournalRange(t.Context(), groups[0].ID)
		if err != nil || current == nil {
			t.Fatal(current, err)
		}
		if err := restored.PublishJournalRange(current, func(*store.Tx) error { return nil }); err != nil {
			t.Fatal(err)
		}
		got, _, _, _, err := restored.ReadEvents(0, 100, 100, nil)
		if err != nil || !reflect.DeepEqual(got, want) {
			t.Fatal("journal events changed after actual backup/fork/recertification", fork, len(got), len(want), err)
		}
		if err := restored.Close(); err != nil {
			t.Fatal(err)
		}
	}
}
