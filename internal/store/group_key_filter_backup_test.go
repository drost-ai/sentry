package store_test

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/drost-ai/sentry/internal/catalog"
	"github.com/drost-ai/sentry/internal/catalog/boltcat"
	"github.com/drost-ai/sentry/internal/migrate"
	"github.com/drost-ai/sentry/internal/store"
)

func TestCertifiedMembershipSurvivesRealBackupAndForkedRestores(t *testing.T) {
	x := store.NewTestEnv(t)
	s := x.Open(t)
	defer s.Close()
	cfg := store.GroupRetention{BucketSeconds: 1, RawSeconds: 60, DerivedSeconds: 60, JournalSeconds: 600, HistorySeconds: 180, Slots: 256, MaxRecords: 1, MaxSources: 8, MaxProtectedRecords: 16, MaxProtectedBytes: 1 << 20}
	if err := s.ConfigureEvidenceGroups(cfg); err != nil {
		t.Fatal(err)
	}
	ids := []string{store.CommitSensorForTest(t, s, 1), store.CommitSensorForTest(t, s, 2), store.CommitSensorForTest(t, s, 3)}
	if err := s.EnableGroupKeyRouting(); err != nil {
		t.Fatal(err)
	}
	var groups []string
	if err := s.Update(func(tx *store.Tx) error {
		for _, id := range ids[:2] {
			group, err := tx.EvidenceGroupFor(id)
			if err != nil {
				return err
			}
			groups = append(groups, group.ID)
			if err := tx.SealEvidenceGroup(group.ID); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	prepared, err := s.PrepareGroupKeyFilter(t.Context(), groups[0])
	if err != nil || prepared == nil {
		t.Fatal(prepared, err)
	}
	if err := s.PublishGroupKeyFilter(prepared, func(*store.Tx) error { return nil }); err != nil {
		t.Fatal(err)
	}
	delayed, err := s.PrepareGroupKeyFilter(t.Context(), groups[1])
	if err != nil || delayed == nil {
		t.Fatal(delayed, err)
	}
	original := store.EnvelopeForTest(t, s, ids[0])
	backup := filepath.Join(t.TempDir(), "backup")
	if _, err := migrate.Backup(t.Context(), migrate.SnapshotSource{Store: s}, backup); err != nil {
		t.Fatal(err)
	}
	for _, restoreID := range []string{"rs_keyfilterforkone", "rs_keyfilterforktwo"} {
		dir := filepath.Join(t.TempDir(), restoreID)
		if err := os.MkdirAll(dir, 0o700); err != nil {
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
		if err := restored.Update(func(tx *store.Tx) error {
			_, err := tx.BeginRestoreGeneration(store.RestorePoint{RestoreID: restoreID})
			return err
		}); err != nil {
			t.Fatal(err)
		}
		if err := restored.EnableGroupKeyRouting(); err != nil {
			t.Fatal(err)
		}
		if err := restored.PublishGroupKeyFilter(delayed, func(*store.Tx) error { return nil }); !errors.Is(err, catalog.ErrGroupChanged) {
			t.Fatal("discarded-history prepared filter published after restore", err)
		}
		if got := store.EnvelopeForTest(t, restored, ids[0]); !bytes.Equal(got, original) {
			t.Fatal("restored routing changed authenticated evidence")
		}
		for _, group := range groups {
			p, err := restored.PrepareGroupKeyFilter(t.Context(), group)
			if err != nil || p == nil {
				t.Fatal("restored group was not eligible for current certification", group, err)
			}
			if err := restored.PublishGroupKeyFilter(p, func(*store.Tx) error { return nil }); err != nil {
				t.Fatal(err)
			}
		}
		if got := store.EnvelopeForTest(t, restored, ids[0]); !bytes.Equal(got, original) {
			t.Fatal("recertification changed restored evidence")
		}
		store.NoProblemsForTest(t, restored)
		if err := restored.Close(); err != nil {
			t.Fatal(err)
		}
	}
}
