package store_test

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/drost-ai/sentry/internal/catalog/boltcat"
	"github.com/drost-ai/sentry/internal/migrate"
	"github.com/drost-ai/sentry/internal/store"
)

func TestSharedEnvelopesSurviveRealBackupRestore(t *testing.T) {
	x := store.NewTestEnv(t)
	s := x.Open(t)
	defer s.Close()
	legacy := store.CommitSensorForTest(t, s, 1)
	store.EnableSharedPayloadsForTest(s)
	ids := []string{legacy, store.CommitSensorForTest(t, s, 2), store.CommitSensorForTest(t, s, 3), store.StageAndCommitForTest(t, s, 1, []byte("HTTP bodies keep their existing full capture")).EvidenceID}
	ids = append(ids, store.StageInlineAndCommitForTest(t, s, 20, []byte("actual shared body copied and restored")).EvidenceID)
	want := map[string][]byte{}
	for _, id := range ids {
		want[id] = store.EnvelopeForTest(t, s, id)
	}
	dir := filepath.Join(t.TempDir(), "backup")
	manifest, err := migrate.Backup(context.Background(), migrate.SnapshotSource{Store: s}, dir)
	if err != nil {
		t.Fatal(err)
	}
	if manifest.BlobFiles < 3 {
		t.Fatal("shared envelope files not included in backup", manifest.BlobFiles)
	}
	dst := filepath.Join(t.TempDir(), "restored")
	if err := os.MkdirAll(dst, 0700); err != nil {
		t.Fatal(err)
	}
	db, err := boltcat.Open(filepath.Join(dst, "catalog.db"))
	if err != nil {
		t.Fatal(err)
	}
	_, restored, _, err := migrate.RestoreCopy(context.Background(), dir, migrate.Destination{Backend: db, StateDir: dst, Discard: func(context.Context) error { return nil }, Open: func() (*store.Store, error) {
		return store.Open(store.Options{Dir: dst, KeyFile: x.KeyFile(), Installation: x.Installation(), Catalog: db})
	}})
	if err != nil {
		t.Fatal(err)
	}
	defer restored.Close()
	for _, id := range ids {
		if got := store.EnvelopeForTest(t, restored, id); !bytes.Equal(got, want[id]) {
			t.Fatal("restored shared envelope differs", id)
		}
	}
	store.NoProblemsForTest(t, restored)
}
