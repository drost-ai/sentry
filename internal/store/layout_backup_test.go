package store_test

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/drost-ai/sentry/internal/catalog/boltcat"
	"github.com/drost-ai/sentry/internal/migrate"
	"github.com/drost-ai/sentry/internal/store"
)

// TestLayoutMigrationThroughBackupAndRestore (KS-19 Q-01 R1): a backup
// taken while schema-2 rows are partly migrated, and one taken after the
// migration completed, restore into fresh catalogs that read every record
// byte-identically; a restored partial migration resumes and completes
// there. Completed tombstones of HTTP and sensor records, expired before
// and after the upgrade, stay expired and valid throughout (QR2-01). Runs
// on the configured catalog (SENTRY_TEST_CATALOG=postgresql).
func TestLayoutMigrationThroughBackupAndRestore(t *testing.T) {
	x := store.NewTestEnv(t)
	s := x.Open(t)
	var ids []string
	for i := uint64(1); i <= 4; i++ {
		ids = append(ids, store.StageAndCommitForTest(t, s, i, []byte("backup body")).EvidenceID)
	}
	for i := uint64(1); i <= 3; i++ {
		ids = append(ids, store.CommitSensorForTest(t, s, i))
	}
	want := map[string][]byte{}
	for _, id := range ids {
		want[id] = store.EnvelopeForTest(t, s, id)
	}
	expire := func(s *store.Store, ids ...string) {
		t.Helper()
		if err := s.Update(func(tx *store.Tx) error {
			for _, id := range ids {
				if _, err := tx.ExpireRaw(id, "retention_policy"); err != nil {
					return err
				}
				if err := tx.ExpireDerived(id, "retention_policy"); err != nil {
					return err
				}
			}
			return nil
		}); err != nil {
			t.Fatal(err)
		}
	}
	gone := []string{store.StageAndCommitForTest(t, s, 20, []byte("gone")).EvidenceID, store.CommitSensorForTest(t, s, 20)}
	expire(s, gone...)
	store.DemoteForTest(t, s, ids...)
	old := []string{store.StageAndCommitForTest(t, s, 21, []byte("old")).EvidenceID, store.CommitSensorForTest(t, s, 21)}
	store.DemoteForTest(t, s, old...)
	expire(s, old...)
	gone = append(gone, old...)
	s.Close()
	s = x.Open(t)
	defer s.Close()
	if n, done, err := s.MigrateRecordLayout(store.LayoutBudget{Records: 2, Bytes: 1 << 20, Scan: 2}); n == 0 || done || err != nil {
		t.Fatalf("partial step: %d %v %v", n, done, err)
	}
	newID := store.StageAndCommitForTest(t, s, 10, []byte("split after the upgrade")).EvidenceID
	want[newID] = store.EnvelopeForTest(t, s, newID)
	ids = append(ids, newID)
	newGone := store.StageAndCommitForTest(t, s, 22, []byte("gone after the upgrade")).EvidenceID
	expire(s, newGone)
	gone = append(gone, newGone)
	expired := func(s *store.Store, stage string) {
		t.Helper()
		for _, id := range gone {
			if _, _, err := s.RawRecord(id); errors.Is(err, store.ErrExpired) {
				continue
			}
			if _, _, err := s.RawSensorRecord(id); !errors.Is(err, store.ErrExpired) {
				t.Fatalf("%s: tombstone %s reads: %v", stage, id, err)
			}
		}
	}
	expired(s, "before backup")

	ctx := context.Background()
	for _, stage := range []string{"partial", "complete"} {
		if stage == "complete" {
			for {
				_, done, err := s.MigrateRecordLayout(store.DefaultLayoutBudget)
				if err != nil {
					t.Fatal(err)
				}
				if done {
					break
				}
			}
		}
		dir := filepath.Join(t.TempDir(), "backup")
		if _, err := migrate.Backup(ctx, migrate.SnapshotSource{Store: s}, dir); err != nil {
			t.Fatalf("%s backup: %v", stage, err)
		}
		dst := filepath.Join(t.TempDir(), "restored")
		if err := os.MkdirAll(dst, 0o700); err != nil {
			t.Fatal(err)
		}
		bc, err := boltcat.Open(filepath.Join(dst, "catalog.db"))
		if err != nil {
			t.Fatal(err)
		}
		_, rs, _, err := migrate.RestoreCopy(ctx, dir, migrate.Destination{Backend: bc, StateDir: dst,
			Discard: func(context.Context) error { return nil },
			Open: func() (*store.Store, error) {
				return store.Open(store.Options{Dir: dst, KeyFile: x.KeyFile(), Installation: x.Installation(), Catalog: bc})
			}})
		if err != nil {
			t.Fatalf("%s restore: %v", stage, err)
		}
		for _, id := range ids {
			if got := store.EnvelopeForTest(t, rs, id); !bytes.Equal(got, want[id]) {
				t.Fatalf("%s restore: %s reads differently", stage, id)
			}
		}
		st, err := rs.LayoutStatus()
		if err != nil || st.Complete != (stage == "complete") {
			t.Fatalf("%s restore status %+v %v", stage, st, err)
		}
		for !st.Complete {
			if _, _, err := rs.MigrateRecordLayout(store.DefaultLayoutBudget); err != nil {
				t.Fatal(err)
			}
			if st, err = rs.LayoutStatus(); err != nil {
				t.Fatal(err)
			}
		}
		for _, id := range ids {
			if got := store.EnvelopeForTest(t, rs, id); !bytes.Equal(got, want[id]) {
				t.Fatalf("%s restore, migrated: %s reads differently", stage, id)
			}
		}
		expired(rs, stage+" restore")
		store.NoProblemsForTest(t, rs)
		rs.Close()
	}
}
