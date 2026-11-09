package store_test

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/drost-ai/sentry/internal/catalog/boltcat"
	"github.com/drost-ai/sentry/internal/contract"
	"github.com/drost-ai/sentry/internal/migrate"
	"github.com/drost-ai/sentry/internal/store"
)

func TestNativeCommittedMembershipSurvivesRealPortableRestore(t *testing.T) {
	x := store.NewTestEnv(t)
	s := x.Open(t)
	defer s.Close()
	cfg := store.GroupRetention{CustodyMode: store.SealedGroupCustodyV1, ArchiveClass: "routine", BucketSeconds: 1, RawSeconds: 60, DerivedSeconds: 60, JournalSeconds: 600, HistorySeconds: 180, Slots: 256, MaxRecords: 100, MaxSources: 8, MaxProtectedRecords: 16, MaxProtectedBytes: 1 << 20}
	if err := s.ConfigureEvidenceGroups(cfg); err != nil {
		t.Fatal(err)
	}
	id := store.CommitSensorForTest(t, s, 1)
	var group string
	if err := s.View(func(tx *store.Tx) error {
		g, err := tx.EvidenceGroupFor(id)
		if err != nil {
			return err
		}
		group = g.ID
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	time.Sleep(time.Second)
	for range 2 {
		if err := s.Update(func(tx *store.Tx) error { _, err := tx.SealEvidenceGroups(64); return err }); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.SealGroupCustody(context.Background(), group); err != nil {
		t.Fatal(err)
	}
	claim, err := s.PrepareCustodyClaim(context.Background(), group, contract.NewID("sg"), 1)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Update(func(tx *store.Tx) error { return tx.ApplyCustodyClaim(claim, func(*store.Tx) error { return nil }) }); err != nil {
		t.Fatal(err)
	}
	proof := store.CustodyObjectProof{Segment: claim.Reference().Segment, ObjectVersion: "object", ObjectSHA256: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", ManifestVersion: "manifest", ManifestSHA256: "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"}
	pub, err := s.PrepareCustodyPublication(context.Background(), proof, []store.CustodyClaimReference{claim.Reference()})
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Update(func(tx *store.Tx) error {
		return tx.PublishNativeCustody(pub, func(*store.Tx, store.CustodyObjectProof) error { return nil }, func(_ *store.Tx, _ time.Time, emit store.NativeCustodyFrameWriter) error {
			return emit(group, []string{id})
		})
	}); err != nil {
		t.Fatal(err)
	}
	var root string
	if err := s.View(func(tx *store.Tx) error {
		h, err := tx.GroupCustodySeal(group)
		if err != nil {
			return err
		}
		root = h.MAC
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	backup := filepath.Join(t.TempDir(), "portable")
	if _, err := migrate.Backup(context.Background(), migrate.SnapshotSource{Store: s}, backup); err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(t.TempDir(), "restored")
	if err := os.MkdirAll(dir, 0700); err != nil {
		t.Fatal(err)
	}
	db, err := boltcat.Open(filepath.Join(dir, "catalog.db"))
	if err != nil {
		t.Fatal(err)
	}
	_, restored, _, err := migrate.RestoreCopy(context.Background(), backup, migrate.Destination{Backend: db, StateDir: dir, Open: func() (*store.Store, error) {
		return store.Open(store.Options{Dir: dir, KeyFile: x.KeyFile(), Installation: x.Installation(), Catalog: db})
	}, Discard: func(context.Context) error { return nil }})
	if err != nil {
		t.Fatal(err)
	}
	defer restored.Close()
	if err := restored.Update(func(tx *store.Tx) error {
		_, err := tx.BeginRestoreGeneration(store.RestorePoint{RestoreID: "rs_native_portable"})
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if err := restored.View(func(tx *store.Tx) error {
		h, err := tx.GroupCustodySeal(group)
		if err != nil {
			return err
		}
		if h.MAC != root {
			t.Fatal("restore resigned immutable admission root")
		}
		c, handled, err := tx.ResolveNativeCustody(id)
		if err != nil {
			return err
		}
		if !handled || c.State != contract.ArchiveCommitted || c.VersionID != proof.ObjectVersion {
			t.Fatal("restored committed custody changed", c)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}
