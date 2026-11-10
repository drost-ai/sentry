package retention_test

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/drost-ai/sentry/internal/archive"
	"github.com/drost-ai/sentry/internal/archive/objstore"
	"github.com/drost-ai/sentry/internal/catalog/boltcat"
	"github.com/drost-ai/sentry/internal/contract"
	"github.com/drost-ai/sentry/internal/migrate"
	"github.com/drost-ai/sentry/internal/retention"
	"github.com/drost-ai/sentry/internal/store"
	"github.com/drost-ai/sentry/internal/work"
)

func verifyNativeOrphanPortableOrigin(t *testing.T, e *env, id string) {
	t.Helper()
	backup := filepath.Join(t.TempDir(), "backup")
	if _, err := migrate.Backup(ctx, migrate.SnapshotSource{Store: e.st, Archive: archive.BackupFacts, Validate: func(tx *store.Tx) error {
		if err := retention.CheckMetadata(tx); err != nil {
			return err
		}
		seg, err := archive.GetSegment(tx, id)
		if err != nil {
			return err
		}
		return archive.ValidateNativeOrphan(tx, seg)
	}}, backup); err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(t.TempDir(), "restored")
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	db, err := boltcat.Open(filepath.Join(dir, "catalog.db"))
	if err != nil {
		t.Fatal(err)
	}
	_, restored, _, err := migrate.RestoreCopy(ctx, backup, migrate.Destination{Backend: db, StateDir: dir, Open: func() (*store.Store, error) {
		return store.Open(store.Options{Dir: dir, KeyFile: e.keyFile, Installation: inst, Catalog: db, Clock: e.now})
	}})
	if err != nil {
		db.Close()
		t.Fatal(err)
	}
	defer restored.Close()
	if err := restored.Update(func(tx *store.Tx) error {
		_, err := tx.BeginRestoreGeneration(store.RestorePoint{RestoreID: "rs_native_orphan_origin"})
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if err := restored.View(func(tx *store.Tx) error {
		seg, err := archive.GetSegment(tx, id)
		if err != nil {
			return err
		}
		if err := archive.ValidateNativeOrphan(tx, seg); err != nil {
			return err
		}
		if seg.NativeOrphan.History == tx.ArchivePlacementHistory() {
			t.Fatal("restore did not create a distinct current history")
		}
		changed := *seg
		proof := *seg.NativeOrphan
		changed.NativeOrphan = &proof
		proof.History = tx.ArchivePlacementHistory()
		if err := archive.ValidateNativeOrphan(tx, &changed); !errors.Is(err, store.ErrIntegrity) {
			t.Fatal("rewriting restored disposition origin was accepted", err)
		}
		return nil
	}); err != nil {
		t.Fatal("portable restore lost authenticated unpublished disposition", err)
	}
}

func TestNativeForeignManifestConflictGrantsNoRemoteDeletion(t *testing.T) {
	e := newEnv(t)
	e.journal = store.JournalLimits{RetainSeconds: 600}
	e.reopen()
	cfg := store.GroupRetention{BucketSeconds: 10, RawSeconds: 60, DerivedSeconds: 60, JournalSeconds: 600, HistorySeconds: 600, Slots: 256, MaxRecords: 100000, MaxSources: 8, MaxProtectedRecords: 16, MaxProtectedBytes: 16 << 20, CustodyMode: store.SealedGroupCustodyV1, ArchiveClass: e.ar.Config().Class, CustodyOverdueNanos: int64(e.ar.Config().OverdueAfter), ArchiveMaxRecords: 256}
	if err := e.st.ConfigureEvidenceGroups(cfg); err != nil {
		t.Fatal(err)
	}
	e.apply(e.spec(time.Minute, time.Minute))
	_, _, ids := costSensors(t, e, 2)
	foreign := []byte("a different manifest must remain quarantined")
	var original *archive.Segment
	var foreignVersion, originalVersion string
	e.ar.Faults = &archive.Faults{AfterUpload: func() error {
		if original != nil {
			return nil
		}
		if err := e.st.View(func(tx *store.Tx) error {
			c, err := archive.GetCustody(tx, ids[0])
			if err != nil {
				return err
			}
			original, err = archive.GetSegment(tx, c.SegmentID)
			return err
		}); err != nil {
			return err
		}
		object, err := e.reader.Head(ctx, original.ObjectKey, "")
		if err != nil {
			return err
		}
		originalVersion = object.VersionID
		manifest, err := e.writer.PutIfAbsent(ctx, original.ManifestKey, bytes.NewReader(foreign), int64(len(foreign)), objstore.Checksum(foreign))
		foreignVersion = manifest.VersionID
		return err
	}}
	e.archiveAll()
	lease, err := work.Acquire(e.st, archive.LeaseName, "archiver-test", 365*24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	for range 3 {
		if err := e.ar.Step(ctx, lease); err != nil {
			t.Fatal(err)
		}
	}
	if original == nil || originalVersion == "" || foreignVersion == "" {
		t.Fatal("foreign manifest boundary was not reached")
	}
	var item *work.Item
	if err := e.st.Update(func(tx *store.Tx) error {
		seg, err := archive.GetSegment(tx, original.ID)
		if err != nil {
			return err
		}
		if seg.State != archive.StateConflict || seg.NativeOrphan != nil {
			t.Fatal("foreign manifest received an unpublished deletion disposition", seg)
		}
		if err := work.Enqueue(tx, retention.Queue, work.LaneBulk, "s:"+original.ID, e.now(), nil); err != nil {
			return err
		}
		item, err = work.Get(tx, retention.Queue, "s:"+original.ID)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	collector, err := work.Acquire(e.st, retention.LeaseName, "retention-test", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if err := e.ret.Handle(ctx, collector, *item); !errors.Is(err, store.ErrIntegrity) {
		t.Fatal("generic conflict was treated as permission to delete unknown versions", err)
	}
	for _, object := range []struct{ key, version string }{{original.ObjectKey, originalVersion}, {original.ManifestKey, foreignVersion}} {
		if _, err := e.reader.Head(ctx, object.key, object.version); err != nil {
			t.Fatal("unknown conflict versions were deleted", err)
		}
	}
}

// A sparse change after verified upload cancels the original native grant.
// Its exact object/manifest versions must be reclaimed without waiting for
// current evidence to expire, and without touching the replacement commitment.
func TestCancelledVerifiedNativeSegmentReclaimsOnlyUnpublishedVersions(t *testing.T) {
	e := newEnv(t)
	e.journal = store.JournalLimits{RetainSeconds: 600}
	e.reopen()
	cfg := store.GroupRetention{BucketSeconds: 10, RawSeconds: 60, DerivedSeconds: 60, JournalSeconds: 600, HistorySeconds: 600, Slots: 256, MaxRecords: 100000, MaxSources: 8, MaxProtectedRecords: 16, MaxProtectedBytes: 16 << 20, CustodyMode: store.SealedGroupCustodyV1, ArchiveClass: e.ar.Config().Class, CustodyOverdueNanos: int64(e.ar.Config().OverdueAfter), ArchiveMaxRecords: 256}
	if err := e.st.ConfigureEvidenceGroups(cfg); err != nil {
		t.Fatal(err)
	}
	e.apply(e.spec(time.Minute, time.Minute))
	_, _, ids := costSensors(t, e, 2)
	var abandoned *archive.Segment
	var manifestVersion string
	e.ar.Faults = &archive.Faults{BeforeCommit: func() error {
		if abandoned != nil {
			return nil
		}
		if err := e.st.View(func(tx *store.Tx) error {
			c, err := archive.GetCustody(tx, ids[0])
			if err != nil {
				return err
			}
			abandoned, err = archive.GetSegment(tx, c.SegmentID)
			return err
		}); err != nil {
			return err
		}
		manifest, err := e.reader.Head(ctx, abandoned.ManifestKey, "")
		if err != nil {
			return err
		}
		manifestVersion = manifest.VersionID
		return e.st.Update(func(tx *store.Tx) error {
			c, err := archive.GetCustody(tx, ids[0])
			if err != nil {
				return err
			}
			return archive.AppendRevision(tx, c, contract.ArchiveOverdue, contract.CustodyOverdue, c.SegmentID, "sparse mutation after verified manifest")
		})
	}}
	e.archiveAll()
	e.advance(time.Minute + time.Second)
	lease, err := work.Acquire(e.st, archive.LeaseName, "archiver-test", 365*24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	for range 5 {
		if err := e.ar.Step(ctx, lease); err != nil {
			t.Fatal(err)
		}
		e.advance(time.Minute + time.Second)
	}
	if abandoned == nil || abandoned.MemberIndex != 2 || abandoned.VersionID == "" || manifestVersion == "" {
		t.Fatal("fixture did not conflict after the actual verified upload", abandoned)
	}
	replacement := e.segmentOf(ids[0])
	if replacement == nil || replacement.ID == abandoned.ID || replacement.State != archive.StateCommitted {
		t.Fatal("fixture did not retain a replacement commitment", replacement)
	}
	if err := e.st.Update(func(tx *store.Tx) error {
		if err := tx.ProtectGroupEvidence(ids[0], "hold", "replacement-must-survive", true); err != nil {
			return err
		}
		// Also force the exact old item on pre-fix code, so absence of an
		// enqueue cannot hide an independently broken collector predicate.
		return work.Enqueue(tx, retention.Queue, work.LaneBulk, "s:"+abandoned.ID, e.now(), nil)
	}); err != nil {
		t.Fatal(err)
	}
	var original *archive.Segment
	var item *work.Item
	if err := e.st.View(func(tx *store.Tx) error {
		var err error
		original, err = archive.GetSegment(tx, abandoned.ID)
		if err != nil {
			return err
		}
		item, err = work.Get(tx, retention.Queue, "s:"+abandoned.ID)
		return err
	}); err != nil || original == nil || original.NativeOrphan == nil || item == nil {
		t.Fatal("verified conflict did not atomically retain its signed deletion handoff", err)
	}
	collector, err := work.Acquire(e.st, retention.LeaseName, "retention-test", 365*24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name   string
		change func(*archive.Segment)
	}{
		{"no-disposition", func(s *archive.Segment) { s.NativeOrphan = nil }},
		{"forged-unbound-flag", func(s *archive.Segment) { s.NativeOrphan = nil; s.Unbound = true }},
		{"object-version", func(s *archive.Segment) { s.VersionID = "unrelated-version" }},
		{"manifest-version", func(s *archive.Segment) { s.ManifestVer = "unrelated-manifest" }},
		{"object-key", func(s *archive.Segment) { s.ObjectKey += "-other" }},
		{"manifest-digest", func(s *archive.Segment) { s.ManifestSum = "bad" }},
		{"catalog", func(s *archive.Segment) { s.NativeOrphan.Catalog += "-other" }},
		{"history", func(s *archive.Segment) { s.NativeOrphan.History += "-other" }},
		{"mac", func(s *archive.Segment) { s.NativeOrphan.MAC = "" }},
		{"membership", func(s *archive.Segment) { s.Entries[0] = s.Entries[1] }},
		{"committed", func(s *archive.Segment) { at := e.now(); s.CommittedAt = &at }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			raw, err := json.Marshal(original)
			if err != nil {
				t.Fatal(err)
			}
			var changed archive.Segment
			if err := json.Unmarshal(raw, &changed); err != nil {
				t.Fatal(err)
			}
			tc.change(&changed)
			if err := e.st.Update(func(tx *store.Tx) error { return tx.Put("archive_segments", abandoned.ID, changed) }); err != nil {
				t.Fatal(err)
			}
			defer func() {
				if err := e.st.Update(func(tx *store.Tx) error { return tx.Put("archive_segments", abandoned.ID, original) }); err != nil {
					t.Fatal(err)
				}
			}()
			if err := e.ret.Handle(ctx, collector, *item); !errors.Is(err, store.ErrIntegrity) {
				t.Fatal("tampered unpublished disposition admitted deletion", err)
			}
			if tc.name == "mac" {
				if err := e.st.View(func(tx *store.Tx) error {
					problems, err := archive.ValidateIndexes(tx, 16)
					if err != nil {
						return err
					}
					found := false
					for _, problem := range problems {
						found = found || problem.Check == "archive_unpublished_disposition"
					}
					if !found {
						t.Fatal("integrity validation ignored corrupted orphan permission", problems)
					}
					return nil
				}); err != nil {
					t.Fatal(err)
				}
			}
			if _, err := e.reader.Head(ctx, abandoned.ObjectKey, abandoned.VersionID); err != nil {
				t.Fatal("rejected disposition had an object-store effect", err)
			}
		})
	}
	t.Run("current-custody-reference", func(t *testing.T) {
		var saved *archive.Custody
		if err := e.st.Update(func(tx *store.Tx) error {
			var err error
			saved, err = archive.GetCustody(tx, ids[0])
			if err != nil {
				return err
			}
			changed := *saved
			changed.SegmentID = abandoned.ID
			return tx.Put("custody", ids[0], changed)
		}); err != nil {
			t.Fatal(err)
		}
		defer func() {
			if err := e.st.Update(func(tx *store.Tx) error { return tx.Put("custody", ids[0], saved) }); err != nil {
				t.Fatal(err)
			}
		}()
		if err := e.ret.Handle(ctx, collector, *item); !errors.Is(err, store.ErrIntegrity) {
			t.Fatal("current custody reference was bypassed", err)
		}
		if _, err := e.reader.Head(ctx, abandoned.ObjectKey, abandoned.VersionID); err != nil {
			t.Fatal("blocked current reference had an object-store effect", err)
		}
	})
	verifyNativeOrphanPortableOrigin(t, e, abandoned.ID)
	e.run()
	for _, object := range []struct{ key, version string }{{abandoned.ObjectKey, abandoned.VersionID}, {abandoned.ManifestKey, manifestVersion}} {
		if _, err := e.reader.Head(ctx, object.key, object.version); !errors.Is(err, objstore.ErrNotFound) {
			t.Fatal("cancelled verified native segment retained its unpublished exact version", object.key, err)
		}
	}
	if _, err := e.reader.Head(ctx, replacement.ObjectKey, replacement.VersionID); err != nil {
		t.Fatal("orphan cleanup touched the held replacement", err)
	}
	for _, id := range ids {
		if _, _, err := e.st.RawSensorRecord(id); err != nil {
			t.Fatal("orphan cleanup lost live evidence", id, err)
		}
	}
	e.advance(11 * time.Minute)
	for range 12 {
		resourceStep(t, e)
		e.advance(time.Second)
	}
	if err := e.st.View(func(tx *store.Tx) error {
		seg, err := archive.GetSegment(tx, abandoned.ID)
		if err == nil && seg != nil {
			t.Fatal("completed orphan resource history never expired", seg.ID)
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
}
