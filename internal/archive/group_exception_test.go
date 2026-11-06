package archive_test

import (
	"bytes"
	"errors"
	"testing"
	"time"

	"github.com/drost-ai/sentry/internal/archive"
	"github.com/drost-ai/sentry/internal/contract"
	"github.com/drost-ai/sentry/internal/store"
	"github.com/drost-ai/sentry/internal/work"
)

func protectedCopyFixture(t *testing.T) (*env, string, string, work.Lease, *archive.Custody) {
	e := newEnv(t, "local", archive.Config{SegmentMaxAge: time.Second, SegmentMaxRecords: 2, IndexedWork: true})
	if err := e.st.ConfigureEvidenceGroups(store.GroupRetention{BucketSeconds: 1, RawSeconds: 2, DerivedSeconds: 3, JournalSeconds: 10, HistorySeconds: 10, Slots: 64, MaxRecords: 100000, MaxSources: 8, MaxProtectedRecords: 32, MaxProtectedBytes: 16 << 20}); err != nil {
		t.Fatal(err)
	}
	e.st.AddArchiveOrphanWork(func(tx *store.Tx, id string) error {
		return work.Enqueue(tx, "copy-orphan", work.LaneBulk, id, e.now(), nil)
	})
	ids := sensorArchiveRecords(t, e, 2)
	lease := e.lease("first")
	e.advance(2 * time.Second)
	if err := e.step(lease); err != nil {
		t.Fatal(err)
	}
	before := e.custody(ids[0])
	if before == nil || before.State != contract.ArchiveCommitted {
		t.Fatal("source not committed", before)
	}
	var gid string
	if err := e.st.Update(func(tx *store.Tx) error {
		g, err := tx.EvidenceGroupFor(ids[0])
		if err != nil {
			return err
		}
		gid = g.ID
		return tx.ProtectGroupEvidence(ids[0], "hold", "one", true)
	}); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if err := e.st.Update(func(tx *store.Tx) error { return tx.SealEvidenceGroup(gid) }); err != nil {
			t.Fatal(err)
		}
	}
	e.advance(4 * time.Second)
	if err := e.st.Update(func(tx *store.Tx) error {
		r, err := tx.RetireEvidenceGroup(gid, func(*store.Tx) error { return nil })
		if r.Raw != 0 || r.Deferred != "protected_archive_copy" {
			t.Fatal("retirement did not await proof", r, err)
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
	c := e.custody(ids[0])
	if c.ReplacementSegment == "" || c.SegmentID != before.SegmentID || c.VersionID != before.VersionID || c.State != contract.ArchiveCommitted {
		t.Fatal("preparation withdrew or changed commitment", c)
	}
	return e, ids[0], gid, lease, before
}

func TestIsolatedCopyConflictPreservesSourceAndUsesNewKey(t *testing.T) {
	e, id, _, lease, before := protectedCopyFixture(t)
	first := e.segment(e.custody(id).ReplacementSegment)
	foreign := []byte("foreign object: do not replace or delete")
	v, err := e.writer.PutIfAbsent(ctx, first.ObjectKey, bytes.NewReader(foreign), int64(len(foreign)), "")
	if err != nil {
		t.Fatal(err)
	}
	if err := e.step(lease); err != nil {
		t.Fatal(err)
	}
	c := e.custody(id)
	if c.State != contract.ArchiveCommitted || c.SegmentID == before.SegmentID || c.SegmentID == first.ID || c.ReplacementSegment != "" || !c.Isolated || c.IsolationAttempts != 2 {
		t.Fatal("conflict not recovered safely", c)
	}
	if old := e.segment(first.ID); old.State != archive.StateConflict || old.ReplacedBy != c.SegmentID {
		t.Fatal("conflict history missing", old)
	}
	if got, err := e.reader.Head(ctx, first.ObjectKey, v.VersionID); err != nil || got.Size != int64(len(foreign)) {
		t.Fatal("foreign object changed", got, err)
	}
}

func TestIsolatedCopyLostCommitResponseRestartsWithoutProofGap(t *testing.T) {
	e, id, _, lease, before := protectedCopyFixture(t)
	stop := errors.New("stop before publication")
	e.ar.Faults = &archive.Faults{BeforeCommit: func() error { return stop }}
	if err := e.step(lease); err != nil {
		t.Fatal(err)
	}
	pending := e.custody(id)
	if pending.SegmentID != before.SegmentID || pending.VersionID != before.VersionID || pending.State != contract.ArchiveCommitted {
		t.Fatal("unproved replacement published", pending)
	}
	copyID := pending.ReplacementSegment
	if copy := e.segment(copyID); copy.State != archive.StateUploaded {
		t.Fatal("copy was not frozen after proof boundary", copy.State)
	}
	e.reopen()
	e.advance(time.Minute)
	if err := e.step(e.lease("restarted")); err != nil {
		t.Fatal(err)
	}
	got := e.custody(id)
	if got.SegmentID != copyID || got.State != contract.ArchiveCommitted || got.ReplacementSegment != "" {
		t.Fatal("restart did not reconcile exact copy", got)
	}
	if err := e.step(lease); !errors.Is(err, work.ErrLeaseLost) {
		t.Fatal("old worker committed after restart", err)
	}
}

func TestIsolatedCopyCancelledProtectionNeverPublishes(t *testing.T) {
	e, id, _, lease, before := protectedCopyFixture(t)
	e.ar.Faults = &archive.Faults{BeforeCommit: func() error { return errors.New("publication pause") }}
	if err := e.step(lease); err != nil {
		t.Fatal(err)
	}
	copyID := e.custody(id).ReplacementSegment
	if err := e.st.Update(func(tx *store.Tx) error { return tx.ReleaseGroupEvidence(id, "hold", "one") }); err != nil {
		t.Fatal(err)
	}
	e.ar.Faults = nil
	e.advance(time.Minute)
	if err := e.step(lease); err != nil {
		t.Fatal(err)
	}
	got := e.custody(id)
	copy := e.segment(copyID)
	if got.SegmentID != before.SegmentID || got.VersionID != before.VersionID || got.ReplacementSegment != "" || !copy.Unbound || copy.State != archive.StateCommitted {
		t.Fatal("cancelled copy replaced current proof", got, copy)
	}
	if err := e.st.View(func(tx *store.Tx) error {
		it, err := work.Get(tx, "copy-orphan", copyID)
		if it == nil {
			t.Fatal("unpublished object has no durable collection work")
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
}
