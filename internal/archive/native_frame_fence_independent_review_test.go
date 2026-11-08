package archive_test

import (
	"bytes"
	"errors"
	"reflect"
	"testing"
	"time"

	"github.com/drost-ai/sentry/internal/archive"
	"github.com/drost-ai/sentry/internal/contract"
	"github.com/drost-ai/sentry/internal/store"
	"github.com/drost-ai/sentry/internal/work"
)

func reviewPauseFrameUploaded(t *testing.T, e *env, id string) (string, work.Lease) {
	t.Helper()
	pause := errors.New("review pause before current publication")
	e.ar.Faults = &archive.Faults{BeforeCommit: func() error { return pause }}
	e.advance(2 * time.Second)
	lease := e.lease("review-fence-current-owner")
	if err := e.step(lease); err != nil {
		t.Fatal(err)
	}
	c := e.custody(id)
	seg := e.segment(c.SegmentID)
	if seg == nil || seg.State != archive.StateUploaded {
		t.Fatal("fixture not uploaded", c, seg)
	}
	e.ar.Faults = nil
	return seg.ID, lease
}
func reviewActualReconcilerRequeue(t *testing.T, e *env, id string) {
	t.Helper()
	var encrypted []byte
	var group string
	if err := e.st.Update(func(tx *store.Tx) error {
		g, err := tx.EvidenceGroupFor(id)
		if err != nil {
			return err
		}
		if g != nil {
			group = g.RawID()
		}
		encrypted = bytes.Clone(tx.GetRaw("record_envelopes", id))
		if len(encrypted) == 0 {
			t.Fatal("local envelope absent")
		}
		return tx.Delete("record_envelopes", id)
	}); err != nil {
		t.Fatal(err)
	}
	lease, err := work.Acquire(e.st, archive.ReconcilerLease, "review-fence-reconciler", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if err := e.st.Update(func(tx *store.Tx) error {
		return work.Enqueue(tx, archive.QueueCustody, work.LaneControl, id, e.now(), map[string]bool{"local": true})
	}); err != nil {
		t.Fatal(err)
	}
	run := func() {
		t.Helper()
		var item *work.Item
		if err := e.st.View(func(tx *store.Tx) error {
			var err error
			item, err = work.Get(tx, archive.QueueCustody, id)
			return err
		}); err != nil {
			t.Fatal(err)
		}
		if err := e.ar.Reconcile(ctx, lease, *item); err != nil {
			t.Fatal(err)
		}
	}
	run()
	if c := e.custody(id); c.State != contract.ArchiveLost {
		t.Fatal("normal local-fault outcome absent", c)
	}
	if err := e.st.Update(func(tx *store.Tx) error {
		if group != "" {
			restore, err := tx.RouteGroup(group, "record_envelopes")
			if err != nil {
				return err
			}
			defer restore()
		}
		return tx.PutRaw("record_envelopes", id, encrypted)
	}); err != nil {
		t.Fatal(err)
	}
	run()
	if c := e.custody(id); c.State != contract.ArchivePending || c.SegmentID != "" || c.VersionID != "" {
		t.Fatal("normal verified-local requeue absent", c)
	}
}
func reviewFenceRows(t *testing.T, e *env, ids, segments []string) map[string]string {
	t.Helper()
	out := map[string]string{}
	if err := e.st.View(func(tx *store.Tx) error {
		for _, id := range ids {
			out["custody/"+id] = string(bytes.Clone(tx.GetRaw("custody", id)))
		}
		for _, id := range segments {
			out["segment/"+id] = string(bytes.Clone(tx.GetRaw("archive_segments", id)))
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	return out
}

func TestReviewFrameConflictPreservesNewAssignmentAndRequeuesOnlyOwnedMembers(t *testing.T) {
	e := newEnv(t, "local", archive.Config{IndexedWork: true, SegmentMaxAge: time.Second, SegmentMaxRecords: 256})
	reviewEnableGrouped(t, e)
	e.ar.EnableNativeFramePublicationExperiment()
	ids := sensorArchiveRecords(t, e, 65)
	old, lease := reviewPauseFrameUploaded(t, e, ids[0])
	oldSegment := e.segment(old)
	moved := oldSegment.Entries[40]
	reviewActualReconcilerRequeue(t, e, moved)
	newer, err := archive.ClaimRequeuedNativeForIndependentReview(e.ar, lease, moved)
	if err != nil {
		t.Fatal(err)
	}
	if newer == old || e.custody(moved).SegmentID != newer {
		t.Fatal("new current assignment not formed")
	}
	foreign := reviewFenceRows(t, e, []string{moved}, []string{newer})
	if err := archive.CommitNativeFrameForIndependentReview(e.ar, lease, old); err != nil {
		t.Fatal(err)
	}
	if e.segment(old).State != archive.StateConflict {
		t.Fatal("superseded segment not terminalized")
	}
	if !reflect.DeepEqual(foreign, reviewFenceRows(t, e, []string{moved}, []string{newer})) {
		t.Fatal("old publication/disposition changed new owner's exact metadata")
	}
	if err := e.st.View(func(tx *store.Tx) error {
		for _, id := range ids {
			c, err := archive.GetCustody(tx, id)
			if err != nil {
				return err
			}
			if c.State != contract.ArchivePending {
				t.Fatal("partial superseded publication", id, c.State)
			}
			if id == moved {
				continue
			}
			if c.SegmentID != "" || c.Dispatch != "retry" {
				t.Fatal("still-owned member not requeued", id, c)
			}
			item, err := work.Get(tx, archive.QueueRecords, id)
			if err != nil {
				return err
			}
			if item == nil {
				t.Fatal("still-owned member lost work", id)
			}
		}
		g, err := tx.EvidenceGroupFor(moved)
		if err != nil {
			return err
		}
		if g.PendingCustody != 65 {
			t.Fatal("conflict changed pending population", g.PendingCustody)
		}
		return tx.ValidateJournalAccounting()
	}); err != nil {
		t.Fatal(err)
	}
	before := reviewFenceRows(t, e, ids, []string{old, newer})
	if err := archive.ConflictNativeFrameForIndependentReview(e.ar, lease, old); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(before, reviewFenceRows(t, e, ids, []string{old, newer})) {
		t.Fatal("repeated terminal conflict changed metadata")
	}
}

func TestReviewFrameConflictRechecksLeaseAndPreservesCommittedTerminal(t *testing.T) {
	for _, terminal := range []bool{false, true} {
		t.Run(map[bool]string{false: "lease_lost_before_conflict", true: "already_committed"}[terminal], func(t *testing.T) {
			e := newEnv(t, "local", archive.Config{IndexedWork: true, SegmentMaxAge: time.Second})
			reviewEnableGrouped(t, e)
			ids := sensorArchiveRecords(t, e, 2)
			old, lease := reviewPauseFrameUploaded(t, e, ids[0])
			if terminal {
				if err := archive.CommitNativeFrameForIndependentReview(e.ar, lease, old); err != nil {
					t.Fatal(err)
				}
				if e.segment(old).State != archive.StateCommitted {
					t.Fatal("fixture not committed")
				}
				before := reviewFenceRows(t, e, ids, []string{old})
				if err := archive.ConflictNativeFrameForIndependentReview(e.ar, lease, old); err != nil {
					t.Fatal(err)
				}
				if !reflect.DeepEqual(before, reviewFenceRows(t, e, ids, []string{old})) {
					t.Fatal("conflict rewrote committed state")
				}
				return
			}
			reviewActualReconcilerRequeue(t, e, ids[0])
			before := reviewFenceRows(t, e, ids, []string{old})
			current, err := work.Takeover(e.st, archive.LeaseName, "review-fence-new-owner", time.Hour)
			if err != nil {
				t.Fatal(err)
			}
			if err := archive.ConflictNativeFrameForIndependentReview(e.ar, lease, old); !errors.Is(err, work.ErrLeaseLost) {
				t.Fatal("stale lease could terminalize old job", err)
			}
			if !reflect.DeepEqual(before, reviewFenceRows(t, e, ids, []string{old})) {
				t.Fatal("lost lease committed disposition")
			}
			if err := archive.ConflictNativeFrameForIndependentReview(e.ar, current, old); err != nil {
				t.Fatal(err)
			}
			if e.segment(old).State != archive.StateConflict || e.custody(ids[0]).SegmentID != "" || e.custody(ids[1]).SegmentID != "" {
				t.Fatal("current owner could not finish safe disposition")
			}
		})
	}
}

func TestReviewFrameSkippedMemberCannotStealNewAssignment(t *testing.T) {
	e := newEnv(t, "local", archive.Config{IndexedWork: true, SegmentMaxAge: time.Second})
	reviewEnableGrouped(t, e)
	ids := sensorArchiveRecords(t, e, 3)
	skipped := ids[0]
	var encrypted []byte
	var rawGroup string
	if err := e.st.Update(func(tx *store.Tx) error {
		g, err := tx.EvidenceGroupFor(skipped)
		if err != nil {
			return err
		}
		rawGroup = g.RawID()
		encrypted = bytes.Clone(tx.GetRaw("record_envelopes", skipped))
		return tx.Delete("record_envelopes", skipped)
	}); err != nil {
		t.Fatal(err)
	}
	old, lease := reviewPauseFrameUploaded(t, e, ids[1])
	seg := e.segment(old)
	found := false
	for _, r := range seg.Skipped {
		found = found || r.EvidenceID == skipped
	}
	if !found {
		t.Fatal("fixture did not skip missing local evidence", seg.Skipped)
	}
	if err := e.st.Update(func(tx *store.Tx) error {
		restore, err := tx.RouteGroup(rawGroup, "record_envelopes")
		if err != nil {
			return err
		}
		defer restore()
		return tx.PutRaw("record_envelopes", skipped, encrypted)
	}); err != nil {
		t.Fatal(err)
	}
	// Restore and requeue through the real reconciler before forming a new
	// assignment: a skipped row still belongs to its original segment.
	reviewActualReconcilerRequeue(t, e, skipped)
	newer, err := archive.ClaimRequeuedNativeForIndependentReview(e.ar, lease, skipped)
	if err != nil {
		t.Fatal(err)
	}
	before := reviewFenceRows(t, e, []string{skipped}, []string{newer})
	if err := archive.CommitNativeFrameForIndependentReview(e.ar, lease, old); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(before, reviewFenceRows(t, e, []string{skipped}, []string{newer})) {
		t.Fatal("old skipped-row cleanup changed current new assignment")
	}
	if e.segment(old).State != archive.StateCommitted {
		t.Fatal("remaining owned segment members did not commit")
	}
}
