package archive_test

import (
	"github.com/drost-ai/sentry/internal/archive"
	"github.com/drost-ai/sentry/internal/contract"
	"github.com/drost-ai/sentry/internal/store"
	"github.com/drost-ai/sentry/internal/work"
	"reflect"
	"testing"
	"time"
)

func TestReviewFastNativeFramesRollbackForLateLegacyNewOwner(t *testing.T) {
	e := newEnv(t, "local", archive.Config{IndexedWork: true, SegmentMaxAge: time.Second, SegmentMaxRecords: 256})
	reviewEnableGrouped(t, e)
	e.ar.EnableNativeFramePublicationExperiment()
	ordered, native := reviewMixedFrameMembers(t, e)
	late := e.commit("/late-legacy-owner", []byte("real late HTTP custody member"))
	ordered = append(ordered, late)
	old, lease := reviewPauseFrameUploaded(t, e, native[0])
	if !reflect.DeepEqual(e.segment(old).Entries, ordered) {
		t.Fatal("legacy victim does not follow all native frames")
	}
	reviewActualReconcilerRequeue(t, e, late)
	newer, err := archive.ClaimRequeuedNativeForIndependentReview(e.ar, lease, late)
	if err != nil {
		t.Fatal(err)
	}
	before := reviewFenceRows(t, e, []string{late}, []string{newer})
	if err := e.st.View(func(tx *store.Tx) error {
		seg, err := archive.GetSegment(tx, old)
		if err != nil {
			return err
		}
		n, f, err := archive.NativeFramePlanForIndependentReview(e.ar, tx, seg, e.now())
		if err != nil || n != 65 || f != 5 {
			t.Fatal("late legacy assignment must retain true fast-plan eligibility", n, f, err)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if err := archive.CommitNativeFrameForIndependentReview(e.ar, lease, old); err != nil {
		t.Fatal(err)
	}
	if e.segment(old).State != archive.StateConflict {
		t.Fatal("old segment not safely terminalized")
	}
	if !reflect.DeepEqual(before, reviewFenceRows(t, e, []string{late}, []string{newer})) {
		t.Fatal("late legacy new owner changed")
	}
	if got := reviewFrameCommittedEvents(t, e, old); len(got) != 0 {
		t.Fatal("rolled back complete native frames escaped", got)
	}
	if e.ar.NativeFramePublicationInfo()["committed_plans"] != uint64(0) {
		t.Fatal("rolled back fast plan credited")
	}
	if err := e.st.View(func(tx *store.Tx) error {
		for _, id := range ordered {
			if id == late {
				continue
			}
			c, err := archive.GetCustody(tx, id)
			if err != nil {
				return err
			}
			if c.State != contract.ArchivePending || c.SegmentID != "" || c.Dispatch != "retry" || len(c.History) != 1 {
				t.Fatal("partial fast publication or missing requeue", id, c)
			}
			item, err := work.Get(tx, archive.QueueRecords, id)
			if err != nil {
				return err
			}
			if item == nil {
				t.Fatal("owned member work missing", id)
			}
		}
		g, err := tx.EvidenceGroupFor(native[0])
		if err != nil {
			return err
		}
		if g.PendingCustody != 65 {
			t.Fatal("rolled-back frames changed native pending count", g.PendingCustody)
		}
		return tx.ValidateJournalAccounting()
	}); err != nil {
		t.Fatal(err)
	}
}
