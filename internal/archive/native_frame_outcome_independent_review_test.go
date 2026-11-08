package archive_test

import (
	"encoding/json"
	"errors"
	"reflect"
	"testing"
	"time"

	"github.com/drost-ai/sentry/internal/archive"
	"github.com/drost-ai/sentry/internal/contract"
	"github.com/drost-ai/sentry/internal/store"
	"github.com/drost-ai/sentry/internal/work"
)

func reviewFrameCommittedEvents(t *testing.T, e *env, segment string) map[string]uint64 {
	t.Helper()
	out := map[string]uint64{}
	events, _, _, _, err := e.st.ReadEvents(0, 10000, 10000, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, event := range events {
		if event.Type != contract.EventSensorCustodyBatch {
			continue
		}
		var batch contract.SensorCustodyBatchData
		if err := json.Unmarshal(event.Data, &batch); err != nil {
			t.Fatal(err)
		}
		for _, change := range batch.Changes {
			if change.SegmentID == segment && (change.Transition == contract.CustodyCommitted || change.Transition == contract.CustodyRecovered) {
				out[change.EvidenceID]++
			}
		}
	}
	return out
}

func TestReviewNativeFrameRetryAndLostReplyPublishExactlyOnce(t *testing.T) {
	for _, mode := range []string{"retry", "retry_overdue", "unknown"} {
		t.Run(mode, func(t *testing.T) {
			t.Setenv("SENTRY_TEST_ARCHIVE_NATIVE_FRAMES", "0")
			e := newEnv(t, "local", archive.Config{IndexedWork: true, SegmentMaxAge: time.Second, SegmentMaxRecords: 256})
			reviewEnableGrouped(t, e)
			ids := sensorArchiveRecords(t, e, 65)
			segment, _ := reviewPauseFrameUploaded(t, e, ids[0])
			b := reviewFrameReopen(t, e)
			lease, err := work.Acquire(e.st, archive.LeaseName, "review-frame-outcome", time.Hour)
			if err != nil {
				t.Fatal(err)
			}
			e.ar.EnableNativeFramePublicationExperiment()
			b.segment, b.mode = segment, mode
			if mode == "retry_overdue" {
				b.mode = "retry"
				b.betweenAttempts = func() error {
					return e.st.Update(func(tx *store.Tx) error {
						c, err := archive.GetCustody(tx, ids[40])
						if err != nil {
							return err
						}
						return archive.AppendRevision(tx, c, contract.ArchiveOverdue, contract.CustodyOverdue, c.SegmentID, "real state changed between attempts")
					})
				}
			}
			err = archive.CommitNativeFrameForIndependentReview(e.ar, lease, segment)
			if mode != "unknown" && err != nil {
				t.Fatal(err)
			}
			if mode == "unknown" && !errors.Is(err, reviewFramePublicationAbort) {
				t.Fatal("lost reply not injected after durable commit", err)
			}
			if e.segment(segment).State != archive.StateCommitted {
				t.Fatal("publication missing")
			}
			for _, id := range ids {
				c := e.custody(id)
				wantHistory := 2
				if mode == "retry_overdue" && id == ids[40] {
					wantHistory = 3
					if c.History[len(c.History)-1].Transition != contract.CustodyRecovered {
						t.Fatal("retry reused stale pending plan", c)
					}
				}
				if c.State != contract.ArchiveCommitted || c.SegmentID != segment || len(c.History) != wantHistory {
					t.Fatal("wrong final custody", id, c)
				}
			}
			counts := reviewFrameCommittedEvents(t, e, segment)
			if len(counts) != 65 {
				t.Fatal("committed frame membership", len(counts))
			}
			for id, n := range counts {
				if n != 1 {
					t.Fatal("duplicate frame revision", id, n)
				}
			}
			info := e.ar.NativeFramePublicationInfo()
			expected := uint64(1)
			if mode == "unknown" || mode == "retry_overdue" {
				expected = 0
			}
			if info["committed_plans"] != expected || info["prepared_attempts"] != map[string]uint64{"retry": 2, "retry_overdue": 1, "unknown": 1}[mode] {
				t.Fatal("success credit includes failed/unconfirmed attempt", info)
			}
			before := reviewFenceRows(t, e, ids, []string{segment})
			b.mode = "commit"
			if err := archive.CommitNativeFrameForIndependentReview(e.ar, lease, segment); err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(before, reviewFenceRows(t, e, ids, []string{segment})) || !reflect.DeepEqual(counts, reviewFrameCommittedEvents(t, e, segment)) {
				t.Fatal("terminal retry duplicated durable publication")
			}
			if err := e.st.View(func(tx *store.Tx) error {
				g, err := tx.EvidenceGroupFor(ids[0])
				if err != nil {
					return err
				}
				if g.PendingCustody != 0 {
					t.Fatal("pending counter", g.PendingCustody)
				}
				return tx.ValidateJournalAccounting()
			}); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestReviewNativeFrameOverdueFallbackKeepsRecoveryAndRevalidation(t *testing.T) {
	e := newEnv(t, "local", archive.Config{IndexedWork: true, SegmentMaxAge: time.Second, SegmentMaxRecords: 256})
	reviewEnableGrouped(t, e)
	e.ar.EnableNativeFramePublicationExperiment()
	ids := sensorArchiveRecords(t, e, 65)
	segment, lease := reviewPauseFrameUploaded(t, e, ids[0])
	overdue := ids[40]
	if err := e.st.Update(func(tx *store.Tx) error {
		c, err := archive.GetCustody(tx, overdue)
		if err != nil {
			return err
		}
		if err := archive.AppendRevision(tx, c, contract.ArchiveOverdue, contract.CustodyOverdue, c.SegmentID, "independent overdue recovery"); err != nil {
			return err
		}
		// Complete the overdue invalidation, so only publication can create a new one.
		item, err := work.Get(tx, work.QueueRevalidate, c.Target)
		if err != nil {
			return err
		}
		if item == nil {
			t.Fatal("overdue missing invalidation")
		}
		return work.Complete(tx, *item)
	}); err != nil {
		t.Fatal(err)
	}
	if err := e.st.View(func(tx *store.Tx) error {
		seg, err := archive.GetSegment(tx, segment)
		if err != nil {
			return err
		}
		n, f, err := archive.NativeFramePlanForIndependentReview(e.ar, tx, seg, e.now())
		if err != nil || n != 0 || f != 0 {
			t.Fatal("overdue case did not fall back", n, f, err)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if err := archive.CommitNativeFrameForIndependentReview(e.ar, lease, segment); err != nil {
		t.Fatal(err)
	}
	c := e.custody(overdue)
	if c.State != contract.ArchiveCommitted || len(c.History) != 3 || c.History[2].Transition != contract.CustodyRecovered {
		t.Fatal("fallback erased recovery", c)
	}
	if e.ar.NativeFramePublicationInfo()["committed_plans"] != uint64(0) {
		t.Fatal("fallback credited as native plan")
	}
	if err := e.st.View(func(tx *store.Tx) error {
		item, err := work.Get(tx, work.QueueRevalidate, c.Target)
		if err != nil {
			return err
		}
		if item == nil {
			t.Fatal("recovery lost required control revalidation")
		}
		return tx.ValidateJournalAccounting()
	}); err != nil {
		t.Fatal(err)
	}
}
