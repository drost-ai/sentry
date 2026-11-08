package archive_test

import (
	"bytes"
	"encoding/json"
	"fmt"
	"testing"
	"time"

	"github.com/drost-ai/sentry/internal/archive"
	"github.com/drost-ai/sentry/internal/contract"
	"github.com/drost-ai/sentry/internal/store"
	"github.com/drost-ai/sentry/internal/work"
)

func reviewEnableGrouped(t *testing.T, e *env) {
	t.Helper()
	if err := e.st.ConfigureEvidenceGroups(store.GroupRetention{JournalSeconds: 600, HistorySeconds: 600, BucketSeconds: 10, RawSeconds: 60, DerivedSeconds: 60, Slots: 256, MaxRecords: 100000, MaxSources: 8, MaxProtectedRecords: 1024, MaxProtectedBytes: 128 << 20}); err != nil {
		t.Fatal(err)
	}
}

func TestReviewFastNativeFrameLateCorruptionRollsBackAllMembers(t *testing.T) {
	for _, kind := range []string{"projection", "custody_key"} {
		t.Run(kind, func(t *testing.T) {
			traces := 0
			e := newEnv(t, "local", archive.Config{IndexedWork: true, SegmentMaxAge: time.Second, SegmentMaxRecords: 256, Trace: func(archive.SegmentTrace) { traces++ }})
			e.ar.EnableNativeFramePublicationExperiment()
			reviewEnableGrouped(t, e)
			ids := sensorArchiveRecords(t, e, 256)
			projections := map[string][]byte{}
			if err := e.st.View(func(tx *store.Tx) error {
				for _, id := range ids {
					projections[id] = bytes.Clone(tx.GetRaw("sensor_observations", id))
				}
				return nil
			}); err != nil {
				t.Fatal(err)
			}
			var badID, bucket, segment string
			var original []byte
			injected := false
			e.ar.Faults = &archive.Faults{BeforeCommit: func() error {
				if injected {
					return nil
				}
				injected = true
				return e.st.Update(func(tx *store.Tx) error {
					c, err := archive.GetCustody(tx, ids[0])
					if err != nil {
						return err
					}
					segment = c.SegmentID
					seg, err := archive.GetSegment(tx, segment)
					if err != nil {
						return err
					}
					n, f, err := archive.NativeFramePlanForIndependentReview(e.ar, tx, seg, e.now())
					if err != nil || n != 256 || f != 16 {
						t.Fatalf("fixture not eligible for complete fast frames: members=%d frames=%d err=%v", n, f, err)
					}
					badID = seg.Entries[200]
					bucket = "sensor_observations"
					if kind == "custody_key" {
						bucket = "custody"
					}
					original = bytes.Clone(tx.GetRaw(bucket, badID))
					if kind == "projection" {
						return tx.PutRaw(bucket, badID, []byte("{"))
					}
					c, err = archive.GetCustody(tx, badID)
					if err != nil {
						return err
					}
					c.EvidenceID = seg.Entries[0]
					return tx.Put(bucket, badID, c)
				})
			}}
			e.advance(2 * time.Second)
			lease := e.lease("review-fast-abort")
			if err := e.step(lease); err != nil {
				t.Fatal(err)
			}
			if !injected || traces != 0 {
				t.Fatal("late corruption escaped", injected, traces)
			}
			if err := e.st.View(func(tx *store.Tx) error {
				seg, err := archive.GetSegment(tx, segment)
				if err != nil {
					return err
				}
				if seg.State != archive.StateUploaded {
					t.Fatal("segment published despite corruption", seg.State)
				}
				for _, id := range ids {
					c, err := archive.GetCustody(tx, id)
					if err != nil {
						return err
					}
					if c.State != contract.ArchivePending {
						t.Fatal("partial member commitment", id, c.State)
					}
					if kind != "projection" || id != badID {
						if !bytes.Equal(projections[id], tx.GetRaw("sensor_observations", id)) {
							t.Fatal("partial projection state", id)
						}
					}
					g, err := tx.EvidenceGroupFor(id)
					if err != nil {
						return err
					}
					if g.PendingCustody != 256 {
						t.Fatal("partial pending count", g.PendingCustody)
					}
					if tx.GetRaw("custody_pending", c.PendingKey) == nil {
						t.Fatal("pending key deleted on abort", id)
					}
				}
				return tx.ValidateJournalAccounting()
			}); err != nil {
				t.Fatal(err)
			}
			events, _, _, _, err := e.st.ReadEvents(0, 10000, 10000, nil)
			if err != nil {
				t.Fatal(err)
			}
			for _, ev := range events {
				if ev.Type != contract.EventSensorCustodyBatch {
					continue
				}
				var frame contract.SensorCustodyBatchData
				if err := json.Unmarshal(ev.Data, &frame); err != nil {
					t.Fatal(err)
				}
				for _, c := range frame.Changes {
					if c.Transition == contract.CustodyCommitted || c.Transition == contract.CustodyRecovered {
						t.Fatal("aborted full frame escaped", c.EvidenceID)
					}
				}
			}
			if err := e.st.Update(func(tx *store.Tx) error { return tx.PutRaw(bucket, badID, original) }); err != nil {
				t.Fatal(err)
			}
			e.advance(time.Minute)
			if err := e.step(lease); err != nil {
				t.Fatal(err)
			}
			if traces != 1 {
				t.Fatal("repair did not publish once", traces)
			}
			for _, id := range ids {
				if c := e.custody(id); c.State != contract.ArchiveCommitted || c.SegmentID != segment {
					t.Fatal("repair incomplete", id, c)
				}
			}
		})
	}
}

// The separate reconciler legitimately requeues verified local bytes while an
// older archiver owns its lease and is paused before publication. Publication
// must not turn the new unassigned custody into committed-with-empty-segment.
func TestReviewCurrentReconcilerRequeueCannotBeOverwrittenByStaleSegment(t *testing.T) {
	for _, fast := range []bool{false, true} {
		t.Run(fmt.Sprint(fast), func(t *testing.T) {
			t.Setenv("SENTRY_TEST_ARCHIVE_NATIVE_FRAMES", "0")
			e := newEnv(t, "local", archive.Config{IndexedWork: true, SegmentMaxAge: time.Second, SegmentMaxRecords: 256})
			reviewEnableGrouped(t, e)
			if fast {
				e.ar.EnableNativeFramePublicationExperiment()
			}
			id := sensorArchiveRecords(t, e, 1)[0]
			injected := false
			e.ar.Faults = &archive.Faults{BeforeCommit: func() error {
				if injected {
					return nil
				}
				injected = true
				var envelope []byte
				var rawGroup string
				if err := e.st.Update(func(tx *store.Tx) error {
					g, err := tx.EvidenceGroupFor(id)
					if err != nil {
						return err
					}
					rawGroup = g.RawID()
					envelope = bytes.Clone(tx.GetRaw("record_envelopes", id))
					if len(envelope) == 0 {
						t.Fatal("native envelope missing")
					}
					return tx.Delete("record_envelopes", id)
				}); err != nil {
					return err
				}
				reconciler, err := work.Acquire(e.st, archive.ReconcilerLease, "review-reconciler", time.Hour)
				if err != nil {
					return err
				}
				if err := e.st.Update(func(tx *store.Tx) error {
					return work.Enqueue(tx, archive.QueueCustody, work.LaneControl, id, e.now(), map[string]bool{"local": true})
				}); err != nil {
					return err
				}
				reconcile := func() error {
					var item *work.Item
					if err := e.st.View(func(tx *store.Tx) error {
						var err error
						item, err = work.Get(tx, archive.QueueCustody, id)
						return err
					}); err != nil {
						return err
					}
					return e.ar.Reconcile(ctx, reconciler, *item)
				}
				if err := reconcile(); err != nil {
					return err
				}
				if c := e.custody(id); c.State != contract.ArchiveLost {
					t.Fatal("actual local-fault reconciliation did not mark loss", c)
				}
				if err := e.st.Update(func(tx *store.Tx) error {
					restore, err := tx.RouteGroup(rawGroup, "record_envelopes")
					if err != nil {
						return err
					}
					defer restore()
					return tx.PutRaw("record_envelopes", id, envelope)
				}); err != nil {
					return err
				}
				if err := reconcile(); err != nil {
					return err
				}
				if c := e.custody(id); c.State != contract.ArchivePending || c.SegmentID != "" || c.VersionID != "" {
					t.Fatal("actual verified-local reconciliation did not requeue", c)
				}
				return nil
			}}
			e.advance(2 * time.Second)
			if err := e.step(e.lease("review-current-archiver")); err != nil {
				t.Fatal(err)
			}
			if !injected {
				t.Fatal("publication pause not reached")
			}
			c := e.custody(id)
			if c.State == contract.ArchiveCommitted {
				if c.SegmentID == "" || c.VersionID == "" {
					t.Fatal("stale segment overwrote reconciler assignment: committed custody lacks its segment/version", c)
				}
				seg := e.segment(c.SegmentID)
				if seg == nil || seg.State != archive.StateCommitted || seg.VersionID != c.VersionID {
					t.Fatal("committed custody not bound to current segment", c, seg)
				}
			} else if c.State != contract.ArchivePending {
				t.Fatal("unexpected current custody after fenced publication", c)
			}
		})
	}
}
