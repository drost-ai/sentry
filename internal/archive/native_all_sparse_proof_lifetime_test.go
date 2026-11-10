package archive_test

import (
	"fmt"
	"testing"
	"time"

	"github.com/drost-ai/sentry/internal/archive"
	"github.com/drost-ai/sentry/internal/contract"
	"github.com/drost-ai/sentry/internal/store"
)

func TestAllSparseNativeMembersKeepClaimProofUntilCancellation(t *testing.T) {
	var traces []archive.SegmentTrace
	e := mixedCostEnv(t, &traces)
	nativeReviewEnable(t, e, e.ar.Config().Class)
	ids := nativeReviewAdmit(t, e, "demo-web", 0, 1, 3)
	var oldSegment, group string
	phase := "not-started"
	e.ar.Faults = &archive.Faults{BeforeCommit: func() (err error) {
		defer func() {
			if err != nil {
				err = fmt.Errorf("%s: %w", phase, err)
			}
		}()
		if oldSegment != "" {
			return nil
		}
		for _, id := range ids {
			phase = "materializing"
			if err := e.st.Update(func(tx *store.Tx) error {
				c, err := archive.GetCustody(tx, id)
				if err != nil {
					return err
				}
				oldSegment = c.SegmentID
				g, err := tx.EvidenceGroupFor(id)
				if err != nil {
					return err
				}
				group = g.ID
				if err := archive.AppendRevision(tx, c, contract.ArchiveOverdue, contract.CustodyOverdue, c.SegmentID, "all members sparse before old publication"); err != nil {
					return err
				}
				return nil
			}); err != nil {
				return err
			}
		}
		b := store.ProducerBinding{Principal: "pr_bbbbbbbbbbbbbbbbbbbbbbbbbb", Target: "demo-web", Producer: "sensor-0"}
		phase = "settling"
		if _, err := e.st.Settle(b, contract.ProducerSettlement{Format: contract.FormatProducerSettlement, Epoch: "pipelineprobe0001", SettledThrough: 3, IdempotencyKey: "all-sparse-native-proof", RestoreIncarnation: e.st.Incarnation()}); err != nil {
			return err
		}
		e.advance(70 * time.Second)
		phase = "retiring"
		return e.st.Update(func(tx *store.Tx) error {
			out, err := tx.RetireEvidenceGroup(group, func(*store.Tx) error { return nil })
			if err == nil && out.Derived != 0 {
				t.Fatal("derived proof retired while its unpublished claim still needs cancellation", out)
			}
			t.Log("retirement with unfinished claim", out, err)
			phase = "resuming-publication"
			return err
		})
	}}
	e.advance(31 * time.Second)
	lease := e.lease("all-sparse-native-proof")
	for range 4 {
		if err := e.ar.Step(ctx, lease); err != nil {
			t.Fatal("old verified publication did not terminalize after all members detached", phase, err)
		}
		e.advance(2 * time.Second)
	}
	if oldSegment == "" {
		t.Fatal("all-sparse prepublication ordering was not exercised")
	}
	if err := e.st.View(func(tx *store.Tx) error {
		s, err := archive.GetSegment(tx, oldSegment)
		if err == nil && (s == nil || s.State != archive.StateConflict || s.NativeOrphan == nil) {
			t.Fatal("cancelled all-sparse upload lacks its exact unpublished disposition", s)
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if err := e.st.Update(func(tx *store.Tx) error {
		out, err := tx.RetireEvidenceGroup(group, func(*store.Tx) error { return nil })
		if err == nil && out.Derived != 3 {
			t.Fatal("finished cancellation did not release native derived retirement", out)
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if err := e.st.CollectEvidenceGroup(ctx, group, false, func(*store.Tx) error { return nil }); err != nil {
		t.Fatal(err)
	}
}
