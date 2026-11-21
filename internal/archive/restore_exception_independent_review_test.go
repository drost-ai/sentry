package archive_test

import (
	"errors"
	"fmt"
	"testing"

	"github.com/drost-ai/sentry/internal/archive"
	"github.com/drost-ai/sentry/internal/contract"
	"github.com/drost-ai/sentry/internal/store"
	"github.com/drost-ai/sentry/internal/work"
)

// One finite restore boundary: a verified-uploaded segment owns three native
// records, one pending record is fully materialized, then restore cancels the
// old native grant. The ordinary exception must not remain with its dead owner.
func TestIndependentRestoreRequeuesMaterializedPendingException(t *testing.T) {
	var traces []archive.SegmentTrace
	e := mixedCostEnv(t, &traces)
	nativeReviewEnable(t, e, e.ar.Config().Class)
	archive.RegisterHealthCensus(e.st)
	finishHealthCensus(t, e)
	ids := nativeReviewAdmit(t, e, "demo-web", 0, 1, 3)
	if st := exactHealthCensus(t, e, 100000); st.Pending != len(ids) {
		t.Fatalf("native pending archive census %+v", st)
	}
	e.advance(31 * 1000000000)
	lease := e.lease("independent-restore-exception")
	stop := errors.New("leave exact uploaded version pending")
	e.ar.Faults = &archive.Faults{BeforeCommit: func() error { return stop }}
	for range 3 {
		if err := e.ar.Step(ctx, lease); err != nil {
			break
		}
	}
	id := ids[0]
	var oldSegment string
	if err := e.st.Update(func(tx *store.Tx) error {
		prior, err := archive.GetCustody(tx, id)
		if err != nil {
			return err
		}
		if prior == nil || prior.State != contract.ArchivePending || prior.SegmentID == "" {
			return fmt.Errorf("no actual pending native assignment")
		}
		oldSegment = prior.SegmentID
		seg, err := archive.GetSegment(tx, oldSegment)
		if err != nil {
			return err
		}
		if seg == nil || seg.State != archive.StateUploaded {
			return fmt.Errorf("fixture never reached verified-upload boundary")
		}
		_, err = tx.MaterializeNativeCustody(id, func(tx *store.Tx, p store.NativeCustody) error {
			// Same required ordinary effects as archive's private sparse adapter.
			n, err := archive.LegacyReferences(tx, p.SegmentID)
			if err != nil {
				return err
			}
			if err := tx.Put("archive_legacy_refs", p.SegmentID, n+1); err != nil {
				return err
			}
			c := archive.Custody{EvidenceID: p.EvidenceID, Target: p.Target, Class: p.Class, State: p.State, SegmentID: p.SegmentID, VersionID: p.VersionID, QueuedAt: p.QueuedAt, CommittedAt: p.CommittedAt, Bytes: p.Bytes, History: p.History, Dispatch: "retry", LegacyCounted: true}
			c.PendingKey = fmt.Sprintf("%016x\x00%s", c.QueuedAt.UnixNano(), id)
			if err := tx.PutLegacyRaw("custody_pending", c.PendingKey, []byte{1, 5}); err != nil {
				return err
			}
			return tx.PutLegacy("custody", id, c)
		})
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if st := exactHealthCensus(t, e, 100000); st.Pending != len(ids) || st.Active != 1 {
		t.Fatalf("native-to-ordinary pending census %+v", st)
	}
	if err := e.st.Update(func(tx *store.Tx) error {
		if _, err := tx.BeginRestoreGeneration(store.RestorePoint{RestoreID: "rs_independent_exception_restore"}); err != nil {
			return err
		}
		segments, err := tx.RecoverNativePendingClaims(func(*store.Tx) error { return nil })
		if err != nil {
			return err
		}
		if len(segments) != 1 || segments[0] != oldSegment {
			return fmt.Errorf("wrong restored cancellation set:%v", segments)
		}
		return archive.FenceRestoredNativeSegments(tx, segments)
	}); err != nil {
		t.Fatal(err)
	}
	requireUnavailableHealthCensus(t, e)
	finishHealthCensus(t, e)
	if st := exactHealthCensus(t, e, 100000); st.Conflicts != 1 || st.Active != 0 {
		t.Fatalf("restored archive census %+v", st)
	}
	if err := e.st.View(func(tx *store.Tx) error {
		seg, err := archive.GetSegment(tx, oldSegment)
		if err != nil {
			return err
		}
		if seg.State != archive.StateConflict {
			t.Fatal("old segment not fenced")
		}
		c, err := archive.GetCustody(tx, id)
		if err != nil {
			return err
		}
		job, err := work.Get(tx, archive.QueueRecords, id)
		if err != nil {
			return err
		}
		if c.SegmentID != "" || job == nil {
			t.Fatalf("ordinary exception stranded with fenced owner: segment=%q,record_work=%v", c.SegmentID, job)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}
