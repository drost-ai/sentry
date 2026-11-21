package archive_test

import (
	"errors"
	"testing"
	"time"

	"github.com/drost-ai/sentry/internal/archive"
	"github.com/drost-ai/sentry/internal/contract"
	"github.com/drost-ai/sentry/internal/store"
)

func nativeRetirementReviewEnv(t *testing.T) (*env, []string, string) {
	t.Helper()
	var traces []archive.SegmentTrace
	e := mixedCostEnv(t, &traces)
	nativeReviewEnable(t, e, e.ar.Config().Class)
	ids := nativeReviewAdmit(t, e, "demo-web", 0, 1, 3)
	e.advance(31 * time.Second)
	lease := e.lease("retirement-native-review")
	for range 3 {
		if err := e.ar.Step(ctx, lease); err != nil {
			t.Fatal(err)
		}
	}
	var group string
	if err := e.st.View(func(tx *store.Tx) error {
		g, err := tx.EvidenceGroupFor(ids[0])
		if err != nil {
			return err
		}
		group = g.ID
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	return e, ids, group
}

func TestReviewNativeRetirementMetadataOwnerDoesNotRetainRaw(t *testing.T) {
	e, ids, group := nativeRetirementReviewEnv(t)
	keep := ids[0]
	if err := e.st.Update(func(tx *store.Tx) error { return tx.ProtectGroupEvidence(keep, "citation", "metadata-only", false) }); err != nil {
		t.Fatal(err)
	}
	e.advance(70 * time.Second)
	retired := false
	for range 2 {
		if err := e.st.Update(func(tx *store.Tx) error {
			out, err := tx.RetireEvidenceGroup(group, func(*store.Tx) error { return nil })
			if err != nil {
				return err
			}
			retired = out.Raw == 3
			return nil
		}); err != nil {
			t.Fatal(err)
		}
		if retired {
			break
		}
	}
	if !retired {
		t.Fatal("metadata-only preparation did not converge to raw retirement")
	}
	if err := e.st.CollectEvidenceGroup(ctx, group, true, func(*store.Tx) error { return nil }); err != nil {
		t.Fatal(err)
	}
	if err := e.st.View(func(tx *store.Tx) error {
		need, err := tx.GroupNeedsRaw(keep)
		if err != nil {
			return err
		}
		if need {
			t.Fatal("metadata-only fixture accidentally requested raw")
		}
		meta, err := tx.MetadataRecord(keep)
		if err != nil {
			return err
		}
		if !meta.Found {
			t.Fatal("metadata owner lost derived evidence")
		}
		if _, err := tx.RecordEnvelope(keep); !errors.Is(err, store.ErrExpired) {
			t.Fatalf("metadata-only owner implicitly retained raw after group retirement/collection: %v", err)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}

func TestReviewNativeSegmentProofSurvivesRawUntilDerivedDependencyEnds(t *testing.T) {
	e, ids, group := nativeRetirementReviewEnv(t)
	archive.RegisterHealthCensus(e.st)
	finishHealthCensus(t, e)
	before := exactHealthCensus(t, e, 100000)
	seg := e.segment(e.custody(ids[0]).SegmentID)
	e.advance(70 * time.Second)
	if err := e.st.Update(func(tx *store.Tx) error {
		out, err := tx.RetireEvidenceGroup(group, func(*store.Tx) error { return nil })
		if err == nil && (out.Raw != 3 || out.Derived != 0 || out.Deferred != "unsettled_source") {
			t.Fatal("wrong raw-only state", out)
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if err := e.st.CollectEvidenceGroup(ctx, group, true, func(*store.Tx) error { return nil }); err != nil {
		t.Fatal(err)
	}
	// Match the compaction precondition: this exact routine object is deleted
	// after its raw eligibility, while its derived provenance is still needed.
	if err := e.deleter.DeleteVersion(ctx, seg.ObjectKey, seg.VersionID); err != nil {
		t.Fatal(err)
	}
	if err := e.st.Update(func(tx *store.Tx) error { return archive.CompactDeletedSegment(tx, seg.ID, e.now()) }); err != nil {
		t.Fatal(err)
	}
	current := e.segment(seg.ID)
	if current == nil || current.MetadataRetiredAt != nil || current.MemberMAC != seg.MemberMAC || len(current.Entries) != 3 || len(current.NativeClaims) != len(seg.NativeClaims) {
		t.Fatal("raw deletion compacted live native historical proof", current)
	}
	if err := e.st.Update(func(tx *store.Tx) error { return archive.DropDeletedSegmentMetadata(tx, seg.ID) }); !errors.Is(err, store.ErrIntegrity) {
		t.Fatal("live derived proof dropped", err)
	}
	b := store.ProducerBinding{Principal: "pr_bbbbbbbbbbbbbbbbbbbbbbbbbb", Target: "demo-web", Producer: "sensor-0"}
	if _, err := e.st.Settle(b, contract.ProducerSettlement{Format: contract.FormatProducerSettlement, Epoch: "pipelineprobe0001", SettledThrough: 3, IdempotencyKey: "retirement-proof-review", RestoreIncarnation: e.st.Incarnation()}); err != nil {
		t.Fatal(err)
	}
	if err := e.st.Update(func(tx *store.Tx) error {
		out, err := tx.RetireEvidenceGroup(group, func(*store.Tx) error { return nil })
		if err == nil && out.Derived != 3 {
			t.Fatal("settled derived floor did not finish", out)
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if err := e.st.CollectEvidenceGroup(ctx, group, false, func(*store.Tx) error { return nil }); err != nil {
		t.Fatal(err)
	}
	if err := e.st.Update(func(tx *store.Tx) error { return archive.CompactDeletedSegment(tx, seg.ID, e.now()) }); err != nil {
		t.Fatal(err)
	}
	current = e.segment(seg.ID)
	if current == nil || current.MetadataRetiredAt == nil {
		t.Fatal("proof never released after all derived dependencies ended", current)
	}
	if after := exactHealthCensus(t, e, 100000); after.Committed != before.Committed {
		t.Fatalf("compaction changed committed totals: before=%+v after=%+v", before, after)
	}
	if err := e.st.Update(func(tx *store.Tx) error { return archive.DropDeletedSegmentMetadata(tx, seg.ID) }); err != nil {
		t.Fatal(err)
	}
	if after := exactHealthCensus(t, e, 100000); after.Committed != before.Committed-1 {
		t.Fatalf("dropping terminal metadata did not decrement totals: before=%+v after=%+v", before, after)
	}
}

func TestReviewMetadataOwnerAddedAfterRawRetirementKeepsNativeCustodyProvenance(t *testing.T) {
	e, ids, group := nativeRetirementReviewEnv(t)
	keep := ids[0]
	e.advance(70 * time.Second)
	if err := e.st.Update(func(tx *store.Tx) error {
		out, err := tx.RetireEvidenceGroup(group, func(*store.Tx) error { return nil })
		if err == nil && (out.Raw != 3 || out.Derived != 0) {
			t.Fatal("fixture did not split raw and derived phases", out)
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
	// This is a normal later transaction, not a prepare/authorization hook.
	if err := e.st.Update(func(tx *store.Tx) error {
		return tx.ProtectGroupEvidence(keep, "citation", "metadata-after-raw", false)
	}); err != nil {
		t.Fatal(err)
	}
	b := store.ProducerBinding{Principal: "pr_bbbbbbbbbbbbbbbbbbbbbbbbbb", Target: "demo-web", Producer: "sensor-0"}
	if _, err := e.st.Settle(b, contract.ProducerSettlement{Format: contract.FormatProducerSettlement, Epoch: "pipelineprobe0001", SettledThrough: 3, IdempotencyKey: "late-metadata-review", RestoreIncarnation: e.st.Incarnation()}); err != nil {
		t.Fatal(err)
	}
	if err := e.st.Update(func(tx *store.Tx) error {
		_, err := tx.RetireEvidenceGroup(group, func(*store.Tx) error { return nil })
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if err := e.st.View(func(tx *store.Tx) error {
		if _, found, err := tx.SensorObservation(keep); err != nil || !found {
			t.Fatalf("late metadata owner lost linked custody projection: found=%v err=%v", found, err)
		}
		c, err := archive.GetCustody(tx, keep)
		if err != nil {
			return err
		}
		if c == nil || c.State != contract.ArchiveCommitted || c.Revision() != 2 {
			t.Fatal("late metadata protection lost effective prior", c)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}
