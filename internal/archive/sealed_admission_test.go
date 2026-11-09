package archive_test

import (
	"bytes"
	"github.com/drost-ai/sentry/internal/archive"
	"github.com/drost-ai/sentry/internal/contract"
	"github.com/drost-ai/sentry/internal/store"
	"github.com/drost-ai/sentry/internal/work"
	"testing"
	"time"
)

func TestSealedAdmissionHasNoOrdinaryCustodyOrPendingRows(t *testing.T) {
	var traces []archive.SegmentTrace
	e := mixedCostEnv(t, &traces)
	cfg := *e.st.GroupRetention()
	cfg.CustodyMode = store.SealedGroupCustodyV1
	cfg.ArchiveClass = e.ar.Config().Class
	cfg.CustodyOverdueNanos = int64(e.ar.Config().OverdueAfter)
	if err := e.st.ConfigureEvidenceGroups(cfg); err != nil {
		t.Fatal(err)
	}
	bindings := mixedCostRegister(t, e)
	var ids []string
	for p, b := range bindings {
		var records []*contract.SensorRecord
		for seq := 1; seq <= 32; seq++ {
			rec := mixedCostSensor(b.Target, p, seq, e.now())
			records = append(records, rec)
			ids = append(ids, rec.Identity.EvidenceID())
		}
		out, err := e.st.CommitSensorRecords(b, records, []store.SensorHook{e.ar.ExtendSensor})
		if err != nil {
			t.Fatal(err)
		}
		for _, r := range out {
			if r.Err != nil || r.Receipt.Archive != contract.ArchivePending {
				t.Fatal("wrong admission receipt", r)
			}
		}
	}
	if err := e.st.View(func(tx *store.Tx) error {
		for _, bucket := range []string{"custody", "custody_pending"} {
			if err := tx.ForEach(bucket, "", "", func(string, []byte) error { t.Fatal("ordinary native bookkeeping created", bucket); return nil }); err != nil {
				return err
			}
		}
		for _, id := range ids {
			c, err := archive.GetCustody(tx, id)
			if err != nil {
				return err
			}
			if c == nil || c.State != contract.ArchivePending || c.Bytes <= 0 || c.Class != cfg.ArchiveClass || len(c.History) != 1 {
				t.Fatal("wrong derived initial custody", c)
			}
			obs, found, err := tx.SensorObservation(id)
			if err != nil {
				return err
			}
			if !found || obs.Durability.Archive != contract.ArchivePending {
				t.Fatal("wrong public projection", obs)
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	e.advance(31 * time.Second)
	lease := e.lease("native-journey")
	for range 3 {
		if err := e.ar.Step(ctx, lease); err != nil {
			t.Fatal("native archive journey", err)
		}
	}
	cold := archive.NewCold(e.st, e.reader, e.kp)
	defer cold.Purge()
	for _, id := range ids {
		c := e.custody(id)
		if c == nil || c.State != contract.ArchiveCommitted || c.Revision() != 2 {
			t.Fatal("native commitment missing", c)
		}
		archived, err := cold.Envelope(ctx, id)
		if err != nil {
			t.Fatal("native cold read", err)
		}
		var local []byte
		if err := e.st.View(func(tx *store.Tx) error { var err error; local, err = tx.RecordEnvelope(id); return err }); err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(local, archived) {
			t.Fatal("archived native payload changed", id)
		}
	}
	if err := e.st.View(func(tx *store.Tx) error {
		for _, bucket := range []string{"custody", "custody_pending"} {
			if err := tx.ForEach(bucket, "", "", func(string, []byte) error { t.Fatal("ordinary rows created during native archive", bucket); return nil }); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}

	// A sparse lifecycle change detaches the exact committed prior first.
	changed := ids[0]
	old := e.custody(changed)
	if err := e.st.Update(func(tx *store.Tx) error {
		c, err := archive.GetCustody(tx, changed)
		if err != nil {
			return err
		}
		return archive.AppendRevision(tx, c, contract.ArchiveOverdue, contract.CustodyOverdue, c.SegmentID, "explicit sparse test transition")
	}); err != nil {
		t.Fatal("materialized revision", err)
	}
	current := e.custody(changed)
	if current.State != contract.ArchiveOverdue || current.Revision() != old.Revision()+1 || current.History[0] != old.History[0] || current.History[1] != old.History[1] || !current.LegacyCounted {
		t.Fatal("effective prior/reference not preserved", old, current)
	}
	for _, peer := range ids[1:] {
		if c := e.custody(peer); c.State != contract.ArchiveCommitted {
			t.Fatal("sparse exception changed peer custody", peer, c)
		}
	}

}

func TestNativeWorkerPublishesOverdueThenRecoveredHistory(t *testing.T) {
	var traces []archive.SegmentTrace
	e := mixedCostEnv(t, &traces)
	nativeReviewEnable(t, e, e.ar.Config().Class)
	ids := nativeReviewAdmit(t, e, "demo-web", 0, 1, 3)
	e.advance(e.ar.Config().OverdueAfter + 31*time.Second)
	lease := e.lease("native-overdue-full")
	for range 3 {
		if err := e.ar.Step(ctx, lease); err != nil {
			t.Fatal("overdue worker did not recover", err)
		}
	}
	for _, id := range ids {
		c := e.custody(id)
		if c == nil || c.State != contract.ArchiveCommitted || len(c.History) != 3 || c.History[1].Transition != contract.CustodyOverdue || c.History[2].Transition != contract.CustodyRecovered {
			t.Fatal("overdue history not preserved", c)
		}
	}
}

func TestNativePublicationRetriesAfterMemberBecomesSparseException(t *testing.T) {
	var traces []archive.SegmentTrace
	e := mixedCostEnv(t, &traces)
	nativeReviewEnable(t, e, e.ar.Config().Class)
	ids := nativeReviewAdmit(t, e, "demo-web", 0, 1, 3)
	changed := ids[0]
	e.advance(31 * time.Second)
	lease := e.lease("native-exception-race")
	mutated := false
	e.ar.Faults = &archive.Faults{BeforeCommit: func() error {
		if mutated {
			return nil
		}
		mutated = true
		return e.st.Update(func(tx *store.Tx) error {
			c, err := archive.GetCustody(tx, changed)
			if err != nil {
				return err
			}
			return archive.AppendRevision(tx, c, contract.ArchiveOverdue, contract.CustodyOverdue, c.SegmentID, "explicit exception between proof and publication")
		})
	}}
	for range 4 {
		if err := e.ar.Step(ctx, lease); err != nil {
			t.Fatal("native exception recovery", err)
		}
	}
	e.ar.Faults = nil
	e.advance(time.Second)
	for range 4 {
		if err := e.ar.Step(ctx, lease); err != nil {
			t.Fatal(err)
		}
	}
	if !mutated {
		t.Fatal("fault boundary not exercised")
	}
	for _, id := range ids {
		c := e.custody(id)
		if c == nil || c.State != contract.ArchiveCommitted {
			t.Fatal("member did not finish after exact cancellation", id, c)
		}
		if id == changed && (len(c.History) != 3 || c.History[1].Transition != contract.CustodyOverdue || c.History[2].Transition != contract.CustodyRecovered) {
			t.Fatal("sparse prior history lost", c)
		}
	}
}

func TestNativeRawRetirementDetachesIndependentProtectionOwners(t *testing.T) {
	var traces []archive.SegmentTrace
	e := mixedCostEnv(t, &traces)
	nativeReviewEnable(t, e, e.ar.Config().Class)
	ids := nativeReviewAdmit(t, e, "demo-web", 0, 1, 3)
	keep := ids[0]
	e.advance(31 * time.Second)
	lease := e.lease("native-protected-retirement")
	for range 3 {
		if err := e.ar.Step(ctx, lease); err != nil {
			t.Fatal(err)
		}
	}
	var group string
	var raw []byte
	if err := e.st.Update(func(tx *store.Tx) error {
		g, err := tx.EvidenceGroupFor(keep)
		if err != nil {
			return err
		}
		group = g.ID
		raw, err = tx.RecordEnvelope(keep)
		if err != nil {
			return err
		}
		if err := tx.ProtectGroupEvidence(keep, "hold", "raw-owner", true); err != nil {
			return err
		}
		return tx.ProtectGroupEvidence(keep, "citation", "metadata-owner", false)
	}); err != nil {
		t.Fatal(err)
	}
	e.advance(70 * time.Second)
	auth := func(*store.Tx) error { return nil }
	for attempt := 0; attempt < 4; attempt++ {
		if err := e.st.Update(func(tx *store.Tx) error { _, err := tx.RetireEvidenceGroup(group, auth); return err }); err != nil {
			t.Fatal("protected native retirement", err)
		}
		if err := e.ar.Step(ctx, lease); err != nil {
			t.Fatal("isolated copy", err)
		}
	}
	if err := e.st.CollectEvidenceGroup(ctx, group, true, auth); err != nil {
		t.Fatal(err)
	}
	if err := e.st.View(func(tx *store.Tx) error {
		g, err := tx.EvidenceGroup(group)
		if err != nil {
			return err
		}
		if g.RawRetiredAt == nil {
			t.Fatal("raw group did not retire")
		}
		got, err := tx.RecordEnvelope(keep)
		if err != nil {
			return err
		}
		if !bytes.Equal(got, raw) {
			t.Fatal("held raw bytes lost")
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if err := e.st.Update(func(tx *store.Tx) error {
		if err := tx.ReleaseGroupEvidence(keep, "citation", "metadata-owner"); err != nil {
			return err
		}
		needed, err := tx.GroupNeedsRaw(keep)
		if err != nil {
			return err
		}
		if !needed {
			t.Fatal("metadata release removed independent raw owner")
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	c := e.custody(keep)
	if c == nil || c.State != contract.ArchiveCommitted || !c.Isolated {
		t.Fatal("protected copy provenance lost", c)
	}
}

func TestNativeProofCompactionWaitsForDerivedAndDetachedDependents(t *testing.T) {
	var traces []archive.SegmentTrace
	e := mixedCostEnv(t, &traces)
	nativeReviewEnable(t, e, e.ar.Config().Class)
	ids := nativeReviewAdmit(t, e, "demo-web", 0, 1, 3)
	e.advance(31 * time.Second)
	lease := e.lease("native-proof-lifetime")
	for range 3 {
		if err := e.ar.Step(ctx, lease); err != nil {
			t.Fatal(err)
		}
	}
	segment := e.custody(ids[0]).SegmentID
	before := e.segment(segment)
	if err := e.st.Update(func(tx *store.Tx) error { return archive.CompactDeletedSegment(tx, segment, e.now()) }); err != nil {
		t.Fatal(err)
	}
	after := e.segment(segment)
	if after.MetadataRetiredAt != nil || after.MemberMAC != before.MemberMAC || len(after.Entries) != len(before.Entries) {
		t.Fatal("live native proof was compacted")
	}
	if err := e.st.Update(func(tx *store.Tx) error { return archive.DropDeletedSegmentMetadata(tx, segment) }); err == nil {
		t.Fatal("direct caller dropped proof with live derived dependents")
	}
	for _, id := range ids {
		if c := e.custody(id); c.State != contract.ArchiveCommitted {
			t.Fatal("proof refusal changed custody")
		}
	}
}

func TestNativeIndividualEvictionDetachesAndReadsExactColdBytes(t *testing.T) {
	var traces []archive.SegmentTrace
	e := mixedCostEnv(t, &traces)
	nativeReviewEnable(t, e, e.ar.Config().Class)
	ids := nativeReviewAdmit(t, e, "demo-web", 0, 1, 3)
	e.advance(31 * time.Second)
	lease := e.lease("native-eviction-source")
	for range 3 {
		if err := e.ar.Step(ctx, lease); err != nil {
			t.Fatal(err)
		}
	}
	id := ids[0]
	var original []byte
	if err := e.st.View(func(tx *store.Tx) error { var err error; original, err = tx.RecordEnvelope(id); return err }); err != nil {
		t.Fatal(err)
	}
	if err := e.st.Update(func(tx *store.Tx) error { return work.Enqueue(tx, archive.QueueEvict, work.LaneBulk, id, e.now(), nil) }); err != nil {
		t.Fatal(err)
	}
	evictLease, err := work.Acquire(e.st, archive.EvictorLease, "native-evictor", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	var item *work.Item
	if err := e.st.View(func(tx *store.Tx) error { var err error; item, err = work.Get(tx, archive.QueueEvict, id); return err }); err != nil {
		t.Fatal(err)
	}
	if err := e.ar.Evict(ctx, evictLease, *item); err != nil {
		t.Fatal("native individual eviction", err)
	}
	if err := e.st.View(func(tx *store.Tx) error {
		present, at, err := tx.LocalCopy(id)
		if err != nil {
			return err
		}
		if present || at == nil {
			t.Fatal("eviction did not remove local bytes")
		}
		for _, peer := range ids[1:] {
			present, _, err := tx.LocalCopy(peer)
			if err != nil {
				return err
			}
			if !present {
				t.Fatal("individual eviction changed peer")
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	cold := archive.NewCold(e.st, e.reader, e.kp)
	defer cold.Purge()
	got, err := cold.Envelope(ctx, id)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, original) {
		t.Fatal("evicted native cold bytes changed")
	}
}

func TestNativeCorruptMemberIsExplicitlyLostWhilePeersRearchive(t *testing.T) {
	for _, missing := range []bool{false, true} {
		t.Run(map[bool]string{false: "corrupt", true: "missing"}[missing], func(t *testing.T) {
			nativeLostMemberJourney(t, missing)
		})
	}
}

func nativeLostMemberJourney(t *testing.T, missing bool) {
	var traces []archive.SegmentTrace
	e := mixedCostEnv(t, &traces)
	nativeReviewEnable(t, e, e.ar.Config().Class)
	ids := nativeReviewAdmit(t, e, "demo-web", 0, 1, 3)
	bad := ids[0]
	var originalCipher []byte
	if err := e.st.Update(func(tx *store.Tx) error {
		raw := bytes.Clone(tx.GetRaw("record_envelopes", bad))
		originalCipher = bytes.Clone(raw)
		if missing {
			return tx.Delete("record_envelopes", bad)
		}
		raw[len(raw)-1] ^= 1
		return tx.PutRaw("record_envelopes", bad, raw)
	}); err != nil {
		t.Fatal(err)
	}
	e.advance(31 * time.Second)
	lease := e.lease("native-corrupt-quarantine")
	for range 4 {
		if err := e.ar.Step(ctx, lease); err != nil {
			t.Fatal(err)
		}
	}
	lost := e.custody(bad)
	if lost == nil || lost.State != contract.ArchiveLost || len(lost.History) != 2 || lost.History[1].Transition != contract.CustodyLost {
		t.Fatal("corruption was silently skipped or falsely committed", lost)
	}
	for _, id := range ids[1:] {
		c := e.custody(id)
		if c == nil || c.State != contract.ArchiveCommitted {
			t.Fatal("corrupt member stranded healthy peer", id, c)
		}
	}
	if err := e.st.Update(func(tx *store.Tx) error { return tx.PutLegacyRaw("record_envelopes", bad, originalCipher) }); err != nil {
		t.Fatal(err)
	}
	e.advance(e.ar.Config().LostRecheck + time.Second)
	reconcileLease, err := work.Acquire(e.st, archive.ReconcilerLease, "native-restored-local", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	var item *work.Item
	if err := e.st.View(func(tx *store.Tx) error {
		var err error
		item, err = work.Get(tx, archive.QueueCustody, bad)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if item == nil {
		t.Fatal("lost record has no durable recheck")
	}
	if err := e.ar.Reconcile(ctx, reconcileLease, *item); err != nil {
		t.Fatal("restored local recheck", err)
	}
	// Recovery starts a new pending interval; a sparse record follows the
	// ordinary segment-age policy instead of a leftover eager rebuild job.
	e.advance(e.ar.Config().SegmentMaxAge + time.Second)
	for range 4 {
		if err := e.ar.Step(ctx, lease); err != nil {
			t.Fatal(err)
		}
	}
	recovered := e.custody(bad)
	if recovered.State != contract.ArchiveCommitted || len(recovered.History) != 4 || recovered.History[2].Transition != contract.CustodyRecovered || recovered.History[3].Transition != contract.CustodyCommitted {
		t.Fatal("restored corruption history lost", recovered)
	}

}
