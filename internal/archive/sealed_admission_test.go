package archive_test

import (
	"bytes"
	"github.com/drost-ai/sentry/internal/archive"
	"github.com/drost-ai/sentry/internal/contract"
	"github.com/drost-ai/sentry/internal/store"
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
