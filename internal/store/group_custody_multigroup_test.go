package store

import (
	"context"
	"testing"
	"time"

	"github.com/drost-ai/sentry/internal/contract"
)

func TestNativeMultiGroupPublicationRollsBackEveryFrameAndCreditOnLateConflict(t *testing.T) {
	s, g0, c0, p0 := custodyPublicationFixture(t)
	ids := []string{commitSensor(t, s, 4), commitSensor(t, s, 5), commitSensor(t, s, 6)}
	var g1 string
	if err := s.View(func(tx *Tx) error {
		g, err := tx.EvidenceGroupFor(ids[0])
		if err == nil {
			g1 = g.ID
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
	now := s.Now().Add(2 * time.Second)
	s.clock = func() time.Time { return now }
	for range 2 {
		if err := s.Update(func(tx *Tx) error { _, err := tx.SealEvidenceGroups(64); return err }); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.SealGroupCustody(context.Background(), g1); err != nil {
		t.Fatal(err)
	}
	c1, err := s.PrepareCustodyClaim(context.Background(), g1, c0.segment, 3)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Update(func(tx *Tx) error { return tx.ApplyCustodyClaim(c1, func(*Tx) error { return nil }) }); err != nil {
		t.Fatal(err)
	}
	p, err := s.PrepareCustodyPublication(context.Background(), p0.proof, []CustodyClaimReference{c0.Reference(), c1.Reference()})
	if err != nil {
		t.Fatal(err)
	}
	groupIDs := map[string][]string{g0: {}, g1: {}}
	for _, m := range p.Members() {
		groupIDs[m.Group] = append(groupIDs[m.Group], m.Member.EvidenceID)
	}
	var before uint64
	if err := s.View(func(tx *Tx) error { before, _ = tx.Head(); return nil }); err != nil {
		t.Fatal(err)
	}
	auth := func(*Tx, CustodyObjectProof) error { return nil }
	firstEmitted := false
	if err := s.Update(func(tx *Tx) error {
		return tx.PublishNativeCustody(p, auth, func(tx *Tx, _ time.Time, emit NativeCustodyFrameWriter) error {
			if err := emit(g0, groupIDs[g0]); err != nil {
				return err
			}
			firstEmitted = true
			if err := tx.CancelCustodyClaim(c1.Reference(), func(*Tx) error { return nil }); err != nil {
				return err
			}
			return emit(g1, groupIDs[g1])
		})
	}); err == nil {
		t.Fatal("late second-group ownership conflict committed publication")
	}
	if !firstEmitted {
		t.Fatal("test failed before a first-group frame was staged")
	}
	if err := s.View(func(tx *Tx) error {
		head, _ := tx.Head()
		if head != before {
			t.Fatal("aborted multi-group frame entered journal", head, before)
		}
		for _, m := range p.Members() {
			c, _, err := tx.ResolveNativeCustody(m.Member.EvidenceID)
			if err != nil {
				return err
			}
			if c.State != contract.ArchivePending || c.CommittedAt != nil {
				t.Fatal("partial group commitment visible", c)
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if err := s.Update(func(tx *Tx) error {
		return tx.PublishNativeCustody(p, auth, func(_ *Tx, _ time.Time, emit NativeCustodyFrameWriter) error {
			if err := emit(g0, groupIDs[g0]); err != nil {
				return err
			}
			return emit(g1, groupIDs[g1])
		})
	}); err != nil {
		t.Fatal("rollback did not preserve original owners for retry", err)
	}
	if err := s.Update(func(tx *Tx) error {
		return tx.PublishNativeCustody(p, auth, func(*Tx, time.Time, NativeCustodyFrameWriter) error {
			t.Fatal("reply retry repeated multi-group frames")
			return nil
		})
	}); err != nil {
		t.Fatal(err)
	}
	if err := s.View(func(tx *Tx) error {
		for _, m := range p.Members() {
			c, _, err := tx.ResolveNativeCustody(m.Member.EvidenceID)
			if err != nil {
				return err
			}
			if c.State != contract.ArchiveCommitted || len(c.History) != 2 {
				t.Fatal("multi-group retry did not commit exactly once", c)
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}
