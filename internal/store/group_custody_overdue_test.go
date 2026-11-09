package store

import (
	"context"
	"errors"
	"github.com/drost-ai/sentry/internal/catalog"
	"github.com/drost-ai/sentry/internal/contract"
	"testing"
	"time"
)

func TestNativeOverduePersistsExactHistoryAndFencesPreparedCommit(t *testing.T) {
	s, id, claim, publication := custodyPublicationFixture(t)
	later := s.Now().Add(11 * time.Minute)
	s.clock = func() time.Time { return later }
	p, err := s.PrepareCustodyOverdue(context.Background(), id, 0)
	if err != nil || p == nil {
		t.Fatal(p, err)
	}
	before := s.JournalHead()
	if err := s.Update(func(tx *Tx) error { return tx.ApplyCustodyOverdue(p, func(*Tx) error { return nil }) }); err != nil {
		t.Fatal(err)
	}
	if s.JournalHead() != before+1 {
		t.Fatal("wrong exact overdue frame count")
	}
	if err := s.View(func(tx *Tx) error {
		for _, m := range claim.Members() {
			c, handled, err := tx.ResolveNativeCustody(m.EvidenceID)
			if err != nil {
				return err
			}
			if !handled || c.State != contract.ArchiveOverdue || len(c.History) != 2 || !c.History[1].At.Equal(later) || c.History[1].SegmentID != claim.segment {
				t.Fatal("wrong overdue history", c)
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if err := s.Update(func(tx *Tx) error {
		return tx.ApplyCustodyPublication(publication, func(*Tx, CustodyObjectProof) error { return nil }, func(*Tx, time.Time) error { return nil })
	}); !errors.Is(err, catalog.ErrGroupChanged) {
		t.Fatal("old prepared publication ignored overdue version", err)
	}
	again, err := s.PrepareCustodyOverdue(context.Background(), id, 0)
	if err != nil || again != nil {
		t.Fatal("overdue notification repeated", err)
	}
}

func TestNativeOverdueRecoveryPublishesRevisionThreeWithoutOrdinaryRows(t *testing.T) {
	s, id, claim, p := custodyPublicationFixture(t)
	later := s.Now().Add(11 * time.Minute)
	s.clock = func() time.Time { return later }
	overdue, err := s.PrepareCustodyOverdue(context.Background(), id, 0)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Update(func(tx *Tx) error { return tx.ApplyCustodyOverdue(overdue, func(*Tx) error { return nil }) }); err != nil {
		t.Fatal(err)
	}
	recovered, err := s.PrepareCustodyPublication(context.Background(), p.proof, []CustodyClaimReference{claim.Reference()})
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Update(func(tx *Tx) error {
		return tx.PublishNativeCustody(recovered, func(*Tx, CustodyObjectProof) error { return nil }, func(tx *Tx, _ time.Time, emit NativeCustodyFrameWriter) error {
			var ids []string
			for _, m := range recovered.Members() {
				ids = append(ids, m.Member.EvidenceID)
			}
			return emit(id, ids)
		})
	}); err != nil {
		t.Fatal(err)
	}
	if err := s.View(func(tx *Tx) error {
		for _, m := range claim.Members() {
			c, _, err := tx.ResolveNativeCustody(m.EvidenceID)
			if err != nil {
				return err
			}
			if c.State != contract.ArchiveCommitted || len(c.History) != 3 || c.History[2].Transition != contract.CustodyRecovered {
				t.Fatal("wrong recovered history", c)
			}
		}
		if tx.GetRaw(sensorCustodyBucket, claim.Members()[0].EvidenceID) != nil {
			t.Fatal("ordinary native custody row created")
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}

func TestNativePreparedOverduePublicationReturnsDetachedClock(t *testing.T) {
	s, id, claim, p := custodyPublicationFixture(t)
	later := s.Now().Add(11 * time.Minute)
	s.clock = func() time.Time { return later }
	overdue, err := s.PrepareCustodyOverdue(context.Background(), id, 0)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Update(func(tx *Tx) error { return tx.ApplyCustodyOverdue(overdue, func(*Tx) error { return nil }) }); err != nil {
		t.Fatal(err)
	}
	prepared, err := s.PrepareCustodyPublication(context.Background(), p.proof, []CustodyClaimReference{claim.Reference()})
	if err != nil {
		t.Fatal(err)
	}
	copy := prepared.Members()
	*copy[0].OverdueAt = copy[0].OverdueAt.Add(time.Hour)
	if !prepared.Members()[0].OverdueAt.Equal(later) {
		t.Fatal("caller altered prepared history")
	}
}
