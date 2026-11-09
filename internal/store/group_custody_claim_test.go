package store

import (
	"context"
	"errors"
	"reflect"
	"testing"

	"github.com/drost-ai/sentry/internal/catalog"
	"github.com/drost-ai/sentry/internal/contract"
)

func TestCustodyClaimsReserveExactBitsAndRetryWithoutDoubleCredit(t *testing.T) {
	s, id, ids := sealedMembershipFixture(t, 257)
	if err := s.SealGroupCustody(context.Background(), id); err != nil {
		t.Fatal(err)
	}
	prepare := func(n int) *PreparedCustodyClaim {
		p, err := s.PrepareCustodyClaim(context.Background(), id, contract.NewID("sg"), n)
		if err != nil {
			t.Fatal(err)
		}
		return p
	}
	p1, p2 := prepare(100), prepare(100)
	if len(p1.Members()) != 100 || p1.Members()[0].EvidenceID != ids[0] || p1.Members()[99].Ordinal != 100 {
		t.Fatal("wrong prepared exact set")
	}
	copy := p1.Members()
	copy[0].EvidenceID = "caller mutation"
	if p1.Members()[0].EvidenceID != ids[0] {
		t.Fatal("caller mutated authority")
	}
	authorize := func(*Tx) error { return nil }
	abort := errors.New("abort claim")
	if err := s.Update(func(tx *Tx) error {
		if err := tx.ApplyCustodyClaim(p1, authorize); err != nil {
			return err
		}
		return abort
	}); !errors.Is(err, abort) {
		t.Fatal(err)
	}
	cost, err := s.UpdateCost(func(tx *Tx) error {
		if err := tx.ApplyCustodyClaim(p1, authorize); err != nil {
			return err
		}
		if tx.WritesIn(bucketRecords) != 0 || tx.WritesIn("custody") != 0 || tx.WritesIn("custody_pending") != 0 {
			t.Fatal("claim rewrote ordinary member rows")
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if cost.Writes != 2 {
		t.Fatal("claim writer work scales beyond cell+group", cost)
	}
	if err := s.Update(func(tx *Tx) error { return tx.ApplyCustodyClaim(p2, authorize) }); !errors.Is(err, catalog.ErrGroupChanged) {
		t.Fatal("overlapping stale grant accepted", err)
	}
	var before groupCoverageState
	if err := s.View(func(tx *Tx) error {
		h, err := tx.GroupCustodySeal(id)
		if err != nil {
			return err
		}
		before, err = tx.custodyCoverage(h)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if err := s.Update(func(tx *Tx) error { return tx.ApplyCustodyClaim(p1, authorize) }); err != nil {
		t.Fatal("lost-reply retry", err)
	}
	if err := s.View(func(tx *Tx) error {
		h, err := tx.GroupCustodySeal(id)
		if err != nil {
			return err
		}
		after, err := tx.custodyCoverage(h)
		if !reflect.DeepEqual(before, after) {
			t.Fatal("retry changed group credit")
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
	for _, n := range []int{156, 1} {
		p := prepare(n)
		if len(p.Members()) != n {
			t.Fatal("missing remainder")
		}
		if err := s.Update(func(tx *Tx) error { return tx.ApplyCustodyClaim(p, authorize) }); err != nil {
			t.Fatal(err)
		}
	}
	if p := prepare(256); p != nil {
		t.Fatal("same ordinal granted twice")
	}
}
func TestCustodyClaimChecksCurrentAuthorityAndHistory(t *testing.T) {
	s, id, _ := sealedMembershipFixture(t, 3)
	if err := s.SealGroupCustody(context.Background(), id); err != nil {
		t.Fatal(err)
	}
	p, err := s.PrepareCustodyClaim(context.Background(), id, contract.NewID("sg"), 3)
	if err != nil {
		t.Fatal(err)
	}
	denied := errors.New("lease lost")
	if err := s.Update(func(tx *Tx) error { return tx.ApplyCustodyClaim(p, func(*Tx) error { return denied }) }); !errors.Is(err, denied) {
		t.Fatal("missing authority", err)
	}
	if err := s.Update(func(tx *Tx) error { return tx.ApplyCustodyClaim(p, nil) }); !errors.Is(err, ErrIntegrity) {
		t.Fatal("nil authority accepted", err)
	}
	if err := s.Update(func(tx *Tx) error {
		_, err := tx.BeginRestoreGeneration(RestorePoint{RestoreID: "rs_claim_history"})
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if err := s.Update(func(tx *Tx) error { return tx.ApplyCustodyClaim(p, func(*Tx) error { return nil }) }); !errors.Is(err, catalog.ErrGroupChanged) {
		t.Fatal("old-history preparation accepted", err)
	}
	fresh, err := s.PrepareCustodyClaim(context.Background(), id, contract.NewID("sg"), 3)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Update(func(tx *Tx) error { return tx.ApplyCustodyClaim(fresh, func(*Tx) error { return nil }) }); err != nil {
		t.Fatal(err)
	}
}
