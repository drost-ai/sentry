package store

import (
	"errors"
	"testing"
	"time"
)

func TestNativeCustodyReadinessRequiresAuthenticatedCommittedCoverage(t *testing.T) {
	s, id, _, p := custodyPublicationFixture(t)
	if err := s.View(func(tx *Tx) error {
		g, err := tx.EvidenceGroup(id)
		if err != nil {
			return err
		}
		if g.PendingCustody != 0 {
			t.Fatal("fixture must expose obsolete zero pending counter")
		}
		ready, err := tx.GroupCustodyReady(id)
		if err != nil {
			return err
		}
		if ready {
			t.Fatal("unpublished members counted as proved-ready reserve")
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if err := s.Update(func(tx *Tx) error {
		return tx.ApplyCustodyPublication(p, func(*Tx, CustodyObjectProof) error { return nil }, func(*Tx, time.Time) error { return nil })
	}); err != nil {
		t.Fatal(err)
	}
	if err := s.View(func(tx *Tx) error {
		ready, err := tx.GroupCustodyReady(id)
		if err == nil && !ready {
			t.Fatal("committed exact partition not ready")
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if err := s.Update(func(tx *Tx) error {
		var state groupCoverageState
		_, err := tx.coverageGet(id, coverageStateKey(id), &state)
		if err != nil {
			return err
		}
		state.Version++
		return tx.putCoverageValue(id, coverageStateKey(id), state)
	}); err != nil {
		t.Fatal(err)
	}
	if err := s.View(func(tx *Tx) error { _, err := tx.GroupCustodyReady(id); return err }); !errors.Is(err, ErrIntegrity) {
		t.Fatal("corrupt ready aggregate accepted", err)
	}
}

func TestNativeReserveReadinessExcludesMaterializedMembers(t *testing.T) {
	s, id, _, p := custodyPublicationFixture(t)
	if err := s.Update(func(tx *Tx) error {
		return tx.ApplyCustodyPublication(p, func(*Tx, CustodyObjectProof) error { return nil }, func(*Tx, time.Time) error { return nil })
	}); err != nil {
		t.Fatal(err)
	}
	ev := p.Members()[0].Member.EvidenceID
	if err := s.Update(func(tx *Tx) error {
		done, err := tx.MaterializeNativeCustody(ev, func(tx *Tx, prior NativeCustody) error { return tx.PutLegacy(sensorCustodyBucket, ev, prior) })
		if err == nil && !done {
			t.Fatal("fixture did not materialize")
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if err := s.View(func(tx *Tx) error {
		ready, err := tx.GroupCustodyReady(id)
		if ready {
			t.Fatal("excluded member was credited as an ordinary logical seed")
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
}
func TestNativeReserveReadinessRefusesMissingPublishedSeal(t *testing.T) {
	s, id, _, _ := custodyPublicationFixture(t)
	if err := s.Update(func(tx *Tx) error {
		restore, err := tx.RouteGroup(id+"_d", custodySealState)
		if err != nil {
			return err
		}
		defer restore()
		return tx.Delete(custodySealState, "head/"+id)
	}); err != nil {
		t.Fatal(err)
	}
	if err := s.View(func(tx *Tx) error { _, err := tx.GroupCustodyReady(id); return err }); !errors.Is(err, ErrIntegrity) {
		t.Fatal("active coverage with missing proof treated as unfinished", err)
	}
}
