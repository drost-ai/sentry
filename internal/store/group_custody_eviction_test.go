package store

import (
	"errors"
	"testing"
	"time"
)

func TestNativeGroupEvictionNeedsCommitAndRechecksLateOwners(t *testing.T) {
	s, group, _, publication := custodyPublicationFixture(t)
	auth := func(*Tx) error { return nil }
	if err := s.Update(func(tx *Tx) error {
		reason, err := tx.EvictNativeGroupRaw(group, auth)
		if err == nil && reason != "pending_custody" {
			t.Fatal("pending custody permitted eviction", reason)
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if err := s.Update(func(tx *Tx) error {
		return tx.ApplyCustodyPublication(publication, func(*Tx, CustodyObjectProof) error { return nil }, func(*Tx, time.Time) error { return nil })
	}); err != nil {
		t.Fatal(err)
	}
	calls := 0
	if err := s.Update(func(tx *Tx) error {
		reason, err := tx.EvictNativeGroupRaw(group, func(tx *Tx) error {
			calls++
			if calls == 2 {
				return tx.ProtectGroupEvidence(publication.Members()[0].Member.EvidenceID, "citation", "eviction-race", false)
			}
			return nil
		})
		if err == nil && reason != "protection_changed" {
			t.Fatal("new protection was ignored", reason)
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if calls != 2 {
		t.Fatal("final authorization not reached", calls)
	}
	if err := s.View(func(tx *Tx) error {
		g, err := tx.EvidenceGroup(group)
		if err == nil && (g.RawEvictedAt != nil || g.RawRetiredAt != nil) {
			t.Fatal("deferred eviction changed raw availability", g)
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
}

func TestNativeRetirementHandledPostEffectFailureStillAborts(t *testing.T) {
	s, group, ids := retirementReviewFixture(t)
	failure := errors.New("injected post-retirement resource failure")
	s.AddGroupRawRetired(func(*Tx, *EvidenceGroup) error { return failure })
	if err := s.Update(func(tx *Tx) error {
		_, err := tx.RetireEvidenceGroup(group, func(*Tx) error { return nil })
		if !errors.Is(err, failure) {
			t.Fatal("did not reach post-effect failure", err)
		}
		return nil // a caller cannot accidentally commit the native slot effect
	}); err == nil {
		t.Fatal("handled failure committed half retirement")
	}
	if err := s.View(func(tx *Tx) error {
		g, err := tx.EvidenceGroup(group)
		if err != nil {
			return err
		}
		if g.RawRetiredAt != nil {
			t.Fatal("logical raw marker survived aborted effect")
		}
		_, err = tx.RecordEnvelope(ids[0])
		return err
	}); err != nil {
		t.Fatal("rollback lost native bytes", err)
	}
}
