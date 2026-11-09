package store

import (
	"context"
	"testing"
	"time"

	"github.com/drost-ai/sentry/internal/contract"
)

func TestNativeRawAndDerivedRetirementKeepCoverageUntilItsFloor(t *testing.T) {
	s, id, claim, p := custodyPublicationFixture(t)
	if err := s.Update(func(tx *Tx) error {
		return tx.ApplyCustodyPublication(p, func(*Tx, CustodyObjectProof) error { return nil }, func(*Tx, time.Time) error { return nil })
	}); err != nil {
		t.Fatal(err)
	}
	now := s.Now().Add(10 * time.Second)
	s.clock = func() time.Time { return now }
	auth := func(*Tx) error { return nil }
	if err := s.Update(func(tx *Tx) error {
		out, err := tx.RetireEvidenceGroup(id, auth)
		if err != nil {
			return err
		}
		if out.Raw != 3 || out.Derived != 0 || out.Deferred != "unsettled_source" {
			t.Fatal("wrong retirement/floor", out)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if err := s.CollectEvidenceGroup(context.Background(), id, true, auth); err != nil {
		t.Fatal(err)
	}
	if err := s.View(func(tx *Tx) error {
		for _, m := range claim.Members() {
			c, _, err := tx.ResolveNativeCustody(m.EvidenceID)
			if err != nil {
				return err
			}
			if c.State != contract.ArchiveCommitted {
				t.Fatal("raw collection discarded custody proof")
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := SettleSensorForTest(s, 3, "native-retire-floor", s.Incarnation()); err != nil {
		t.Fatal(err)
	}
	if err := s.Update(func(tx *Tx) error {
		out, err := tx.RetireEvidenceGroup(id, auth)
		if err != nil {
			return err
		}
		if out.Derived != 3 {
			t.Fatal("settled native metadata did not retire", out)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if err := s.CollectEvidenceGroup(context.Background(), id, false, auth); err != nil {
		t.Fatal(err)
	}
}
