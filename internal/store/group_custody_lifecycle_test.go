package store

import (
	"context"
	"strings"
	"testing"
	"time"
)

func TestIncompleteStructuralLifecycleCannotDeletePendingSealedEvidence(t *testing.T) {
	s, id, ids := sealedMembershipFixture(t, 3)
	if err := s.SealGroupCustody(context.Background(), id); err != nil {
		t.Fatal(err)
	}
	before := string(envelopeOf(t, s, ids[0]))
	now := s.Now().Add(time.Hour)
	s.clock = func() time.Time { return now }
	if err := s.Update(func(tx *Tx) error {
		got, err := tx.RetireEvidenceGroup(id, func(*Tx) error { return nil })
		if err != nil {
			return err
		}
		if got.Raw != 0 || got.Derived != 0 || got.Deferred != "sealed_custody_lifecycle_unavailable" {
			t.Fatal("legacy counters authorized structural deletion", got)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if err := s.Update(func(tx *Tx) error {
		_, err := tx.ExpireRaw(ids[0], "not authorized by structural protocol")
		return err
	}); err == nil || !strings.Contains(err.Error(), "individual lifecycle is not enabled") {
		t.Fatal("individual expiry rewrote sealed base", err)
	}
	if err := s.EvictLocal(ids[0], func(*Tx) error { return nil }); err == nil || !strings.Contains(err.Error(), "individual lifecycle is not enabled") {
		t.Fatal("individual eviction rewrote sealed base", err)
	}
	if after := string(envelopeOf(t, s, ids[0])); after != before {
		t.Fatal("blocked lifecycle changed evidence")
	}
}
