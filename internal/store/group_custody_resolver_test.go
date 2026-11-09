package store

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/drost-ai/sentry/internal/contract"
)

func TestNativeCustodyResolvesOpenClaimedCommittedAndProjection(t *testing.T) {
	e := newEnv(t)
	s := e.open(t, nil)
	defer s.Close()
	now := time.Now().UTC()
	s.clock = func() time.Time { return now }
	cfg := testGroupRetention()
	cfg.CustodyMode = SealedGroupCustodyV1
	cfg.ArchiveClass = "standard"
	if err := s.ConfigureEvidenceGroups(cfg); err != nil {
		t.Fatal(err)
	}
	id := commitSensor(t, s, 1)
	check := func(state, segment string) {
		t.Helper()
		if err := s.View(func(tx *Tx) error {
			c, handled, err := tx.ResolveNativeCustody(id)
			if err != nil {
				return err
			}
			if !handled || c.State != state || c.SegmentID != segment || c.QueuedAt.IsZero() || c.Bytes <= 0 {
				t.Fatal("wrong effective custody", c, handled)
			}
			obs, found, err := tx.SensorObservation(id)
			if err != nil {
				return err
			}
			if !found || obs.Durability.Archive != state {
				t.Fatal("projection diverged", obs.Durability)
			}
			return nil
		}); err != nil {
			t.Fatal(err)
		}
	}
	check(contract.ArchivePending, "")
	var group string
	if err := s.View(func(tx *Tx) error {
		g, err := tx.EvidenceGroupFor(id)
		if err != nil {
			return err
		}
		group = g.ID
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	now = now.Add(2 * time.Second)
	for range 2 {
		if err := s.Update(func(tx *Tx) error { _, err := tx.SealEvidenceGroups(64); return err }); err != nil {
			t.Fatal(err)
		}
	}
	check(contract.ArchivePending, "")
	if err := s.SealGroupCustody(context.Background(), group); err != nil {
		t.Fatal(err)
	}
	claim, err := s.PrepareCustodyClaim(context.Background(), group, contract.NewID("sg"), 1)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Update(func(tx *Tx) error { return tx.ApplyCustodyClaim(claim, func(*Tx) error { return nil }) }); err != nil {
		t.Fatal(err)
	}
	check(contract.ArchivePending, claim.segment)
	proof := CustodyObjectProof{Segment: claim.segment, ObjectVersion: "v", ObjectSHA256: digest([]byte("object")), ManifestVersion: "m", ManifestSHA256: digest([]byte("manifest"))}
	p, err := s.PrepareCustodyPublication(context.Background(), proof, []CustodyClaimReference{claim.Reference()})
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Update(func(tx *Tx) error {
		return tx.ApplyCustodyPublication(p, func(*Tx, CustodyObjectProof) error { return nil }, func(*Tx, time.Time) error { return nil })
	}); err != nil {
		t.Fatal(err)
	}
	check(contract.ArchiveCommitted, claim.segment)
	if err := s.Update(func(tx *Tx) error {
		restore, err := tx.RouteGroup(group+"_d", custodySealState)
		if err != nil {
			return err
		}
		defer restore()
		return tx.Delete(custodySealState, "head/"+group)
	}); err != nil {
		t.Fatal(err)
	}
	if err := s.View(func(tx *Tx) error { _, _, err := tx.ResolveNativeCustody(id); return err }); !errors.Is(err, ErrIntegrity) {
		t.Fatal("missing live proof became pending", err)
	}
}
