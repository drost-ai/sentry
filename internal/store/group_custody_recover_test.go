package store

import (
	"context"
	"errors"
	"github.com/drost-ai/sentry/internal/catalog"
	"github.com/drost-ai/sentry/internal/contract"
	"testing"
)

func TestNativePendingRestoreRequiresExplicitRecoveryAndRejectsOldOwner(t *testing.T) {
	s, id, claim, p := custodyPublicationFixture(t)
	if err := s.Update(func(tx *Tx) error {
		_, err := tx.BeginRestoreGeneration(RestorePoint{RestoreID: "rs_pending_claim_recovery"})
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.PrepareCustodyPublication(context.Background(), p.proof, []CustodyClaimReference{claim.Reference()}); !errors.Is(err, catalog.ErrGroupChanged) {
		t.Fatal("old pending grant revived without recovery", err)
	}
	if err := s.Update(func(tx *Tx) error {
		ids, err := tx.RecoverNativePendingClaims(func(*Tx) error { return nil })
		if len(ids) != 1 || ids[0] != claim.segment {
			t.Fatal("wrong explicit restore cancellation", ids)
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
	replacement, err := s.PrepareCustodyClaim(context.Background(), id, contract.NewID("sg"), 3)
	if err != nil || replacement == nil {
		t.Fatal("restored pending bits unavailable", err)
	}
	if err := s.Update(func(tx *Tx) error { return tx.ApplyCustodyClaim(replacement, func(*Tx) error { return nil }) }); err != nil {
		t.Fatal(err)
	}
	if err := s.Update(func(tx *Tx) error { return tx.ApplyCustodyClaim(claim, func(*Tx) error { return nil }) }); !errors.Is(err, catalog.ErrGroupChanged) {
		t.Fatal("old claim stole recovered owner", err)
	}
}

func TestNativeRestoreClosesOpenMembershipBeforeNewOrdinalAdmission(t *testing.T) {
	e := newEnv(t)
	s := e.open(t, nil)
	defer s.Close()
	cfg := testGroupRetention()
	cfg.CustodyMode = SealedGroupCustodyV1
	cfg.ArchiveClass = "routine"
	if err := s.ConfigureEvidenceGroups(cfg); err != nil {
		t.Fatal(err)
	}
	first := commitSensor(t, s, 1)
	var original *EvidenceGroup
	if err := s.View(func(tx *Tx) error { var err error; original, err = tx.EvidenceGroupFor(first); return err }); err != nil {
		t.Fatal(err)
	}
	if err := s.Update(func(tx *Tx) error {
		_, err := tx.BeginRestoreGeneration(RestorePoint{RestoreID: "rs_open_native_close"})
		return err
	}); err != nil {
		t.Fatal(err)
	}
	next := commitSensor(t, s, 2)
	if err := s.View(func(tx *Tx) error {
		old, err := tx.EvidenceGroup(original.ID)
		if err != nil {
			return err
		}
		current, err := tx.EvidenceGroupFor(next)
		if err != nil {
			return err
		}
		if !old.Closed || old.Count != 1 || current.ID == old.ID || current.Identity.Admission == old.Identity.Admission {
			t.Fatal("restore reused open admission membership")
		}
		var row recordEntry
		_, err = tx.readRecordEntry(next, &row)
		if row.GroupOrdinal != 1 {
			t.Fatal("new incarnation reused discarded ordinal")
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
}
