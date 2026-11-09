package store

import (
	"context"
	"errors"
	"github.com/drost-ai/sentry/internal/catalog"
	"github.com/drost-ai/sentry/internal/contract"
	"testing"
)

func TestNativeCancellationCannotRequeueNewOwnerOrMaterializedMember(t *testing.T) {
	s, id, claim, pub := custodyPublicationFixture(t)
	ev := claim.Members()[0].EvidenceID
	if err := s.Update(func(tx *Tx) error {
		_, err := tx.MaterializeNativeCustody(ev, func(tx *Tx, c NativeCustody) error { return tx.PutLegacy(sensorCustodyBucket, ev, c) })
		return err
	}); err != nil {
		t.Fatal(err)
	}
	auth := func(*Tx) error { return nil }
	if err := s.Update(func(tx *Tx) error { return tx.CancelCustodyClaim(claim.Reference(), auth) }); err != nil {
		t.Fatal(err)
	}
	replacement, err := s.PrepareCustodyClaim(context.Background(), id, contract.NewID("sg"), 256)
	if err != nil {
		t.Fatal(err)
	}
	if replacement == nil || len(replacement.Members()) != 2 {
		t.Fatal("cancellation returned wrong bits")
	}
	if err := s.Update(func(tx *Tx) error { return tx.ApplyCustodyClaim(replacement, auth) }); err != nil {
		t.Fatal(err)
	}
	if err := s.Update(func(tx *Tx) error { return tx.CancelCustodyClaim(claim.Reference(), auth) }); err != nil {
		t.Fatal("terminal cancel replay", err)
	}
	if again, err := s.PrepareCustodyClaim(context.Background(), id, contract.NewID("sg"), 256); err != nil || again != nil {
		t.Fatal("old owner stole replacement bits", err)
	}
	if err := s.Update(func(tx *Tx) error { return tx.ApplyCustodyClaim(claim, auth) }); !errors.Is(err, catalog.ErrGroupChanged) {
		t.Fatal("cancelled claim replayed", err)
	}
	if _, err := s.PrepareCustodyPublication(context.Background(), pub.Proof(), []CustodyClaimReference{claim.Reference()}); !errors.Is(err, catalog.ErrGroupChanged) {
		t.Fatal("cancelled publication revived", err)
	}
}
