package store

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/drost-ai/sentry/internal/catalog"
	"github.com/drost-ai/sentry/internal/contract"
)

func custodyPublicationFixture(t *testing.T) (*Store, string, *PreparedCustodyClaim, *PreparedCustodyPublication) {
	s, id, _ := sealedMembershipFixture(t, 3)
	if err := s.SealGroupCustody(context.Background(), id); err != nil {
		t.Fatal(err)
	}
	claim, err := s.PrepareCustodyClaim(context.Background(), id, contract.NewID("sg"), 3)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Update(func(tx *Tx) error { return tx.ApplyCustodyClaim(claim, func(*Tx) error { return nil }) }); err != nil {
		t.Fatal(err)
	}
	proof := CustodyObjectProof{Segment: claim.segment, ObjectVersion: "exact-object-v1", ObjectSHA256: strings.Repeat("a", 64), ManifestVersion: "exact-manifest-v1", ManifestSHA256: strings.Repeat("b", 64)}
	p, err := s.PrepareCustodyPublication(context.Background(), proof, []CustodyClaimReference{claim.Reference()})
	if err != nil {
		t.Fatal(err)
	}
	return s, id, claim, p
}
func TestCustodyPublicationOldViewRollbackAtomicCreditAndReplyRetry(t *testing.T) {
	s, id, _, p := custodyPublicationFixture(t)
	auth := func(*Tx, CustodyObjectProof) error { return nil }
	abort := errors.New("object/work publication failed")
	callback := func(tx *Tx, at time.Time) error {
		h, err := tx.GroupCustodySeal(id)
		if err != nil {
			return err
		}
		state, err := tx.custodyCoverage(h)
		if err != nil {
			return err
		}
		if state.Committed != 0 {
			t.Fatal("callback observed premature native commitment")
		}
		return tx.Put("test_custody_publication", "segment+frames+work", at)
	}
	if err := s.Update(func(tx *Tx) error {
		return tx.ApplyCustodyPublication(p, auth, func(tx *Tx, at time.Time) error {
			if err := callback(tx, at); err != nil {
				return err
			}
			return abort
		})
	}); !errors.Is(err, abort) {
		t.Fatal(err)
	}
	if err := s.View(func(tx *Tx) error {
		if tx.GetRaw("test_custody_publication", "segment+frames+work") != nil {
			t.Fatal("failed publication leaked callback writes")
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if err := s.Update(func(tx *Tx) error { return tx.ApplyCustodyPublication(p, auth, callback) }); err != nil {
		t.Fatal(err)
	}
	if err := s.Update(func(tx *Tx) error {
		return tx.ApplyCustodyPublication(p, auth, func(*Tx, time.Time) error { t.Fatal("retry re-emitted callback"); return nil })
	}); err != nil {
		t.Fatal(err)
	}
	if err := s.View(func(tx *Tx) error {
		h, err := tx.GroupCustodySeal(id)
		if err != nil {
			return err
		}
		state, err := tx.custodyCoverage(h)
		if state.Committed != 3 || state.Excluded != 0 {
			t.Fatal("wrong/double publication credit", state)
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
	wrong := p.proof
	wrong.ManifestSHA256 = strings.Repeat("c", 64)
	if _, err := s.PrepareCustodyPublication(context.Background(), wrong, []CustodyClaimReference{p.cells[0].Ref}); !errors.Is(err, catalog.ErrGroupChanged) {
		t.Fatal("same-version wrong manifest digest treated as committed", err)
	}
}
func TestCustodyPublicationRechecksAfterOldStateCallbackAndHistory(t *testing.T) {
	s, id, claim, p := custodyPublicationFixture(t)
	auth := func(*Tx, CustodyObjectProof) error { return nil }
	if err := s.Update(func(tx *Tx) error {
		return tx.ApplyCustodyPublication(p, auth, func(tx *Tx, _ time.Time) error {
			h, err := tx.GroupCustodySeal(id)
			if err != nil {
				return err
			}
			state, err := tx.custodyCoverage(h)
			if err != nil {
				return err
			}
			cell, _, err := tx.custodyCoverageCell(h, state, claim.cell.Index)
			if err != nil {
				return err
			}
			cell.Version++
			cell.MAC = tx.s.coverageCellMAC(cell)
			return tx.putCoverageValue(id, coverageCellKey(id, cell.Index), cell)
		})
	}); !errors.Is(err, catalog.ErrGroupChanged) {
		t.Fatal("callback invalidation bypassed publication CAS", err)
	}
	if err := s.Update(func(tx *Tx) error {
		_, err := tx.BeginRestoreGeneration(RestorePoint{RestoreID: "rs_publication_history"})
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if err := s.Update(func(tx *Tx) error {
		return tx.ApplyCustodyPublication(p, auth, func(*Tx, time.Time) error { return nil })
	}); !errors.Is(err, catalog.ErrGroupChanged) {
		t.Fatal("old history publication accepted", err)
	}
}

func TestCustodyClaimReferencesFenceOriginAndPreserveImportedClaimHistory(t *testing.T) {
	one, id, claim, p := custodyPublicationFixture(t)
	two, other, _ := sealedMembershipFixture(t, 3)
	if id != other {
		t.Fatal("fixture numeric IDs differ")
	}
	if err := two.SealGroupCustody(context.Background(), other); err != nil {
		t.Fatal(err)
	}
	fresh, err := two.PrepareCustodyClaim(context.Background(), other, claim.segment, 3)
	if err != nil {
		t.Fatal(err)
	}
	if err := two.Update(func(tx *Tx) error { return tx.ApplyCustodyClaim(fresh, func(*Tx) error { return nil }) }); err != nil {
		t.Fatal(err)
	}
	if _, err := two.PrepareCustodyPublication(context.Background(), p.proof, []CustodyClaimReference{claim.Reference()}); !errors.Is(err, catalog.ErrGroupChanged) {
		t.Fatal("foreign reference aliased equal numeric group/cell/segment IDs", err)
	}
	ref := claim.Reference()
	if err := one.Update(func(tx *Tx) error {
		_, err := tx.BeginRestoreGeneration(RestorePoint{RestoreID: "rs_reference_origin"})
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := one.PrepareCustodyPublication(context.Background(), p.proof, []CustodyClaimReference{ref}); !errors.Is(err, catalog.ErrGroupChanged) {
		t.Fatal("uncommitted old-history claim requires explicit recovery", err)
	}
}

func TestNativePublicationCannotCrossUnimplementedOverdueBoundary(t *testing.T) {
	s, _, claim, p := custodyPublicationFixture(t)
	at := s.Now().Add(11 * time.Minute)
	s.clock = func() time.Time { return at }
	if _, err := s.PrepareCustodyPublication(context.Background(), p.proof, []CustodyClaimReference{claim.Reference()}); !errors.Is(err, ErrIntegrity) {
		t.Fatal("late fresh publication skipped overdue transition", err)
	}
	called := false
	if err := s.Update(func(tx *Tx) error {
		return tx.ApplyCustodyPublication(p, func(*Tx, CustodyObjectProof) error { return nil }, func(*Tx, time.Time) error { called = true; return nil })
	}); !errors.Is(err, ErrIntegrity) || called {
		t.Fatal("prepared publication crossed missing history boundary", err, called)
	}
}
