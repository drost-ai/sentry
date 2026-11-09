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

func publicationReviewState(t *testing.T, s *Store, group string) (bool, uint64) {
	t.Helper()
	var marker bool
	var count uint64
	if err := s.View(func(tx *Tx) error {
		marker = tx.GetRaw("review_publication", "frames+segment+work") != nil
		h, err := tx.GroupCustodySeal(group)
		if err != nil {
			return err
		}
		state, err := tx.custodyCoverage(h)
		count = state.Committed
		return err
	}); err != nil {
		t.Fatal(err)
	}
	return marker, count
}

func TestReviewPublicationHandledCallbackFailureCannotCommitPartialLifecycle(t *testing.T) {
	s, group, _, p := custodyPublicationFixture(t)
	failure := errors.New("publish failed after lifecycle writes")
	var returned error
	outer := s.Update(func(tx *Tx) error {
		returned = tx.ApplyCustodyPublication(p, func(*Tx, CustodyObjectProof) error { return nil }, func(tx *Tx, _ time.Time) error {
			if err := tx.PutRaw("review_publication", "frames+segment+work", []byte("published")); err != nil {
				return err
			}
			return failure
		})
		return nil // Caller handled a publication failure; atomicity must survive.
	})
	marker, count := publicationReviewState(t, s, group)
	if !errors.Is(returned, failure) || outer == nil || marker || count != 0 {
		t.Fatalf("failed publication escaped containing-transaction abort: returned=%v outer=%v lifecycle=%v nativeCommitted=%d", returned, outer, marker, count)
	}
}

func TestReviewPublicationRecoveredPanicCannotCommitPartialLifecycle(t *testing.T) {
	s, group, _, p := custodyPublicationFixture(t)
	panicked := false
	outer := s.Update(func(tx *Tx) error {
		func() {
			defer func() {
				if recover() != nil {
					panicked = true
				}
			}()
			_ = tx.ApplyCustodyPublication(p, func(*Tx, CustodyObjectProof) error { return nil }, func(tx *Tx, _ time.Time) error {
				if err := tx.PutRaw("review_publication", "frames+segment+work", []byte("published")); err != nil {
					return err
				}
				panic("publication callback panic")
			})
		}()
		return nil
	})
	marker, count := publicationReviewState(t, s, group)
	if !panicked || outer == nil || marker || count != 0 {
		t.Fatalf("recovered publication panic escaped containing-transaction abort: panic=%v outer=%v lifecycle=%v nativeCommitted=%d", panicked, outer, marker, count)
	}
}

func TestReviewPublicationUnencodableProofVersionCannotBreakIdempotence(t *testing.T) {
	s, _, claim, original := custodyPublicationFixture(t)
	proof := original.Proof()
	proof.ObjectVersion = string([]byte{0xff})
	p, err := s.PrepareCustodyPublication(context.Background(), proof, []CustodyClaimReference{claim.Reference()})
	if err != nil {
		return
	} // Rejecting a non-exactly representable version is safe.
	if err := s.Update(func(tx *Tx) error {
		return tx.ApplyCustodyPublication(p, func(*Tx, CustodyObjectProof) error { return nil }, func(*Tx, time.Time) error { return nil })
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.PrepareCustodyPublication(context.Background(), proof, []CustodyClaimReference{claim.Reference()}); err != nil {
		t.Fatalf("accepted exact object version was normalized in storage; identical proof cannot retry: %v", err)
	}
}

func TestReviewPublicationHandledPostCallbackFailuresAbortLifecycle(t *testing.T) {
	for _, kind := range []string{"lease-loss", "history-change", "cell-change", "reentrant-publication"} {
		t.Run(kind, func(t *testing.T) {
			s, group, claim, p := custodyPublicationFixture(t)
			calls := 0
			denied := errors.New("lease lost after callback writes")
			authorize := func(*Tx, CustodyObjectProof) error {
				calls++
				if kind == "lease-loss" && calls > 1 {
					return denied
				}
				return nil
			}
			var returned error
			outer := s.Update(func(tx *Tx) error {
				returned = tx.ApplyCustodyPublication(p, authorize, func(tx *Tx, at time.Time) error {
					if err := tx.PutRaw("review_publication", "frames+segment+work", []byte("published")); err != nil {
						return err
					}
					switch kind {
					case "history-change":
						_, err := tx.BeginRestoreGeneration(RestorePoint{RestoreID: "rs_publication_callback_review"})
						return err
					case "cell-change":
						h, err := tx.GroupCustodySeal(group)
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
						return tx.putCoverageValue(group, coverageCellKey(group, cell.Index), cell)
					case "reentrant-publication":
						return tx.ApplyCustodyPublication(p, func(*Tx, CustodyObjectProof) error { return nil }, func(tx *Tx, _ time.Time) error {
							return tx.PutRaw("review_publication", "inner-frames", []byte("also published"))
						})
					}
					return nil
				})
				return nil // Handle the outer failure and attempt to commit.
			})
			marker, count := publicationReviewState(t, s, group)
			if returned == nil || outer == nil || marker || count != 0 {
				t.Fatalf("post-callback failure escaped abort (%s): returned=%v outer=%v lifecycle=%v nativeCommitted=%d", kind, returned, outer, marker, count)
			}
		})
	}
}

func TestReviewPublicationExactCommittedProofAndReplayAuthority(t *testing.T) {
	s, group, claim, p := custodyPublicationFixture(t)
	copyProof := p.Proof()
	copyProof.ObjectVersion = "caller changed copy"
	copyMembers := p.Members()
	copyMembers[0].Member.Identity.Target = "caller changed copy"
	copyMembers[0].Group = "changed"
	if p.Proof().ObjectVersion == copyProof.ObjectVersion || p.Members()[0].Group == "changed" {
		t.Fatal("returned proof/members alias prepared state")
	}
	callbackCount := 0
	if err := s.Update(func(tx *Tx) error {
		return tx.ApplyCustodyPublication(p, func(*Tx, CustodyObjectProof) error { return nil }, func(*Tx, time.Time) error { callbackCount++; return nil })
	}); err != nil {
		t.Fatal(err)
	}
	for _, field := range []string{"object-version", "manifest-version", "object-digest", "manifest-digest"} {
		t.Run(field, func(t *testing.T) {
			wrong := p.Proof()
			switch field {
			case "object-version":
				wrong.ObjectVersion += "-other"
			case "manifest-version":
				wrong.ManifestVersion += "-other"
			case "object-digest":
				wrong.ObjectSHA256 = strings.Repeat("c", 64)
			case "manifest-digest":
				wrong.ManifestSHA256 = strings.Repeat("d", 64)
			}
			if _, err := s.PrepareCustodyPublication(context.Background(), wrong, []CustodyClaimReference{claim.Reference()}); !errors.Is(err, catalog.ErrGroupChanged) {
				t.Fatal("wrong committed proof accepted", field, err)
			}
		})
	}
	denied := errors.New("current publication authority denied on replay")
	if err := s.Update(func(tx *Tx) error {
		return tx.ApplyCustodyPublication(p, func(*Tx, CustodyObjectProof) error { return denied }, func(*Tx, time.Time) error { callbackCount++; return nil })
	}); !errors.Is(err, denied) {
		t.Fatal("completed replay bypassed current authority", err)
	}
	if err := s.Update(func(tx *Tx) error {
		return tx.ApplyCustodyPublication(p, func(*Tx, CustodyObjectProof) error { return nil }, func(*Tx, time.Time) error { callbackCount++; return nil })
	}); err != nil {
		t.Fatal("identical replay", err)
	}
	_, count := publicationReviewState(t, s, group)
	if callbackCount != 1 || count != 3 {
		t.Fatal("replay duplicated frames or native credit", callbackCount, count)
	}
}

func TestReviewPublicationPreservesUnrelatedCellAndAccumulatesSameGroupCredits(t *testing.T) {
	s, group, _ := sealedMembershipFixture(t, 257)
	if err := s.SealGroupCustody(context.Background(), group); err != nil {
		t.Fatal(err)
	}
	segmentA, segmentB := contract.NewID("sg"), contract.NewID("sg")
	claim := func(segment string, limit int) *PreparedCustodyClaim {
		t.Helper()
		p, err := s.PrepareCustodyClaim(context.Background(), group, segment, limit)
		if err != nil || p == nil {
			t.Fatal("claim preparation", err)
		}
		return p
	}
	reserve := func(p *PreparedCustodyClaim) {
		t.Helper()
		if err := s.Update(func(tx *Tx) error { return tx.ApplyCustodyClaim(p, func(*Tx) error { return nil }) }); err != nil {
			t.Fatal(err)
		}
	}
	a, b0 := claim(segmentA, 1), (*PreparedCustodyClaim)(nil)
	reserve(a)
	b0 = claim(segmentB, 255)
	reserve(b0)
	b1 := claim(segmentB, 1)
	proof := func(segment string) CustodyObjectProof {
		return CustodyObjectProof{Segment: segment, ObjectVersion: "object-exact", ObjectSHA256: strings.Repeat("a", 64), ManifestVersion: "manifest-exact", ManifestSHA256: strings.Repeat("b", 64)}
	}
	pa, err := s.PrepareCustodyPublication(context.Background(), proof(segmentA), []CustodyClaimReference{a.Reference()})
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Update(func(tx *Tx) error {
		return tx.ApplyCustodyPublication(pa, func(*Tx, CustodyObjectProof) error { return nil }, func(tx *Tx, _ time.Time) error {
			// A supported claim in a different cell updates this same group's
			// aggregate/version; the publication must preserve that current state.
			return tx.ApplyCustodyClaim(b1, func(*Tx) error { return nil })
		})
	}); err != nil {
		t.Fatal("unrelated-cell mutation rejected/lost", err)
	}
	pb, err := s.PrepareCustodyPublication(context.Background(), proof(segmentB), []CustodyClaimReference{b1.Reference(), b0.Reference()})
	if err != nil {
		t.Fatal("callback lost other cell", err)
	}
	if len(pb.Members()) != 256 || pb.Members()[0].Member.Ordinal != 257 {
		t.Fatal("wrong exact cross-cell set/order")
	}
	var commonAt time.Time
	if err := s.Update(func(tx *Tx) error {
		return tx.ApplyCustodyPublication(pb, func(*Tx, CustodyObjectProof) error { return nil }, func(tx *Tx, at time.Time) error {
			h, err := tx.GroupCustodySeal(group)
			if err != nil {
				return err
			}
			state, err := tx.custodyCoverage(h)
			if err != nil {
				return err
			}
			if state.Committed != 1 {
				t.Fatal("callback did not see prior atomic group credit", state)
			}
			commonAt = at
			return nil
		})
	}); err != nil {
		t.Fatal(err)
	}
	if err := s.View(func(tx *Tx) error {
		h, err := tx.GroupCustodySeal(group)
		if err != nil {
			return err
		}
		state, err := tx.custodyCoverage(h)
		if err != nil {
			return err
		}
		if state.Committed != 257 || state.Excluded != 0 || state.CellsCreated != 2 || state.NextCell != 2 {
			t.Fatal("credits/cursor overwritten instead of accumulated", state)
		}
		for i := 0; i < 2; i++ {
			cell, _, err := tx.custodyCoverageCell(h, state, i)
			if err != nil {
				return err
			}
			assignment := cell.Assignments[segmentB]
			if assignment.CommittedAt == nil || !assignment.CommittedAt.Equal(commonAt) {
				t.Fatal("cross-cell members lost common exact commit timestamp", i, assignment)
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}
