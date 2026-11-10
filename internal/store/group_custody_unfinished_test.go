package store

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/drost-ai/sentry/internal/catalog"
	"github.com/drost-ai/sentry/internal/contract"
)

func unfinishedClaimsFixture(t *testing.T) (*Store, string, []*PreparedCustodyClaim) {
	t.Helper()
	s, group, _ := sealedMembershipFixture(t, 257)
	if err := s.SealGroupCustody(context.Background(), group); err != nil {
		t.Fatal(err)
	}
	var claims []*PreparedCustodyClaim
	for _, size := range []int{1, 255, 1} {
		p, err := s.PrepareCustodyClaim(context.Background(), group, contract.NewID("sg"), size)
		if err != nil {
			t.Fatal(err)
		}
		if err := s.Update(func(tx *Tx) error { return tx.ApplyCustodyClaim(p, func(*Tx) error { return nil }) }); err != nil {
			t.Fatal(err)
		}
		claims = append(claims, p)
	}
	return s, group, claims
}

func TestLegacyZeroUnfinishedConversionCommitsBeforeDerivedRetirement(t *testing.T) {
	for _, alreadyRaw := range []bool{false, true} {
		t.Run(map[bool]string{false: "both-due", true: "raw-already-collected"}[alreadyRaw], func(t *testing.T) {
			s, group, _, p := custodyPublicationFixture(t)
			if err := s.Update(func(tx *Tx) error {
				return tx.ApplyCustodyPublication(p, func(*Tx, CustodyObjectProof) error { return nil }, func(*Tx, time.Time) error { return nil })
			}); err != nil {
				t.Fatal(err)
			}
			now := s.Now().Add(time.Minute)
			s.clock = func() time.Time { return now }
			req := settlement(3, "legacy-zero-retire", s.Incarnation())
			req.Epoch = layoutEpoch
			if _, err := s.Settle(layoutSensor, req); err != nil {
				t.Fatal(err)
			}
			if alreadyRaw {
				if err := s.Update(func(tx *Tx) error {
					out, err := tx.RetireEvidenceGroupForPolicy(group, 2, 1000, func(*Tx) error { return nil })
					if err == nil && (out.Raw != 3 || out.Derived != 0) {
						t.Fatal("fixture did not separate raw and derived", out)
					}
					return err
				}); err != nil {
					t.Fatal(err)
				}
				if err := s.CollectEvidenceGroup(context.Background(), group, true, func(*Tx) error { return nil }); err != nil {
					t.Fatal(err)
				}
			}
			if err := s.Update(func(tx *Tx) error {
				h, err := tx.GroupCustodySeal(group)
				if err != nil {
					return err
				}
				v, err := tx.custodyCoverage(h)
				if err != nil {
					return err
				}
				v.UnfinishedAssignments = nil
				v.MAC = s.coverageStateMAC(v)
				return tx.putCoverageValue(group, coverageStateKey(group), v)
			}); err != nil {
				t.Fatal(err)
			}
			var first GroupRetirement
			if err := s.Update(func(tx *Tx) error {
				var err error
				first, err = tx.RetireEvidenceGroup(group, func(*Tx) error { return nil })
				return err
			}); err != nil {
				t.Fatal("legacy conversion and retirement could not commit", err)
			}
			if first.Derived != 0 || first.Deferred != "coverage_state_upgrade" || !alreadyRaw && first.Raw != 3 || alreadyRaw && first.Raw != 0 {
				t.Fatal("legacy conversion did not stage one bounded commit", first)
			}
			if err := s.Update(func(tx *Tx) error {
				out, err := tx.RetireEvidenceGroup(group, func(*Tx) error { return nil })
				if err == nil && (out.Raw != 0 || out.Derived != 3) {
					t.Fatal("converted group did not converge without double expiry", out)
				}
				return err
			}); err != nil {
				t.Fatal(err)
			}
			events, _, _, _, err := s.ReadEvents(0, 1000, 1000, nil)
			if err != nil {
				t.Fatal(err)
			}
			raw, derived := 0, 0
			for _, event := range events {
				if event.Type == contract.EventSensorGroupRetired {
					var data struct{ Raw, Derived bool }
					var values map[string]json.RawMessage
					if err := json.Unmarshal(event.Data, &values); err != nil {
						t.Fatal(err)
					}
					if err := json.Unmarshal(values["raw_retired"], &data.Raw); err != nil {
						t.Fatal(err)
					}
					if err := json.Unmarshal(values["derived_retired"], &data.Derived); err != nil {
						t.Fatal(err)
					}
					if data.Raw {
						raw++
					}
					if data.Derived {
						derived++
					}
				}
			}
			if raw != 1 || derived != 1 {
				t.Fatal("conversion lost or duplicated phase retirement events", raw, derived)
			}
		})
	}
}

func TestRawRetiredUnfinishedAssignmentsRecoverWithoutRevivingQueues(t *testing.T) {
	s, group, claim, _ := custodyPublicationFixture(t)
	for _, member := range claim.members {
		if err := s.Update(func(tx *Tx) error {
			_, err := tx.MaterializeNativeCustody(member.EvidenceID, func(tx *Tx, prior NativeCustody) error {
				return tx.PutLegacy(sensorCustodyBucket, member.EvidenceID, prior)
			})
			return err
		}); err != nil {
			t.Fatal(err)
		}
	}
	now := s.Now().Add(time.Minute)
	s.clock = func() time.Time { return now }
	settle := func(key string) {
		t.Helper()
		req := settlement(3, key, s.Incarnation())
		req.Epoch = layoutEpoch
		if _, err := s.Settle(layoutSensor, req); err != nil {
			t.Fatal(err)
		}
	}
	settle("unfinished-before-restore")
	if err := s.Update(func(tx *Tx) error {
		out, err := tx.RetireEvidenceGroup(group, func(*Tx) error { return nil })
		if err == nil && (out.Raw != 3 || out.Derived != 0 || out.Deferred != "unfinished_claim") {
			t.Fatal("all-excluded unfinished claim lost its derived pin", out)
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if err := s.CollectEvidenceGroup(context.Background(), group, true, func(*Tx) error { return nil }); err != nil {
		t.Fatal(err)
	}
	if err := s.Update(func(tx *Tx) error {
		_, err := tx.BeginRestoreGeneration(RestorePoint{RestoreID: "rs_raw_retired_unfinished"})
		return err
	}); err != nil {
		t.Fatal(err)
	}
	for attempt := range 2 {
		if err := s.Update(func(tx *Tx) error {
			cancelled, err := tx.RecoverNativePendingClaims(func(*Tx) error { return nil })
			if err == nil && (attempt == 0 && (len(cancelled) != 1 || cancelled[0] != claim.segment) || attempt == 1 && len(cancelled) != 0) {
				t.Fatal("raw-retired restore cancellation was lost or repeated", cancelled)
			}
			return err
		}); err != nil {
			t.Fatal(err)
		}
		if got := unfinishedCount(t, s, group); got != 0 {
			t.Fatal("restore cancellation did not release unfinished proof", got)
		}
	}
	if err := s.Update(func(tx *Tx) error { return tx.ApplyCustodyClaim(claim, func(*Tx) error { return nil }) }); !errors.Is(err, catalog.ErrGroupChanged) {
		t.Fatal("old claim revived after restored cancellation", err)
	}
	if _, err := s.PrepareCustodyClaim(context.Background(), group, contract.NewID("sg"), 1); !errors.Is(err, catalog.ErrGroupChanged) {
		t.Fatal("raw-retired group admitted a new claim", err)
	}
	if err := s.View(func(tx *Tx) error {
		g, err := tx.EvidenceGroup(group)
		if err != nil {
			return err
		}
		for bucket, key := range map[string]string{nativeCustodySealQueue: group, nativeCustodyReadyQueue: group, nativeCustodyOverdueQueue: TimeKey(nativeGroupOverdueDue(g)) + "\x00" + group} {
			if tx.GetRaw(bucket, key) != nil {
				t.Fatal("restore recreated native admission work for raw-retired group", bucket)
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	settle("unfinished-after-restore")
	if err := s.Update(func(tx *Tx) error {
		out, err := tx.RetireEvidenceGroup(group, func(*Tx) error { return nil })
		if err == nil && out.Derived != 3 {
			t.Fatal("restored cancellation did not release derived retirement", out)
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
}

func TestRemovingCurrentUnfinishedCounterDoesNotBecomeLegacyZero(t *testing.T) {
	s, group, _, _ := custodyPublicationFixture(t)
	if err := s.Update(func(tx *Tx) error {
		h, err := tx.GroupCustodySeal(group)
		if err != nil {
			return err
		}
		v, err := tx.custodyCoverage(h)
		if err != nil {
			return err
		}
		v.UnfinishedAssignments = nil // keep the original current-format MAC
		return tx.putCoverageValue(group, coverageStateKey(group), v)
	}); err != nil {
		t.Fatal(err)
	}
	if err := s.View(func(tx *Tx) error {
		h, err := tx.GroupCustodySeal(group)
		if err != nil {
			return err
		}
		_, err = tx.custodyCoverage(h)
		return err
	}); !errors.Is(err, ErrIntegrity) {
		t.Fatal("stripped authenticated counter became permission to reconstruct zero", err)
	}
}

func unfinishedCount(t *testing.T, s *Store, group string) uint64 {
	t.Helper()
	var count uint64
	if err := s.View(func(tx *Tx) error {
		h, err := tx.GroupCustodySeal(group)
		if err != nil {
			return err
		}
		state, err := tx.custodyCoverage(h)
		if err == nil {
			count = *state.UnfinishedAssignments
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
	return count
}

func TestAuthorizerCancelsLastUnfinishedClaimBeforeDerivedPreparation(t *testing.T) {
	s, group, claim, _ := custodyPublicationFixture(t)
	for _, member := range claim.members {
		if err := s.Update(func(tx *Tx) error {
			_, err := tx.MaterializeNativeCustody(member.EvidenceID, func(tx *Tx, prior NativeCustody) error {
				return tx.PutLegacy(sensorCustodyBucket, member.EvidenceID, prior)
			})
			return err
		}); err != nil {
			t.Fatal(err)
		}
	}
	now := s.Now().Add(time.Minute)
	s.clock = func() time.Time { return now }
	req := settlement(3, "last-claim-in-authorizer", s.Incarnation())
	req.Epoch = layoutEpoch
	if _, err := s.Settle(layoutSensor, req); err != nil {
		t.Fatal(err)
	}
	var prepared GroupRetirement
	if err := s.Update(func(tx *Tx) error {
		var err error
		prepared, err = tx.RetireEvidenceGroup(group, func(tx *Tx) error {
			return tx.CancelCustodyClaim(claim.Reference(), func(*Tx) error { return nil })
		})
		return err
	}); err != nil {
		t.Fatal("authorizer's exact cancellation could not commit before derived drop", err)
	}
	if prepared.Raw != 3 || prepared.Derived != 0 || prepared.Deferred != "coverage_preparation" || unfinishedCount(t, s, group) != 0 {
		t.Fatal("last cancellation did not commit a bounded preparation", prepared)
	}
	if err := s.Update(func(tx *Tx) error {
		out, err := tx.RetireEvidenceGroup(group, func(*Tx) error { return nil })
		if err == nil && (out.Raw != 0 || out.Derived != 3) {
			t.Fatal("last cancellation preparation did not converge", out)
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
}

func TestUnfinishedNativeAssignmentsCountTerminalTransitionsExactlyOnce(t *testing.T) {
	s, group, claims := unfinishedClaimsFixture(t)
	check := func(want uint64) {
		t.Helper()
		if got := unfinishedCount(t, s, group); got != want {
			t.Fatal("wrong unfinished assignment count", got, want)
		}
	}
	check(3)
	abort := errors.New("cancel commit aborted")
	if err := s.Update(func(tx *Tx) error {
		if err := tx.CancelCustodyClaim(claims[0].Reference(), func(*Tx) error { return nil }); err != nil {
			return err
		}
		return abort
	}); !errors.Is(err, abort) {
		t.Fatal(err)
	}
	check(3)
	for range 2 {
		if err := s.Update(func(tx *Tx) error {
			return tx.CancelCustodyClaim(claims[0].Reference(), func(*Tx) error { return nil })
		}); err != nil {
			t.Fatal(err)
		}
		check(2)
	}
	p, err := s.PrepareCustodyPublication(context.Background(), CustodyObjectProof{Segment: claims[1].segment, ObjectVersion: "exact-object", ObjectSHA256: strings.Repeat("a", 64), ManifestVersion: "exact-manifest", ManifestSHA256: strings.Repeat("b", 64)}, []CustodyClaimReference{claims[1].Reference()})
	if err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if err := s.Update(func(tx *Tx) error {
			return tx.ApplyCustodyPublication(p, func(*Tx, CustodyObjectProof) error { return nil }, func(*Tx, time.Time) error { return nil })
		}); err != nil {
			t.Fatal(err)
		}
		check(1)
	}
	if err := s.Update(func(tx *Tx) error {
		return tx.CancelCustodyClaim(claims[2].Reference(), func(*Tx) error { return nil })
	}); err != nil {
		t.Fatal(err)
	}
	check(0)
}

func TestLegacyUnfinishedAssignmentsRequireEveryAuthenticatedCell(t *testing.T) {
	for _, broken := range []bool{false, true} {
		t.Run(map[bool]string{false: "all-cells", true: "missing-cell"}[broken], func(t *testing.T) {
			s, group, claims := unfinishedClaimsFixture(t)
			id := claims[0].members[0].EvidenceID
			if err := s.Update(func(tx *Tx) error {
				_, err := tx.MaterializeNativeCustody(id, func(tx *Tx, prior NativeCustody) error { return tx.PutLegacy(sensorCustodyBucket, id, prior) })
				return err
			}); err != nil {
				t.Fatal(err)
			}
			var original []byte
			if err := s.Update(func(tx *Tx) error {
				h, err := tx.GroupCustodySeal(group)
				if err != nil {
					return err
				}
				state, err := tx.custodyCoverage(h)
				if err != nil {
					return err
				}
				state.UnfinishedAssignments = nil // authentic schema28 representation
				state.MAC = s.coverageStateMAC(state)
				if err := tx.putCoverageValue(group, coverageStateKey(group), state); err != nil {
					return err
				}
				if broken {
					restore, err := tx.RouteGroup(group+"_d", custodyCoverageState)
					if err != nil {
						return err
					}
					defer restore()
					return tx.Delete(custodyCoverageState, coverageCellKey(group, 1))
				}
				return nil
			}); err != nil {
				t.Fatal(err)
			}
			err := s.View(func(tx *Tx) error {
				h, err := tx.GroupCustodySeal(group)
				if err != nil {
					return err
				}
				tx.rememberGroup(custodyCoverageState, coverageStateKey(group), group+"_d")
				original = append([]byte(nil), tx.GetRaw(custodyCoverageState, coverageStateKey(group))...)
				state, err := tx.custodyCoverage(h)
				if err == nil && (*state.UnfinishedAssignments != 3 || !state.legacyAssignments) {
					t.Fatal("zero-active unfinished assignment lost in legacy reconstruction", state)
				}
				if !bytes.Equal(original, tx.GetRaw(custodyCoverageState, coverageStateKey(group))) || tx.Writes() != 0 {
					t.Fatal("read-only reconstruction changed stored authority")
				}
				return err
			})
			if broken && !errors.Is(err, ErrIntegrity) || !broken && err != nil {
				t.Fatal("legacy reconstruction accepted missing proof or rejected complete proof", err)
			}
		})
	}
}
