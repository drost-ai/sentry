package store

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/drost-ai/sentry/internal/catalog"
	"github.com/drost-ai/sentry/internal/contract"
)

func independentImportMark(t *testing.T, s *Store, value string) {
	t.Helper()
	if err := s.Update(func(tx *Tx) error { return tx.PutRaw(bucketMeta, nativeImportPending, []byte(value)) }); err != nil {
		t.Fatal(err)
	}
}
func independentImportMarker(t *testing.T, s *Store) string {
	t.Helper()
	var v string
	if err := s.View(func(tx *Tx) error { v = string(tx.GetRaw(bucketMeta, nativeImportPending)); return nil }); err != nil {
		t.Fatal(err)
	}
	return v
}
func independentImportCommitted(t *testing.T) (*Store, string, *PreparedCustodyClaim, *PreparedCustodyPublication) {
	t.Helper()
	s, g, c, p := custodyPublicationFixture(t)
	if err := s.Update(func(tx *Tx) error {
		return tx.ApplyCustodyPublication(p, func(*Tx, CustodyObjectProof) error { return nil }, func(*Tx, time.Time) error { return nil })
	}); err != nil {
		t.Fatal(err)
	}
	return s, g, c, p
}
func TestIndependentNativeImportRejectsInvalidSource(t *testing.T) {
	for _, kind := range []string{"no_marker", "wrong_marker", "orphan_key", "missing_proof", "expired_base", "evicted_base", "missing_group", "retired_group"} {
		t.Run(kind, func(t *testing.T) {
			s, g, _, p := custodyPublicationFixture(t)
			id := p.Members()[0].Member.EvidenceID
			if kind != "no_marker" {
				v := "v1"
				if kind == "wrong_marker" {
					v = "invalid"
				}
				independentImportMark(t, s, v)
			}
			if err := s.Update(func(tx *Tx) error {
				n, err := tx.nativeGroups()
				if err != nil {
					return err
				}
				switch kind {
				case "orphan_key":
					return n.PutGroup(g+"_d", bucketRecords, []byte("ev1_"+strings.Repeat("f", 32)), []byte{})
				case "missing_proof":
					return n.DeleteGroupKey(g+"_d", custodySealState, []byte("head/"+g))
				case "expired_base", "evicted_base":
					raw, err := n.GetGroup(g+"_d", bucketRecords, []byte(id))
					if err != nil {
						return err
					}
					var row recordEntry
					if err := json.Unmarshal(raw, &row); err != nil {
						return err
					}
					at := time.Now().UTC()
					if kind == "expired_base" {
						row.ExpiredAt = &at
					} else {
						row.EvictedAt = &at
					}
					raw, _ = json.Marshal(row)
					return n.PutGroup(g+"_d", bucketRecords, []byte(id), raw)
				case "missing_group":
					if err := n.RetireGroup(g + "_d"); err != nil {
						return err
					}
					return n.PhysicalDropGroup(g + "_d")
				case "retired_group":
					return n.RetireGroup(g + "_d")
				}
				return nil
			}); err != nil {
				t.Fatal(err)
			}
			err := s.RebindImportedNativeCustody(context.Background())
			if err == nil {
				var sealErr error
				_ = s.View(func(tx *Tx) error { _, sealErr = tx.GroupCustodySeal(g); return nil })
				t.Fatalf("invalid import was rebound: %s, seal now=%v, marker=%q", kind, sealErr, independentImportMarker(t, s))
			}
			if kind != "no_marker" && independentImportMarker(t, s) == "" {
				t.Fatal("failed import consumed marker")
			}
		})
	}
}
func TestIndependentNativeImportRepairsWorkQueues(t *testing.T) {
	for _, kind := range []string{"unclaimed_missing_ready", "terminal_stale_ready"} {
		t.Run(kind, func(t *testing.T) {
			var s *Store
			var g string
			if kind == "terminal_stale_ready" {
				s, g, _, _ = independentImportCommitted(t)
			} else {
				var ids []string
				s, g, ids = sealedMembershipFixture(t, 1)
				_ = ids
				if err := s.SealGroupCustody(context.Background(), g); err != nil {
					t.Fatal(err)
				}
			}
			independentImportMark(t, s, "v1")
			if err := s.Update(func(tx *Tx) error {
				if kind == "unclaimed_missing_ready" {
					return tx.Delete(nativeCustodyReadyQueue, g)
				}
				return tx.PutRaw(nativeCustodyReadyQueue, g, []byte("1"))
			}); err != nil {
				t.Fatal(err)
			}
			if err := s.RebindImportedNativeCustody(context.Background()); err != nil {
				t.Fatal(err)
			}
			if err := s.Update(func(tx *Tx) error {
				_, err := tx.BeginRestoreGeneration(RestorePoint{RestoreID: "rs_independent_queue_" + kind})
				return err
			}); err != nil {
				t.Fatal(err)
			}
			if err := s.Update(func(tx *Tx) error {
				_, err := tx.RecoverNativePendingClaims(func(*Tx) error { return nil })
				return err
			}); err != nil {
				t.Fatal(err)
			}
			groups, err := s.NativeCustodyQueueGroups(context.Background(), false, 64)
			if err != nil {
				t.Fatal(err)
			}
			want := 0
			if kind == "unclaimed_missing_ready" {
				want = 1
			}
			if len(groups) != want {
				t.Fatalf("restored workqueue=%d want%d (%s)", len(groups), want, kind)
			}
		})
	}
}
func independentRecreateDerived(t *testing.T, s *Store, g string) {
	t.Helper()
	type kv struct {
		b    string
		k, v []byte
	}
	var rows []kv
	if err := s.View(func(tx *Tx) error {
		n, err := tx.nativeGroups()
		if err != nil {
			return err
		}
		bs, err := n.GroupBuckets(g + "_d")
		if err != nil {
			return err
		}
		for _, b := range bs {
			if err := n.ScanGroup(g+"_d", b, catalog.ScanOptions{}, func(k, v []byte) error {
				rows = append(rows, kv{b, append([]byte(nil), k...), append([]byte{}, v...)})
				return nil
			}); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if err := s.Update(func(tx *Tx) error {
		n, err := tx.nativeGroups()
		if err != nil {
			return err
		}
		if err := n.RetireGroup(g + "_d"); err != nil {
			return err
		}
		if err := n.PhysicalDropGroup(g + "_d"); err != nil {
			return err
		}
		if err := n.CreateGroup(g + "_d"); err != nil {
			return err
		}
		for _, r := range rows {
			if err := n.PutGroup(g+"_d", r.b, r.k, r.v); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}
func TestIndependentNativeImportPreservesRootExceptionsAndRawRetiredProof(t *testing.T) {
	for _, kind := range []string{"changed_binding_materialized_exception", "raw_retired_derived_live"} {
		t.Run(kind, func(t *testing.T) {
			s, g, _, p := independentImportCommitted(t)
			ids := p.Members()
			var root string
			if err := s.View(func(tx *Tx) error {
				h, err := tx.GroupCustodySeal(g)
				if err == nil {
					root = h.MAC
				}
				return err
			}); err != nil {
				t.Fatal(err)
			}
			if kind == "changed_binding_materialized_exception" {
				id := ids[0].Member.EvidenceID
				if err := s.Update(func(tx *Tx) error {
					_, err := tx.MaterializeNativeCustody(id, func(tx *Tx, c NativeCustody) error { return tx.PutLegacy(sensorCustodyBucket, id, c) })
					return err
				}); err != nil {
					t.Fatal(err)
				}
				independentRecreateDerived(t, s, g)
				if err := s.View(func(tx *Tx) error { _, err := tx.GroupCustodySeal(g); return err }); err == nil {
					t.Fatal("changed physical binding accepted without rebind")
				}
			} else {
				var at time.Time
				if err := s.View(func(tx *Tx) error {
					x, err := tx.EvidenceGroup(g)
					if err == nil {
						at = x.SealedAt.Add(2100 * time.Millisecond)
					}
					return err
				}); err != nil {
					t.Fatal(err)
				}
				s.clock = func() time.Time { return at }
				if err := s.Update(func(tx *Tx) error {
					out, err := tx.RetireEvidenceGroup(g, func(*Tx) error { return nil })
					if err == nil && out.Raw != 3 {
						t.Fatalf("raw retirement fixture notready:%+v", out)
					}
					return err
				}); err != nil {
					t.Fatal(err)
				}
				if err := s.CollectEvidenceGroup(context.Background(), g, true, func(*Tx) error { return nil }); err != nil {
					t.Fatal(err)
				}
			}
			independentImportMark(t, s, "v1")
			if err := s.RebindImportedNativeCustody(context.Background()); err != nil {
				t.Fatal(err)
			}
			if independentImportMarker(t, s) != "" {
				t.Fatal("completed import leftmarker")
			}
			if err := s.View(func(tx *Tx) error {
				h, err := tx.GroupCustodySeal(g)
				if err != nil {
					return err
				}
				if h.MAC != root {
					t.Fatal("origin root resigned")
				}
				for i, m := range ids {
					c, handled, err := tx.ResolveNativeCustody(m.Member.EvidenceID)
					if err != nil {
						return err
					}
					if !handled || c.State != contract.ArchiveCommitted || c.VersionID != p.proof.ObjectVersion {
						t.Fatal("committed proof lost")
					}
					if kind == "changed_binding_materialized_exception" && i == 0 && !c.Ordinary {
						t.Fatal("ordinary exception precedence lost")
					}
				}
				return nil
			}); err != nil {
				t.Fatal(err)
			}
		})
	}
}
func TestIndependentNativeRestoreRejectsOldTokensAndRecoversExplicitly(t *testing.T) {
	s, g, claim, p := custodyPublicationFixture(t)
	if err := s.Update(func(tx *Tx) error {
		_, err := tx.BeginRestoreGeneration(RestorePoint{RestoreID: "rs_independent_claim_fork"})
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.PrepareCustodyPublication(context.Background(), p.proof, []CustodyClaimReference{claim.Reference()}); err == nil {
		t.Fatal("old pending grant freshly prepared")
	}
	for name, fn := range map[string]func(*Tx) error{"claim": func(tx *Tx) error { return tx.ApplyCustodyClaim(claim, func(*Tx) error { return nil }) }, "cancel": func(tx *Tx) error { return tx.CancelCustodyClaim(claim.Reference(), func(*Tx) error { return nil }) }, "publish": func(tx *Tx) error {
		return tx.ApplyCustodyPublication(p, func(*Tx, CustodyObjectProof) error { return nil }, func(*Tx, time.Time) error { return nil })
	}} {
		if err := s.Update(fn); err == nil {
			t.Fatal("old token accepted", name)
		}
	}
	if err := s.Update(func(tx *Tx) error {
		segments, err := tx.RecoverNativePendingClaims(func(*Tx) error { return nil })
		if err == nil && (len(segments) != 1 || segments[0] != claim.segment) {
			return fmt.Errorf("wrong cancelled segmentset")
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
	next, err := s.PrepareCustodyClaim(context.Background(), g, contract.NewID("sg"), 3)
	if err != nil || next == nil {
		t.Fatal("recovery lost unclaimed bits", err)
	}
	if err := s.Update(func(tx *Tx) error { return tx.ApplyCustodyClaim(next, func(*Tx) error { return nil }) }); err != nil {
		t.Fatal(err)
	}
	if err := s.Update(func(tx *Tx) error { return tx.ApplyCustodyClaim(claim, func(*Tx) error { return nil }) }); err == nil {
		t.Fatal("old owner stole replacement")
	}
}

func TestIndependentNativeRestoreRecoveryPoisonAfterPartialCellMutation(t *testing.T) {
	s, g, _ := sealedMembershipFixture(t, 257)
	if err := s.SealGroupCustody(context.Background(), g); err != nil {
		t.Fatal(err)
	}
	var first *PreparedCustodyClaim
	for i := 0; i < 2; i++ {
		p, err := s.PrepareCustodyClaim(context.Background(), g, contract.NewID("sg"), 256)
		if err != nil || p == nil {
			t.Fatal("fixture claim", err)
		}
		if i == 0 {
			first = p
		}
		if err := s.Update(func(tx *Tx) error { return tx.ApplyCustodyClaim(p, func(*Tx) error { return nil }) }); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.Update(func(tx *Tx) error {
		h, err := tx.GroupCustodySeal(g)
		if err != nil {
			return err
		}
		v, err := tx.custodyCoverage(h)
		if err != nil {
			return err
		}
		cell, _, err := tx.custodyCoverageCell(h, v, 1)
		if err != nil {
			return err
		}
		cell.MAC = strings.Repeat("0", 64)
		return tx.putCoverageValue(g, coverageCellKey(g, 1), cell)
	}); err != nil {
		t.Fatal(err)
	}
	if err := s.Update(func(tx *Tx) error {
		_, err := tx.BeginRestoreGeneration(RestorePoint{RestoreID: "rs_independent_partial_recovery"})
		return err
	}); err != nil {
		t.Fatal(err)
	}
	var returned error
	err := s.Update(func(tx *Tx) error {
		_, returned = tx.RecoverNativePendingClaims(func(*Tx) error { return nil })
		return nil
	})
	if returned == nil {
		t.Fatal("fixture failed to hit malformed latercell")
	}
	if err == nil {
		var cancelled bool
		var next int
		_ = s.View(func(tx *Tx) error {
			h, e := tx.GroupCustodySeal(g)
			if e != nil {
				return e
			}
			v, e := tx.custodyCoverage(h)
			if e != nil {
				return e
			}
			next = v.NextCell
			cell, _, e := tx.custodyCoverageCell(h, v, 0)
			if e != nil {
				return e
			}
			cancelled = cell.Assignments[first.segment].Cancelled
			return nil
		})
		t.Fatalf("ignored recovery failure committed partial cancellation: cancelled=%v,next=%d,error=%v", cancelled, next, returned)
	}
}

func TestIndependentNativeRestoreDropsRetiredReadyHint(t *testing.T) {
	s, g, _, _ := independentImportCommitted(t)
	var at time.Time
	if err := s.View(func(tx *Tx) error {
		group, err := tx.EvidenceGroup(g)
		if err == nil {
			at = group.SealedAt.Add(2100 * time.Millisecond)
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
	s.clock = func() time.Time { return at }
	if err := s.Update(func(tx *Tx) error {
		retired, err := tx.RetireEvidenceGroup(g, func(*Tx) error { return nil })
		if err == nil && retired.Raw != 3 {
			t.Fatal("fixture not retired", retired)
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if err := s.Update(func(tx *Tx) error { return tx.PutRaw(nativeCustodyReadyQueue, g, []byte("1")) }); err != nil {
		t.Fatal(err)
	}
	independentImportMark(t, s, "v1")
	if err := s.RebindImportedNativeCustody(context.Background()); err != nil {
		t.Fatal(err)
	}
	if err := s.Update(func(tx *Tx) error {
		_, err := tx.BeginRestoreGeneration(RestorePoint{RestoreID: "rs_independent_retired_queue"})
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if err := s.Update(func(tx *Tx) error {
		_, err := tx.RecoverNativePendingClaims(func(*Tx) error { return nil })
		return err
	}); err != nil {
		t.Fatal(err)
	}
	ready, err := s.NativeCustodyQueueGroups(context.Background(), false, 64)
	if err != nil || len(ready) != 0 {
		t.Fatalf("retired ready hint survived restore: ready=%v,error=%v", ready, err)
	}
}
