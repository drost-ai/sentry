package store

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"reflect"
	"testing"

	"github.com/drost-ai/sentry/internal/catalog"
	"github.com/drost-ai/sentry/internal/contract"
)

func claimReviewFixture(t *testing.T, count int) (*Store, string) {
	t.Helper()
	s, group, _ := sealedMembershipFixture(t, count)
	if err := s.SealGroupCustody(context.Background(), group); err != nil {
		t.Fatal(err)
	}
	return s, group
}

func claimReviewPrepare(t *testing.T, s *Store, group string, count int) *PreparedCustodyClaim {
	t.Helper()
	p, err := s.PrepareCustodyClaim(context.Background(), group, contract.NewID("sg"), count)
	if err != nil || p == nil {
		t.Fatal("prepare", p, err)
	}
	return p
}

func claimReviewSnapshot(t *testing.T, s *Store, group string) []byte {
	t.Helper()
	var out []byte
	if err := s.View(func(tx *Tx) error {
		native, err := tx.nativeGroups()
		if err != nil {
			return err
		}
		rows := map[string][]byte{}
		if err := native.ScanGroup(group+"_d", custodyCoverageState, catalog.ScanOptions{}, func(k, v []byte) error {
			rows[string(k)] = bytes.Clone(v)
			return nil
		}); err != nil {
			return err
		}
		out, err = json.Marshal(rows)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	return out
}

func TestReviewClaimAuthenticatesExactSetAndDetachedMembers(t *testing.T) {
	s, group := claimReviewFixture(t, 6)
	p := claimReviewPrepare(t, s, group, 3)
	original := p.Members()
	returned := p.Members()
	returned[0].EvidenceID = "changed"
	returned[0].Ordinal = 99
	returned[0].Identity.Target = "changed"
	returned[0].QueuedAt = returned[0].QueuedAt.Add(1)
	if !reflect.DeepEqual(original, p.Members()) {
		t.Fatal("Members aliases prepared authority")
	}
	before := claimReviewSnapshot(t, s, group)
	for _, kind := range []string{"equal-count-bits", "equal-count-members", "segment", "cell-index", "created-cursor", "next-cursor"} {
		t.Run(kind, func(t *testing.T) {
			bad := *p
			bad.members = append([]CustodyMember(nil), p.members...)
			switch kind {
			case "equal-count-bits":
				bad.selected[0] &^= 1
				bad.selected[0] |= 1 << 5
				if bad.selected.count() != p.selected.count() {
					t.Fatal("fixture changed cardinality")
				}
			case "equal-count-members":
				bad.members[0], bad.members[1] = bad.members[1], bad.members[0]
			case "segment":
				bad.segment = contract.NewID("sg")
			case "cell-index":
				bad.cell.Index++
			case "created-cursor":
				bad.before.CellsCreated++
			case "next-cursor":
				bad.before.NextCell++
			}
			called := 0
			err := s.Update(func(tx *Tx) error { return tx.ApplyCustodyClaim(&bad, func(*Tx) error { called++; return nil }) })
			if !errors.Is(err, ErrIntegrity) {
				t.Fatalf("changed exact authority accepted (%s): %v", kind, err)
			}
			if called != 1 {
				t.Fatal("current authorization did not run", called)
			}
			if !bytes.Equal(before, claimReviewSnapshot(t, s, group)) {
				t.Fatal("invalid prepared claim changed coverage")
			}
		})
	}
	if err := s.Update(func(tx *Tx) error { return tx.ApplyCustodyClaim(p, func(*Tx) error { return nil }) }); err != nil {
		t.Fatal("rejected untouched authentic claim", err)
	}
}

// Wrap every non-optional record-read boundary. Optional batch interfaces are
// intentionally absent from this wrapper, so no instrumented read is hidden by
// forwarding another optional fast path.
type claimReviewNoRecordReads struct {
	catalog.Tx
	catalog.GroupTx
	attempted *int
}

func (w *claimReviewNoRecordReads) check(bucket string) error {
	if bucket == bucketRecords || bucket == "custody" || bucket == "custody_pending" || bucket == custodyMemberPages {
		*w.attempted++
		return errors.New("claim performed per-member read: " + bucket)
	}
	return nil
}
func (w *claimReviewNoRecordReads) Get(b string, k []byte) ([]byte, error) {
	if e := w.check(b); e != nil {
		return nil, e
	}
	return w.Tx.Get(b, k)
}
func (w *claimReviewNoRecordReads) GetForShare(b string, k []byte) ([]byte, error) {
	if e := w.check(b); e != nil {
		return nil, e
	}
	return w.Tx.GetForShare(b, k)
}
func (w *claimReviewNoRecordReads) Scan(b string, o catalog.ScanOptions, f func([]byte, []byte) error) error {
	if e := w.check(b); e != nil {
		return e
	}
	return w.Tx.Scan(b, o, f)
}
func (w *claimReviewNoRecordReads) GetGroup(g, b string, k []byte) ([]byte, error) {
	if e := w.check(b); e != nil {
		return nil, e
	}
	return w.GroupTx.GetGroup(g, b, k)
}
func (w *claimReviewNoRecordReads) GetGrouped(b string, k []byte) (catalog.GroupValue, bool, error) {
	if e := w.check(b); e != nil {
		return catalog.GroupValue{}, false, e
	}
	return w.GroupTx.GetGrouped(b, k)
}
func (w *claimReviewNoRecordReads) GetGroupedMany(b string, k [][]byte) (map[string]catalog.GroupValue, error) {
	if e := w.check(b); e != nil {
		return nil, e
	}
	return w.GroupTx.GetGroupedMany(b, k)
}
func (w *claimReviewNoRecordReads) ScanGroup(g, b string, o catalog.ScanOptions, f func([]byte, []byte) error) error {
	if e := w.check(b); e != nil {
		return e
	}
	return w.GroupTx.ScanGroup(g, b, o, f)
}
func (w *claimReviewNoRecordReads) ScanGrouped(b string, o catalog.ScanOptions, f func(string, []byte, []byte) error) error {
	if e := w.check(b); e != nil {
		return e
	}
	return w.GroupTx.ScanGrouped(b, o, f)
}

func TestReviewClaimOwnWritesSavepointAndIdempotentAuthority(t *testing.T) {
	s, group := claimReviewFixture(t, 4)
	p := claimReviewPrepare(t, s, group, 2)
	before := claimReviewSnapshot(t, s, group)
	var authorized, reads int
	if err := s.Update(func(tx *Tx) error {
		raw := tx.btx
		tx.btx = &claimReviewNoRecordReads{Tx: raw, GroupTx: raw.(catalog.GroupTx), attempted: &reads}
		tx.DiscardReadCache()
		authorize := func(*Tx) error { authorized++; return nil }
		sp := tx.Savepoint()
		if err := tx.ApplyCustodyClaim(p, authorize); err != nil {
			return err
		}
		undo := len(tx.ov.undo)
		if err := tx.ApplyCustodyClaim(p, authorize); err != nil {
			return err
		}
		if len(tx.ov.undo) != undo {
			t.Fatal("same-transaction retry rewrote coverage")
		}
		tx.RollbackTo(sp)
		h, err := tx.GroupCustodySeal(group)
		if err != nil {
			return err
		}
		v, err := tx.custodyCoverage(h)
		if err != nil {
			return err
		}
		if v.CellsCreated != 0 || v.NextCell != 0 {
			t.Fatal("savepoint retained ghost claim", v)
		}
		if err := tx.ApplyCustodyClaim(p, authorize); err != nil {
			return err
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if reads != 0 || authorized != 3 {
		t.Fatal("unexpected reads/authority calls", reads, authorized)
	}
	after := claimReviewSnapshot(t, s, group)
	if bytes.Equal(before, after) {
		t.Fatal("positive claim wrote nothing")
	}
	denied := errors.New("current lease lost after successful claim")
	if err := s.Update(func(tx *Tx) error { return tx.ApplyCustodyClaim(p, func(*Tx) error { authorized++; return denied }) }); !errors.Is(err, denied) {
		t.Fatal("replay bypassed current authority", err)
	}
	if !bytes.Equal(after, claimReviewSnapshot(t, s, group)) {
		t.Fatal("denied replay mutated coverage")
	}
}

func TestReviewClaimRechecksStateAfterAuthorization(t *testing.T) {
	t.Run("history", func(t *testing.T) {
		s, group := claimReviewFixture(t, 3)
		p := claimReviewPrepare(t, s, group, 2)
		before := claimReviewSnapshot(t, s, group)
		err := s.Update(func(tx *Tx) error {
			return tx.ApplyCustodyClaim(p, func(tx *Tx) error {
				_, err := tx.BeginRestoreGeneration(RestorePoint{RestoreID: "rs_claim_authorization_review"})
				return err
			})
		})
		if !errors.Is(err, catalog.ErrGroupChanged) {
			t.Fatal("authorization-time history change accepted", err)
		}
		if !bytes.Equal(before, claimReviewSnapshot(t, s, group)) {
			t.Fatal("refused current-history claim mutated coverage")
		}
	})
	t.Run("competing-owner", func(t *testing.T) {
		s, group := claimReviewFixture(t, 4)
		loser := claimReviewPrepare(t, s, group, 2)
		winner := claimReviewPrepare(t, s, group, 2)
		var refused error
		if err := s.Update(func(tx *Tx) error {
			refused = tx.ApplyCustodyClaim(loser, func(tx *Tx) error { return tx.ApplyCustodyClaim(winner, func(*Tx) error { return nil }) })
			return nil // The refused outer claim must not poison the winner.
		}); err != nil {
			t.Fatal(err)
		}
		if !errors.Is(refused, catalog.ErrGroupChanged) {
			t.Fatalf("stale owner overwrote authorization-time winner: %v; committed coverage=%s", refused, claimReviewSnapshot(t, s, group))
		}
		if err := s.View(func(tx *Tx) error {
			h, err := tx.GroupCustodySeal(group)
			if err != nil {
				return err
			}
			v, err := tx.custodyCoverage(h)
			if err != nil {
				return err
			}
			cell, _, err := tx.custodyCoverageCell(h, v, 0)
			if err != nil {
				return err
			}
			if _, ok := cell.Assignments[loser.segment]; ok {
				t.Fatal("loser retains assignment")
			}
			if a, ok := cell.Assignments[winner.segment]; !ok || a.Active != winner.selected {
				t.Fatal("winner lost its exact set")
			}
			if cell.Unclaimed.count() != 2 || v.Version != 2 {
				t.Fatal("wrong current partition/version", v, cell)
			}
			return nil
		}); err != nil {
			t.Fatal(err)
		}
	})
}

func TestReviewClaimRejectsMissingAllocatedCellAndCorruptMetadata(t *testing.T) {
	for _, kind := range []string{"cell-missing", "cell-body", "group-body"} {
		t.Run(kind, func(t *testing.T) {
			s, group := claimReviewFixture(t, 4)
			p := claimReviewPrepare(t, s, group, 2)
			if err := s.Update(func(tx *Tx) error { return tx.ApplyCustodyClaim(p, func(*Tx) error { return nil }) }); err != nil {
				t.Fatal(err)
			}
			if err := s.Update(func(tx *Tx) error {
				native, err := tx.nativeGroups()
				if err != nil {
					return err
				}
				if kind == "cell-missing" {
					return native.DeleteGroupKey(group+"_d", custodyCoverageState, []byte(coverageCellKey(group, 0)))
				}
				h, err := tx.GroupCustodySeal(group)
				if err != nil {
					return err
				}
				v, err := tx.custodyCoverage(h)
				if err != nil {
					return err
				}
				if kind == "group-body" {
					v.NextCell = 1
					return tx.putCoverageValue(group, coverageStateKey(group), v)
				}
				cell, _, err := tx.custodyCoverageCell(h, v, 0)
				if err != nil {
					return err
				}
				cell.Unclaimed[0] &^= 1 << 2
				cell.Unclaimed[0] |= 1
				return tx.putCoverageValue(group, coverageCellKey(group, 0), cell)
			}); err != nil {
				t.Fatal(err)
			}
			if _, err := s.PrepareCustodyClaim(context.Background(), group, contract.NewID("sg"), 2); !errors.Is(err, ErrIntegrity) {
				t.Fatal("corrupt/missing allocated metadata accepted", kind, err)
			}
			if err := s.Update(func(tx *Tx) error { return tx.ApplyCustodyClaim(p, func(*Tx) error { return nil }) }); !errors.Is(err, ErrIntegrity) {
				t.Fatal("idempotence bypassed current integrity", kind, err)
			}
		})
	}
}
