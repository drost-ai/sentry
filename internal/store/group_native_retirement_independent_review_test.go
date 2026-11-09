package store

import (
	"context"
	"testing"
	"time"

	"github.com/drost-ai/sentry/internal/catalog"
	"github.com/drost-ai/sentry/internal/contract"
)

func retirementReviewFixture(t *testing.T) (*Store, string, []string) {
	t.Helper()
	s, group, _, p := custodyPublicationFixture(t)
	var ids []string
	for _, m := range p.Members() {
		ids = append(ids, m.Member.EvidenceID)
	}
	if err := s.Update(func(tx *Tx) error {
		return tx.PublishNativeCustody(p, func(*Tx, CustodyObjectProof) error { return nil }, func(_ *Tx, _ time.Time, emit NativeCustodyFrameWriter) error { return emit(group, ids) })
	}); err != nil {
		t.Fatal(err)
	}
	now := s.Now().Add(10 * time.Second)
	s.clock = func() time.Time { return now }
	return s, group, ids
}

func TestReviewNativeRetirementHonorsPolicyConsumerAndSourceFloors(t *testing.T) {
	s, group, ids := retirementReviewFixture(t)
	s.protected = []string{"retirement-review"}
	auth := func(*Tx) error { return nil }
	if err := s.Update(func(tx *Tx) error {
		out, err := tx.RetireEvidenceGroup(group, auth)
		if err == nil && (out.Raw != 0 || out.Derived != 0 || out.Deferred != "consumer") {
			t.Fatal("unconsumed frame was retired", out)
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if err := s.Update(func(tx *Tx) error {
		g, err := tx.EvidenceGroup(group)
		if err != nil {
			return err
		}
		return tx.SetCheckpoint("retirement-review", g.JournalThrough)
	}); err != nil {
		t.Fatal(err)
	}
	if err := s.Update(func(tx *Tx) error {
		out, err := tx.RetireEvidenceGroupForPolicy(group, 1000, 1000, auth)
		if err == nil && (out.Raw != 0 || out.Derived != 0 || out.Deferred != "raw_period") {
			t.Fatal("target policy shortened to configured period", out)
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
	var memberReads int
	if err := s.Update(func(tx *Tx) error {
		raw := tx.btx
		tx.btx = &claimReviewNoRecordReads{Tx: raw, GroupTx: raw.(catalog.GroupTx), attempted: &memberReads}
		tx.DiscardReadCache()
		out, err := tx.RetireEvidenceGroup(group, auth)
		if err == nil && (out.Raw != 3 || out.Derived != 0 || out.Deferred != "unsettled_source") {
			t.Fatal("wrong native raw/source boundary", out)
		}
		if tx.WritesIn(bucketRecords) != 0 || tx.WritesIn("custody") != 0 || tx.WritesIn("custody_pending") != 0 {
			t.Fatal("ordinary native members were rewritten")
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if memberReads != 0 {
		t.Fatal("retirement scanned member rows", memberReads)
	}
	if err := s.CollectEvidenceGroup(context.Background(), group, true, auth); err != nil {
		t.Fatal(err)
	}
	if err := s.View(func(tx *Tx) error {
		for _, id := range ids {
			c, handled, err := tx.ResolveNativeCustody(id)
			if err != nil {
				return err
			}
			if !handled || c == nil || c.State != contract.ArchiveCommitted {
				t.Fatal("raw collection discarded required custody proof", c)
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := SettleSensorForTest(s, 3, "retirement-review-floor", s.Incarnation()); err != nil {
		t.Fatal(err)
	}
	if err := s.Update(func(tx *Tx) error {
		out, err := tx.RetireEvidenceGroup(group, auth)
		if err == nil && out.Derived != 3 {
			t.Fatal("settled derived floor never completed", out)
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
}

func TestReviewNativeRetirementRechecksProtectionAddedByPrepareHook(t *testing.T) {
	s, group, ids := retirementReviewFixture(t)
	keep := ids[0]
	s.AddGroupRawPrepare(func(tx *Tx, _ *EvidenceGroup, _ []GroupException) (bool, error) {
		return true, tx.ProtectGroupEvidence(keep, "hold", "late-raw-owner", true)
	})
	var out GroupRetirement
	err := s.Update(func(tx *Tx) error {
		var err error
		out, err = tx.RetireEvidenceGroup(group, func(*Tx) error { return nil })
		return err
	})
	if err != nil {
		return
	} // Refusal is safe; do not permit an unextracted owner.
	if err := s.View(func(tx *Tx) error {
		needed, err := tx.GroupNeedsRaw(keep)
		if err != nil {
			return err
		}
		if !needed {
			t.Fatal("successful same-TX raw protection disappeared")
		}
		_, err = tx.RecordEnvelope(keep)
		if err != nil {
			t.Fatalf("raw retirement invalidated newly protected evidence: out=%+v bodyError=%v", out, err)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}

func TestReviewNativeRetirementRechecksConsumerAfterPrepareDependency(t *testing.T) {
	s, group, ids := retirementReviewFixture(t)
	s.protected = []string{"retirement-review"}
	if err := s.Update(func(tx *Tx) error {
		g, err := tx.EvidenceGroup(group)
		if err != nil {
			return err
		}
		return tx.SetCheckpoint("retirement-review", g.JournalThrough)
	}); err != nil {
		t.Fatal(err)
	}
	s.AddGroupRawPrepare(func(tx *Tx, g *EvidenceGroup, _ []GroupException) (bool, error) {
		event, err := tx.AppendEvent(contract.Event{Type: contract.EventPolicySetChanged, Target: g.Target, Subject: contract.Subject{Kind: "policy_set", ID: "retirement-review"}, Data: []byte("{}")})
		if err != nil {
			return false, err
		}
		if event.Sequence <= g.JournalThrough {
			t.Fatal("fixture failed to advance actual journal dependency", event.Sequence, g.JournalThrough)
		}
		return true, tx.GroupJournalDependency(ids[0], event.Sequence)
	})
	var out GroupRetirement
	err := s.Update(func(tx *Tx) error {
		var err error
		out, err = tx.RetireEvidenceGroup(group, func(*Tx) error { return nil })
		return err
	})
	if err != nil {
		return
	}
	if out.Raw != 0 {
		t.Fatalf("raw bytes retired after hook advanced dependency beyond protected consumer: %+v", out)
	}
}

func TestReviewNativeRetirementCannotGrantRawOwnerFromRetiredHook(t *testing.T) {
	s, group, ids := retirementReviewFixture(t)
	keep := ids[0]
	s.AddGroupRawRetired(func(tx *Tx, _ *EvidenceGroup) error {
		return tx.ProtectGroupEvidence(keep, "hold", "late-retired-hook-owner", true)
	})
	err := s.Update(func(tx *Tx) error {
		_, err := tx.RetireEvidenceGroup(group, func(*Tx) error { return nil })
		return err
	})
	if err != nil {
		return
	}
	if err := s.View(func(tx *Tx) error {
		needed, err := tx.GroupNeedsRaw(keep)
		if err != nil {
			return err
		}
		if needed {
			if _, err := tx.RecordEnvelope(keep); err != nil {
				t.Fatal("raw-retired hook granted an owner over inaccessible raw evidence", err)
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}

func TestReviewNativeDerivedRetirementRechecksOwnerAfterFinalAuthorization(t *testing.T) {
	s, group, ids := retirementReviewFixture(t)
	keep := ids[0]
	if err := s.Update(func(tx *Tx) error {
		_, err := tx.RetireEvidenceGroup(group, func(*Tx) error { return nil })
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := SettleSensorForTest(s, 3, "derived-owner-review", s.Incarnation()); err != nil {
		t.Fatal(err)
	}
	calls := 0
	granted := false
	err := s.Update(func(tx *Tx) error {
		_, err := tx.RetireEvidenceGroup(group, func(tx *Tx) error {
			calls++
			if calls == 2 {
				if err := tx.ProtectGroupEvidence(keep, "citation", "late-derived-owner", false); err != nil {
					return err
				}
				granted = true
			}
			return nil
		})
		return err
	})
	if err != nil {
		return
	}
	if !granted {
		t.Fatal("did not reach final derived authorization")
	}
	if err := s.View(func(tx *Tx) error {
		record, err := tx.MetadataRecord(keep)
		if err != nil {
			return err
		}
		if !record.Found {
			t.Fatal("derived retirement hid newly protected metadata")
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}

func TestReviewNativeRawRetiredHookCannotOverwriteNewMetadataOwnerCount(t *testing.T) {
	s, group, ids := retirementReviewFixture(t)
	s.AddGroupRawRetired(func(tx *Tx, _ *EvidenceGroup) error {
		return tx.ProtectGroupEvidence(ids[0], "citation", "post-raw-metadata-owner", false)
	})
	if err := s.Update(func(tx *Tx) error {
		_, err := tx.RetireEvidenceGroup(group, func(*Tx) error { return nil })
		return err
	}); err != nil {
		return
	}
	if err := s.View(func(tx *Tx) error {
		g, err := tx.EvidenceGroup(group)
		if err != nil {
			return err
		}
		xs, err := tx.groupExceptionsFor(g)
		if err != nil {
			t.Fatalf("raw-retired callback metadata-owner update was overwritten: count=%d error=%v", g.Exceptions, err)
		}
		if len(xs) != 1 || g.Exceptions != 1 {
			t.Fatal("successful metadata owner disappeared", g.Exceptions, len(xs))
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}
