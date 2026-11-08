package store

import (
	"bytes"
	"errors"
	"testing"
	"time"
)

func TestReviewSummaryBatchLegacyWriteIsLastWriter(t *testing.T) {
	s, ids := summaryBatchFixture(t, 2)
	var groupID string
	if err := s.Update(func(tx *Tx) error {
		return tx.WithGroupSummaryBatch(func() error {
			if err := applySummaryChanges(tx, ids[:1]); err != nil {
				return err
			}
			g, err := tx.EvidenceGroupFor(ids[0])
			if err != nil {
				return err
			}
			groupID = g.ID
			g.PendingCustody = 0
			g.Revision++
			if err := tx.PutLegacy(evidenceGroups, g.ID, g); err != nil {
				return err
			}
			got, err := tx.EvidenceGroup(g.ID)
			if err == nil && (got.PendingCustody != 0 || got.Revision != g.Revision) {
				t.Errorf("typed read hid last legacy write: want pending=%d rev=%d got pending=%d rev=%d", g.PendingCustody, g.Revision, got.PendingCustody, got.Revision)
			}
			return err
		})
	}); err != nil {
		t.Fatal(err)
	}
	if err := s.View(func(tx *Tx) error {
		g, err := tx.EvidenceGroup(groupID)
		if err == nil && g.PendingCustody != 0 {
			t.Error("scope materialization overwrote last legacy write", g.PendingCustody)
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
}

func TestReviewSummaryBatchBorrowedMutationAfterRepopulation(t *testing.T) {
	s, ids := summaryBatchFixture(t, 3)
	var groupID string
	if err := s.Update(func(tx *Tx) error {
		return tx.WithGroupSummaryBatch(func() error {
			if err := applySummaryChanges(tx, ids[:1]); err != nil {
				return err
			}
			g, err := tx.EvidenceGroupFor(ids[0])
			if err != nil {
				return err
			}
			groupID = g.ID
			raw := tx.GetRaw(evidenceGroups, g.ID)
			if _, err := tx.EvidenceGroup(g.ID); err != nil {
				return err
			} // repopulate clean typed cache
			at := bytes.Index(raw, []byte(`"pending_custody":1`))
			if at < 0 {
				t.Fatal("fixture lacks pending count")
			}
			raw[at+len(`"pending_custody":`)] = '2'
			got, err := tx.EvidenceGroup(g.ID)
			if err != nil {
				return err
			}
			if got.PendingCustody != 2 {
				t.Errorf("repopulated cache hid current borrowed raw mutation: got %d want2", got.PendingCustody)
			}
			return tx.GroupCustodyTransition(ids[1], false, true)
		})
	}); err != nil {
		t.Fatal(err)
	}
	if err := s.View(func(tx *Tx) error {
		g, err := tx.EvidenceGroup(groupID)
		if err == nil && g.PendingCustody != 3 {
			t.Error("later typed write lost borrowed mutation", g.PendingCustody)
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
}

func TestReviewSummaryBatchFailureCannotLeaveNativeRetirement(t *testing.T) {
	s, ids := summaryBatchFixture(t, 1)
	var groupID string
	if err := s.View(func(tx *Tx) error {
		g, err := tx.EvidenceGroupFor(ids[0])
		if err == nil {
			groupID = g.ID
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
	now := s.Now().Add(2 * time.Second)
	s.clock = func() time.Time { return now }
	for range 2 {
		if err := s.Update(func(tx *Tx) error { return tx.SealEvidenceGroup(groupID) }); err != nil {
			t.Fatal(err)
		}
	}
	now = now.Add(10 * time.Second)
	abort := errors.New("review scope abort after valid logical retirement")
	outerErr := s.Update(func(tx *Tx) error {
		err := tx.WithGroupSummaryBatch(func() error {
			retired, err := tx.RetireEvidenceGroup(groupID, func(*Tx) error { return nil })
			if err != nil {
				return err
			}
			if retired.Raw != 1 {
				t.Fatal("fixture not raw-retirement eligible", retired)
			}
			return abort
		})
		if err == nil {
			t.Fatal("scope did not fail")
		}
		t.Logf("scope returned %v; caller handles it and returns nil", err)
		return nil
	})
	t.Logf("containing Update returned %v", outerErr)
	if err := s.View(func(tx *Tx) error {
		g, err := tx.EvidenceGroup(groupID)
		if err != nil {
			return err
		}
		native, err := tx.nativeGroups()
		if err != nil {
			return err
		}
		state, found, err := native.GroupState(g.RawID())
		if err != nil {
			return err
		}
		if !found || state.Retired || g.RawRetiredAt != nil {
			t.Errorf("scope failure left partial retirement: native_found=%v native_retired=%v logical_retired=%v outer_error=%v", found, state.Retired, g.RawRetiredAt, outerErr)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}
