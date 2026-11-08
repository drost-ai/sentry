package store

import (
	"bytes"
	"encoding/json"
	"testing"
	"time"

	"github.com/drost-ai/sentry/internal/contract"
)

func reviewDependencyFixture(t *testing.T) (*Store, []string, *time.Time) {
	t.Helper()
	e := newEnv(t)
	s := e.open(t, nil)
	t.Cleanup(func() { s.Close() })
	now := time.Date(2026, 11, 9, 12, 0, 0, 0, time.UTC)
	s.clock = func() time.Time { return now }
	s.protected = []string{"review_dependency_consumer"}
	if err := s.ConfigureEvidenceGroups(testGroupRetention()); err != nil {
		t.Fatal(err)
	}
	return s, []string{commitSensor(t, s, 1), commitSensor(t, s, 2)}, &now
}

func TestReviewCoveredEarlierFrameKeepsHigherConsumerFenceAndProtection(t *testing.T) {
	s, ids, now := reviewDependencyFixture(t)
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
	*now = now.Add(2 * time.Second)
	for range 2 {
		if err := s.Update(func(tx *Tx) error { return tx.SealEvidenceGroup(groupID) }); err != nil {
			t.Fatal(err)
		}
	}
	*now = now.Add(10 * time.Second)
	before := s.JournalHead()
	if err := s.Update(func(tx *Tx) error { return tx.SetCheckpoint("review_dependency_consumer", before) }); err != nil {
		t.Fatal(err)
	}
	var first, higher uint64
	if err := s.Update(func(tx *Tx) error {
		revision := contract.CustodyRevision{Revision: 2, State: contract.ArchiveCommitted, Transition: contract.CustodyCommitted, At: *now, SegmentID: "sg_aaaaaaaaaaaaaaaaaaaaaaaaaa"}
		var err error
		first, _, err = tx.AppendGroupCustodyChange(layoutSensor.Target, ids[0], revision)
		if err != nil {
			return err
		}
		second := revision
		second.SegmentID = "sg_bbbbbbbbbbbbbbbbbbbbbbbbbb"
		higher, _, err = tx.AppendGroupCustodyChange(layoutSensor.Target, ids[0], second)
		if err != nil {
			return err
		}
		if higher <= first {
			t.Fatal("fixture did not create higher intervening frame", first, higher)
		}
		prior, err := tx.EvidenceGroup(groupID)
		if err != nil {
			return err
		}
		if err := tx.ProtectGroupEvidence(ids[0], "hold", "review", true); err != nil {
			return err
		}
		protected, err := tx.EvidenceGroup(groupID)
		if err != nil {
			return err
		}
		if protected.Revision <= prior.Revision || protected.Exceptions != 1 {
			t.Fatal("protection did not keep its own descriptor fence", prior, protected)
		}
		raw := bytes.Clone(tx.GetRaw(evidenceGroups, groupID))
		amended, _, err := tx.AppendGroupCustodyChange(layoutSensor.Target, ids[1], revision)
		if err != nil {
			return err
		}
		current, err := tx.EvidenceGroup(groupID)
		if err != nil {
			return err
		}
		if amended != first || current.JournalThrough != higher || current.Revision != protected.Revision || !bytes.Equal(raw, tx.GetRaw(evidenceGroups, groupID)) {
			t.Fatal("covered amendment changed/reverted descriptor", first, higher, amended, protected, current)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	events, _, _, _, err := s.ReadEvents(before, 10, 10, nil)
	if err != nil || len(events) != 2 {
		t.Fatal(events, err)
	}
	var batch contract.SensorCustodyBatchData
	if err := json.Unmarshal(events[0].Data, &batch); err != nil {
		t.Fatal(err)
	}
	if len(batch.Changes) != 2 || batch.Changes[1].EvidenceID != ids[1] {
		t.Fatal("covered member did not publish in earlier frame", batch)
	}
	if err := s.Update(func(tx *Tx) error {
		if err := tx.SetCheckpoint("review_dependency_consumer", first); err != nil {
			return err
		}
		retired, err := tx.RetireEvidenceGroup(groupID, func(*Tx) error { return nil })
		if err == nil && (retired.Raw != 0 || retired.Derived != 0 || retired.Deferred != "consumer") {
			t.Fatal("consumer at earlier frame bypassed higher fence", retired, first, higher)
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if err := s.Update(func(tx *Tx) error {
		if err := tx.SetCheckpoint("review_dependency_consumer", higher); err != nil {
			return err
		}
		retired, err := tx.RetireEvidenceGroup(groupID, func(*Tx) error { return nil })
		if err == nil && retired.Raw != 2 {
			t.Fatal("current higher checkpoint did not allow raw retirement", retired)
		}
		g, e := tx.EvidenceGroup(groupID)
		if err == nil {
			err = e
		}
		if err == nil && (g.RawRetiredAt == nil || g.Exceptions != 1) {
			t.Fatal("protection/retirement state lost", g)
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
}

func TestReviewCoveredDependencyRollbackRestoresMaxAndReusedSequence(t *testing.T) {
	s, ids, now := reviewDependencyFixture(t)
	if err := s.Update(func(tx *Tx) error {
		original, err := tx.EvidenceGroupFor(ids[0])
		if err != nil {
			return err
		}
		point := tx.Savepoint()
		revision := contract.CustodyRevision{Revision: 2, State: contract.ArchiveCommitted, Transition: contract.CustodyCommitted, At: *now, SegmentID: "sg_aaaaaaaaaaaaaaaaaaaaaaaaaa"}
		discarded, _, err := tx.AppendGroupCustodyChange(layoutSensor.Target, ids[0], revision)
		if err != nil {
			return err
		}
		if _, _, err := tx.AppendGroupCustodyChange(layoutSensor.Target, ids[1], revision); err != nil {
			return err
		}
		tx.RollbackTo(point)
		restored, err := tx.EvidenceGroup(original.ID)
		if err != nil {
			return err
		}
		if restored.JournalThrough != original.JournalThrough || restored.Revision != original.Revision {
			t.Fatal("rollback retained max/version", original, restored)
		}
		reused, err := tx.AppendEvent(contract.Event{Type: contract.EventGrantChanged, Data: json.RawMessage(`[]`)})
		if err != nil {
			return err
		}
		if reused.Sequence != discarded {
			t.Fatal("fixture did not reuse sequence", reused.Sequence, discarded)
		}
		fresh, _, err := tx.AppendGroupCustodyChange(layoutSensor.Target, ids[1], revision)
		if err != nil {
			return err
		}
		current, err := tx.EvidenceGroup(original.ID)
		if err != nil {
			return err
		}
		if fresh <= discarded || current.JournalThrough != fresh || current.Revision <= original.Revision {
			t.Fatal("fresh reused-sequence frame did not invalidate old max/version", original, current, fresh, discarded)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}
