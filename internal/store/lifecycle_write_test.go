package store

import (
	"bytes"
	"errors"
	"testing"

	"github.com/drost-ai/sentry/internal/lifecyclecohort"
)

func TestLifecycleRepackPreservesRemainingPhasesAndSavepoints(t *testing.T) {
	s := newEnv(t).open(t, nil)
	defer s.Close()
	ids := []string{commitSensor(t, s, 1), commitSensor(t, s, 2)}
	oldID, oldFrame, _ := installRecordCohort(t, s, ids)
	if err := s.Update(func(tx *Tx) error {
		image, err := tx.ReadLifecycleCohort(oldID)
		if err != nil {
			return err
		}
		before := image.Members[0]
		image.Members[0].RawID = ""
		image.Members[0].RawOutcome = nil
		sp := tx.Savepoint()
		after, err := tx.RewriteLifecycleCohort(oldID, image.Members)
		if err != nil {
			return err
		}
		if after.ID == oldID || len(after.Members) != 2 || after.Members[0].RawID != "" || len(after.Members[0].RawOutcome) != 0 || !bytes.Equal(after.Members[0].DerivedOutcome, before.DerivedOutcome) || !bytes.Equal(after.Members[0].Record, before.Record) {
			return errors.New("repack changed retained facts")
		}
		if tx.GetRaw(lifecycleCohortBucket, oldID) != nil {
			return errors.New("old frame remains")
		}
		if ps, err := tx.ValidateIndexes(20); err != nil || len(ps) > 0 {
			return errors.New("repack left inconsistent locators")
		}
		tx.RollbackTo(sp)
		if !bytes.Equal(tx.GetRaw(lifecycleCohortBucket, oldID), oldFrame) {
			return errors.New("rollback changed old frame")
		}
		restored, err := tx.ReadLifecycleCohort(oldID)
		if err != nil || restored.Members[0].RawID != before.RawID {
			return errors.New("rollback kept the repacked view")
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}
func TestLifecycleRewriteCannotResurrectOrAlterFacts(t *testing.T) {
	s := newEnv(t).open(t, nil)
	defer s.Close()
	ids := []string{commitSensor(t, s, 1), commitSensor(t, s, 2)}
	id, _, _ := installRecordCohort(t, s, ids)
	if err := s.Update(func(tx *Tx) error {
		original, err := tx.ReadLifecycleCohort(id)
		if err != nil {
			return err
		}
		remaining := append([]lifecyclecohort.Member(nil), original.Members...)
		remaining[0].RawID = ""
		remaining[0].RawOutcome = nil
		changed, err := tx.RewriteLifecycleCohort(id, remaining)
		if err != nil {
			return err
		}
		if _, err := tx.RewriteLifecycleCohort(changed.ID, original.Members); err == nil {
			return errors.New("compacted phase resurrected")
		}
		remaining = append([]lifecyclecohort.Member(nil), changed.Members...)
		remaining[0].Record = []byte("changed")
		if _, err := tx.RewriteLifecycleCohort(changed.ID, remaining); err == nil {
			return errors.New("terminal facts changed")
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}
func TestLifecycleRewriteRechecksReplayAndReferences(t *testing.T) {
	s := newEnv(t).open(t, nil)
	defer s.Close()
	ids := []string{commitSensor(t, s, 1), commitSensor(t, s, 2)}
	id, _, _ := installRecordCohort(t, s, ids)
	if err := s.Update(func(tx *Tx) error {
		_, err := tx.RewriteLifecycleCohort(id, nil)
		if err == nil {
			return errors.New("unsettled cohort removed")
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := SettleSensorForTest(s, 2, "cohort-repack-settle", s.Incarnation()); err != nil {
		t.Fatal(err)
	}
	if err := s.Update(func(tx *Tx) error {
		if err := tx.ProtectEvidence("assessment", "cohort-owner", layoutSensor.Target, []string{ids[0]}); err != nil {
			return err
		}
		if _, err := tx.RewriteLifecycleCohort(id, nil); err == nil {
			return errors.New("referenced cohort removed")
		}
		image, err := tx.ReadLifecycleCohort(id)
		if err != nil {
			return err
		}
		kept := []lifecyclecohort.Member{image.Members[0]}
		next, err := tx.RewriteLifecycleCohort(id, kept)
		if err != nil {
			return err
		}
		if len(next.Members) != 1 || next.Members[0].Sequence != 1 {
			return errors.New("wrong exception survived")
		}
		var e recordEntry
		found, err := tx.readRecordEntry(ids[1], &e)
		if err != nil || found {
			return errors.New("eligible member survived")
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	noProblems(t, s)
}

func TestLifecycleCohortReadBatchesLocators(t *testing.T) {
	e := newEnv(t)
	s := e.open(t, nil)
	defer s.Close()
	ids := make([]string, 128)
	for i := range ids {
		ids[i] = commitSensor(t, s, uint64(i+1))
	}
	id, _, _ := installRecordCohort(t, s, ids)
	before := s.BackendReads()
	if err := s.View(func(tx *Tx) error {
		image, err := tx.ReadLifecycleCohort(id)
		if err != nil {
			return err
		}
		if len(image.Members) != len(ids) {
			return errors.New("incomplete cohort read")
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	reads := s.BackendReads() - before
	t.Logf("128 members require %d backend reads", reads)
	if e.postgres() && reads > 4 {
		t.Fatalf("cohort locators remain individual database reads: %d", reads)
	}
}
