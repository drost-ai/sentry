package store

import (
	"github.com/drost-ai/sentry/internal/contract"
	"testing"
	"time"
)

func TestEvidenceGroupScheduleWaitsAndPolicyWakeIsAtomic(t *testing.T) {
	e := newEnv(t)
	s := e.open(t, nil)
	defer s.Close()
	now := time.Now().UTC()
	s.clock = func() time.Time { return now }
	if err := s.ConfigureEvidenceGroups(testGroupRetention()); err != nil {
		t.Fatal(err)
	}
	id := commitSensor(t, s, 1)
	var gid string
	if err := s.View(func(tx *Tx) error {
		g, err := tx.EvidenceGroupFor(id)
		if err != nil {
			return err
		}
		gid = g.ID
		due, err := tx.DueEvidenceGroups(now, 32)
		if len(due) != 0 {
			t.Fatal("future group polled", due)
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
	now = now.Add(2 * time.Second)
	if err := s.Update(func(tx *Tx) error {
		due, err := tx.DueEvidenceGroups(now, 32)
		if len(due) != 1 {
			t.Fatal("due group missing", due)
		}
		if err != nil {
			return err
		}
		return tx.SealEvidenceGroup(gid)
	}); err != nil {
		t.Fatal(err)
	}
	now = now.Add(200 * time.Millisecond)
	if err := s.Update(func(tx *Tx) error { return tx.SealEvidenceGroup(gid) }); err != nil {
		t.Fatal(err)
	}
	pol := &contract.RetentionPolicy{RetentionPolicySpec: contract.RetentionPolicySpec{Enabled: true, Target: layoutSensor.Target, RawSeconds: 20, DerivedSeconds: 20}}
	if err := s.Update(func(tx *Tx) error { return tx.NextGroupAttempt(gid, pol, now) }); err != nil {
		t.Fatal(err)
	}
	now = now.Add(3 * time.Second)
	if err := s.View(func(tx *Tx) error {
		due, err := tx.DueEvidenceGroups(now, 32)
		if len(due) != 0 {
			t.Fatal("long-period group polled on every tick", due)
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
	aborted := s.Update(func(tx *Tx) error {
		if err := tx.WakeEvidenceGroups(layoutSensor.Target); err != nil {
			return err
		}
		return ErrIntegrity
	})
	if aborted == nil {
		t.Fatal("aborted wake committed")
	}
	if err := s.View(func(tx *Tx) error {
		due, err := tx.DueEvidenceGroups(now, 32)
		if len(due) != 0 {
			t.Fatal("aborted schedule escaped")
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if err := s.Update(func(tx *Tx) error { return tx.WakeEvidenceGroups(layoutSensor.Target) }); err != nil {
		t.Fatal(err)
	}
	if err := s.View(func(tx *Tx) error {
		due, err := tx.DueEvidenceGroups(now, 32)
		if len(due) != 1 || due[0].ID != gid {
			t.Fatal("policy did not wake its group", due)
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
}
