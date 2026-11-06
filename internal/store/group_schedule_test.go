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

func TestLastCustodyCompletionDurablyWakesDeferredGroup(t *testing.T) {
	e := newEnv(t)
	s := e.open(t, nil)
	now := time.Now().UTC()
	s.clock = func() time.Time { return now }
	if err := s.ConfigureEvidenceGroups(testGroupRetention()); err != nil {
		t.Fatal(err)
	}
	a, b := commitSensor(t, s, 1), commitSensor(t, s, 2)
	var gid string
	if err := s.Update(func(tx *Tx) error {
		g, err := tx.EvidenceGroupFor(a)
		if err != nil {
			return err
		}
		gid = g.ID
		if err := tx.GroupCustodyTransition(a, false, true); err != nil {
			return err
		}
		return tx.GroupCustodyTransition(b, false, true)
	}); err != nil {
		t.Fatal(err)
	}
	now = now.Add(2 * time.Second)
	if err := sealTestEvidenceGroups(s); err != nil {
		t.Fatal(err)
	}
	now = now.Add(10 * time.Second)
	pol := &contract.RetentionPolicy{RetentionPolicySpec: contract.RetentionPolicySpec{Enabled: true, Target: layoutSensor.Target, RawSeconds: 2, DerivedSeconds: 3}}
	if err := s.Update(func(tx *Tx) error { return tx.NextGroupAttempt(gid, pol, now) }); err != nil {
		t.Fatal(err)
	}
	check := func(want int) {
		t.Helper()
		if err := s.View(func(tx *Tx) error {
			due, err := tx.DueEvidenceGroups(now.Add(2*time.Second), 32)
			if len(due) != want {
				t.Fatalf("durable wake: got%d due groups, want%d", len(due), want)
			}
			return err
		}); err != nil {
			t.Fatal(err)
		}
	}
	check(0)
	if err := s.Update(func(tx *Tx) error { return tx.GroupCustodyTransition(a, true, false) }); err != nil {
		t.Fatal(err)
	}
	check(0)
	if err := s.Update(func(tx *Tx) error {
		if err := tx.GroupCustodyTransition(b, true, false); err != nil {
			return err
		}
		return ErrIntegrity
	}); err == nil {
		t.Fatal("aborted completion committed")
	}
	check(0)
	if err := s.Update(func(tx *Tx) error { return tx.GroupCustodyTransition(b, true, false) }); err != nil {
		t.Fatal(err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	s = e.open(t, nil)
	defer s.Close()
	check(1)
}

func TestArchiveMetadataWaitsForNativeDerivedRetirement(t *testing.T) {
	e := newEnv(t)
	s := e.open(t, nil)
	defer s.Close()
	if err := s.ConfigureEvidenceGroups(testGroupRetention()); err != nil {
		t.Fatal(err)
	}
	id := commitSensor(t, s, 1)
	const segment = "sg_aaaaaaaaaaaaaaaaaaaaaaaaaa"
	var gid string
	if err := s.Update(func(tx *Tx) error {
		g, err := tx.EvidenceGroupFor(id)
		if err != nil {
			return err
		}
		gid = g.ID
		return tx.GroupArchiveSegment(id, "", segment)
	}); err != nil {
		t.Fatal(err)
	}
	if err := s.View(func(tx *Tx) error {
		ready, err := tx.GroupSegmentMetadataRetired(segment)
		if ready {
			t.Fatal("live metadata ignored")
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if err := s.Update(func(tx *Tx) error {
		g, err := tx.EvidenceGroup(gid)
		if err != nil {
			return err
		}
		if err := tx.RetireCatalogGroup(g.DerivedID()); err != nil {
			return err
		}
		now := s.Now()
		g.DerivedRetiredAt = &now
		if err := tx.putEvidenceGroup(g); err != nil {
			return err
		}
		return tx.retireGroupSegmentMetadata(g)
	}); err == nil {
		// The helper correctly requires a raw retirement first. This is an
		// intentionally incomplete sequence and must roll back in full.
		t.Fatal("derived source metadata retired without its raw prerequisite")
	}
	if err := s.View(func(tx *Tx) error {
		ready, err := tx.GroupSegmentMetadataRetired(segment)
		if ready {
			t.Fatal("aborted retirement escaped")
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
}
