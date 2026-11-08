package store

import (
	"bytes"
	"math"
	"testing"
	"time"

	"github.com/drost-ai/sentry/internal/contract"
)

func TestCoveredJournalDependencyDoesNotRewriteDescriptor(t *testing.T) {
	e := newEnv(t)
	s := e.open(t, nil)
	defer s.Close()
	if err := s.ConfigureEvidenceGroups(testGroupRetention()); err != nil {
		t.Fatal(err)
	}
	id := commitSensor(t, s, 1)
	if err := s.Update(func(tx *Tx) error {
		event, err := tx.AppendEvent(contract.Event{Type: contract.EventSensorCustodyBatch, Data: []byte(`{}`)})
		if err != nil {
			return err
		}
		if err := tx.GroupJournalDependency(id, event.Sequence); err != nil {
			return err
		}
		group, err := tx.EvidenceGroupFor(id)
		if err != nil {
			return err
		}
		raw := bytes.Clone(tx.GetRaw(evidenceGroups, group.ID))
		before := tx.Writes()
		for range 64 {
			if err := tx.GroupJournalDependency(id, event.Sequence); err != nil {
				return err
			}
		}
		if tx.Writes() != before || !bytes.Equal(raw, tx.GetRaw(evidenceGroups, group.ID)) {
			t.Fatal("covered dependency rewrote state or version")
		}
		next, err := tx.AppendEvent(contract.Event{Type: contract.EventSensorCustodyBatch, Data: []byte(`{}`)})
		if err != nil {
			return err
		}
		if err := tx.GroupJournalDependency(id, next.Sequence); err != nil {
			return err
		}
		after, err := tx.EvidenceGroup(group.ID)
		if err != nil {
			return err
		}
		if after.JournalThrough != next.Sequence || after.Revision <= group.Revision {
			t.Fatal("new dependency did not fence previous preparation", group, after)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}

func TestCoveredJournalDependencyKeepsRetiredAndExhaustionGuards(t *testing.T) {
	for _, scenario := range []string{"retired", "exhausted"} {
		t.Run(scenario, func(t *testing.T) {
			e := newEnv(t)
			s := e.open(t, nil)
			defer s.Close()
			if err := s.ConfigureEvidenceGroups(testGroupRetention()); err != nil {
				t.Fatal(err)
			}
			id := commitSensor(t, s, 1)
			err := s.Update(func(tx *Tx) error {
				group, err := tx.EvidenceGroupFor(id)
				if err != nil {
					return err
				}
				group.JournalThrough = 100
				if scenario == "retired" {
					now := time.Now()
					group.DerivedRetiredAt = &now
				} else {
					group.Revision = math.MaxUint64
				}
				if err := tx.Put(evidenceGroups, group.ID, group); err != nil {
					return err
				}
				return tx.GroupJournalDependency(id, 1)
			})
			want := ErrExpired
			if scenario == "exhausted" {
				want = ErrIntegrity
			}
			if err != want {
				t.Fatal("no-op bypassed guard", scenario, err)
			}
		})
	}
}
