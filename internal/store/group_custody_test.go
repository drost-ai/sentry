package store

import (
	"encoding/json"
	"github.com/drost-ai/sentry/internal/contract"
	"testing"
	"time"
)

func TestGroupedCustodyFramesAreExactAndRollbackSafe(t *testing.T) {
	e := newEnv(t)
	s := e.open(t, nil)
	defer s.Close()
	now := time.Now().UTC()
	s.clock = func() time.Time { return now }
	if err := s.ConfigureEvidenceGroups(testGroupRetention()); err != nil {
		t.Fatal(err)
	}
	var ids []string
	for i := 1; i <= 35; i++ {
		ids = append(ids, commitSensor(t, s, uint64(i)))
	}
	before := s.JournalHead()
	rev := contract.CustodyRevision{Revision: 2, State: contract.ArchiveCommitted, Transition: contract.CustodyCommitted, At: time.Now(), SegmentID: contract.NewID("sg")}
	if err := s.Update(func(tx *Tx) error {
		for _, id := range ids {
			if _, handled, err := tx.AppendGroupCustodyChange(layoutSensor.Target, id, rev); err != nil {
				return err
			} else if !handled {
				t.Fatal("ungrouped custody")
			}
		}
		sp := tx.Savepoint()
		discarded := rev
		discarded.Transition = contract.CustodyOverdue
		discarded.State = contract.ArchiveOverdue
		if _, _, err := tx.AppendGroupCustodyChange(layoutSensor.Target, ids[0], discarded); err != nil {
			return err
		}
		tx.RollbackTo(sp)
		// Reuse that sequence for unrelated valid JSON that is not a batch object.
		if _, err := tx.AppendEvent(contract.Event{Type: contract.EventGrantChanged, Data: json.RawMessage(`[]`)}); err != nil {
			return err
		}
		if _, _, err := tx.AppendGroupCustodyChange(layoutSensor.Target, ids[1], discarded); err != nil {
			return err
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	events, _, _, _, err := s.ReadEvents(before, 100, 1000, nil)
	if err != nil {
		t.Fatal(err)
	}
	counts := map[string]int{}
	frames := 0
	overdue := 0
	for _, ev := range events {
		if ev.Type != contract.EventSensorCustodyBatch {
			continue
		}
		frames++
		var b contract.SensorCustodyBatchData
		if err := json.Unmarshal(ev.Data, &b); err != nil {
			t.Fatal(err)
		}
		if len(b.Changes) > 16 {
			t.Fatal("unbounded frame")
		}
		for _, change := range b.Changes {
			if change.State == contract.ArchiveCommitted {
				counts[change.EvidenceID]++
			} else {
				overdue++
				if change.EvidenceID != ids[1] {
					t.Fatal("rolled back change escaped", change)
				}
			}
		}
	}
	if frames != 4 || overdue != 1 || len(counts) != 35 {
		t.Fatal("lost or extra transitions", frames, overdue, len(counts))
	}
	for _, id := range ids {
		if counts[id] != 1 {
			t.Fatal("inexact membership", id, counts[id])
		}
	}
	if err := s.View(func(tx *Tx) error {
		var sum uint64
		tx.ForEach(bucketJournal, "", "", func(_ string, raw []byte) error { sum += uint64(len(raw)); return nil })
		if sum != tx.Sequence(journalBytesCounter) {
			t.Fatal("frame amendments escaped byte accounting", sum, tx.Sequence(journalBytesCounter))
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}
