package store_test

import (
	"encoding/json"
	"testing"

	"github.com/drost-ai/sentry/internal/contract"
	"github.com/drost-ai/sentry/internal/detect"
	"github.com/drost-ai/sentry/internal/store"
)

func TestDetectorRecordsLegacyExpiredInputBeforeAdvancing(t *testing.T) {
	e := store.NewTestEnv(t)
	s := e.Open(t)
	defer s.Close()
	httpID := store.StageAndCommitForTest(t, s, 1, []byte("body")).EvidenceID
	sensorID := store.CommitSensorForTest(t, s, 1)
	// Simulate data expired by an earlier build before the protected detector
	// processed it. New retention code refuses this transition.
	if err := s.Update(func(tx *store.Tx) error {
		for _, id := range []string{httpID, sensorID} {
			if _, err := tx.ExpireRaw(id, "legacy policy"); err != nil {
				return err
			}
			if err := tx.ExpireDerived(id, "legacy policy"); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	head := s.JournalHead()
	if _, err := detect.New(s, nil).ProcessAvailable(); err != nil {
		t.Fatal(err)
	}
	if err := s.View(func(tx *store.Tx) error {
		if tx.Checkpoint(detect.CheckpointName) != head {
			t.Fatal("detector did not recover past expired input")
		}
		gap, err := tx.LastConsumerGap(detect.CheckpointName)
		if err != nil {
			return err
		}
		if gap == nil || gap.Reason != "input_expired" {
			t.Fatalf("expired input was silent: %+v", gap)
		}
		n := 0
		if err := tx.ForEach("audit", "", "", func(_ string, raw []byte) error {
			var a contract.AuditEntry
			if err := json.Unmarshal(raw, &a); err != nil {
				return err
			}
			if a.Operation == "journal.consumer_input_gap" {
				n++
			}
			return nil
		}); err != nil {
			return err
		}
		if n != 2 {
			t.Fatalf("input gap audit count %d, want2", n)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}
