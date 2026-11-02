package store

import (
	"bytes"
	"testing"
)

func TestLeadR1FailedFinalStepDoesNotReportComplete(t *testing.T) {
	e := newEnv(t)
	s, r := openRecording(t, e)
	defer s.Close()
	id := stageAndCommit(t, s, 1, []byte("migration-failure-marker")).EvidenceID
	demote(t, s, id)
	r.mu.Lock()
	r.failPut = bucketEnvelopes
	r.mu.Unlock()
	moved, done, err := s.MigrateRecordLayout(DefaultLayoutBudget)
	if err == nil {
		t.Fatal("fault did not fire")
	}
	st, serr := s.LayoutStatus()
	if serr != nil {
		t.Fatal(serr)
	}
	if done || moved != 0 {
		t.Fatalf("failed final step reports moved=%d complete=%v while durable status complete=%v; background worker exits on done before checking error: %v", moved, done, st.Complete, err)
	}
}

func TestLeadR1MigrationRefusesMismatchedRecordKey(t *testing.T) {
	e := newEnv(t)
	s := e.open(t, nil)
	defer s.Close()
	a := stageAndCommit(t, s, 1, []byte("first-evidence")).EvidenceID
	b := stageAndCommit(t, s, 2, []byte("second-evidence")).EvidenceID
	demote(t, s, a, b)
	if err := s.Update(func(tx *Tx) error {
		var entry recordEntry
		if _, err := tx.Get(bucketRecords, a, &entry); err != nil {
			return err
		}
		entry.EvidenceID = b
		return tx.Put(bucketRecords, a, entry)
	}); err != nil {
		t.Fatal(err)
	}
	var before []byte
	s.View(func(tx *Tx) error { before = append([]byte(nil), tx.GetRaw(bucketRecords, b)...); return nil })
	if _, _, err := s.RawRecord(b); err != nil {
		t.Fatalf("second record was invalid before migration: %v", err)
	}
	_, done, err := s.MigrateRecordLayout(DefaultLayoutBudget)
	var after []byte
	s.View(func(tx *Tx) error { after = append([]byte(nil), tx.GetRaw(bucketRecords, b)...); return nil })
	_, _, readErr := s.RawRecord(b)
	if err == nil || done || !bytes.Equal(before, after) || readErr != nil {
		t.Fatalf("migration must reject inconsistent identity without changing another record: err=%v done=%v other_record_changed=%v other_record_read_error=%v", err, done, !bytes.Equal(before, after), readErr)
	}
}
