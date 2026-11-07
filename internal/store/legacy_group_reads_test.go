package store

import (
	"bytes"
	"testing"

	"github.com/drost-ai/sentry/internal/contract"
)

// A mixed catalog must not search every sensor partition to discover that
// a known HTTP record has no sensor projection or custody row. Its positive
// legacy identity fixes related placement, without a per-record directory.
func TestLegacyRecordRelatedReadsDoNotSearchNativeGroups(t *testing.T) {
	e := newEnv(t)
	s := e.open(t, nil)
	defer s.Close()
	if err := s.ConfigureEvidenceGroups(testGroupRetention()); err != nil {
		t.Fatal(err)
	}
	id := stageAndCommit(t, s, 1, []byte("legacy HTTP evidence")).EvidenceID
	_ = commitSensor(t, s, 1)
	for _, prefetched := range []bool{false, true} {
		cost, err := s.UpdateCost(func(tx *Tx) error {
			if prefetched {
				tx.PrefetchRecordFacts([]string{id})
			}
			if tx.GetRaw(bucketRecords, id) == nil {
				t.Fatal("legacy HTTP missing")
			}
			tx.Prefetch("custody", []string{id})
			tx.PrefetchSensorObservations([]string{id})
			if tx.GetRaw("custody", id) != nil || tx.GetRaw(bucketSensorObs, id) != nil {
				t.Fatal("invented related rows")
			}
			if _, err := tx.RecordEnvelope(id); err != nil {
				return err
			}
			sp := tx.Savepoint()
			if err := tx.PutLegacyRaw("custody", id, []byte("temporary")); err != nil {
				return err
			}
			if string(tx.GetRaw("custody", id)) != "temporary" {
				t.Fatal("overlay lost precedence")
			}
			tx.RollbackTo(sp)
			if tx.GetRaw("custody", id) != nil {
				t.Fatal("rolled-back copy leaked")
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
		if cost.NativeGroups.Reads != 0 {
			t.Fatalf("known legacy relationships searched native storage: %+v", cost)
		}
	}
}

func TestLegacySplitPublicationDoesNotSearchNativeEnvelopes(t *testing.T) {
	e := newEnv(t)
	s := e.open(t, nil)
	defer s.Close()
	if err := s.ConfigureEvidenceGroups(testGroupRetention()); err != nil {
		t.Fatal(err)
	}
	_ = commitSensor(t, s, 1)
	id := (contract.EvidenceIdentity{Installation: testInstallation, Target: "demo-web", Producer: "new-http", Epoch: "0123456789abcdef", Sequence: 1}).EvidenceID()
	cost, err := s.UpdateCost(func(tx *Tx) error {
		// Placement is an explicit current write, not a guessed negative
		// identity lookup or a persisted per-record location directory.
		r := recordEntry{EvidenceID: id, Target: "demo-web"}
		if err := tx.PutLegacy(bucketRecords, id, r); err != nil {
			return err
		}
		return tx.putRecord(r, []byte("new sealed legacy envelope"))
	})
	if err != nil {
		t.Fatal(err)
	}
	if cost.NativeGroups.Reads != 0 {
		t.Fatal("legacy publication searched native envelopes", cost)
	}
}

func TestLegacySplitPublicationRollbackRestoresNativeEnvelope(t *testing.T) {
	e := newEnv(t)
	s := e.open(t, nil)
	defer s.Close()
	if err := s.ConfigureEvidenceGroups(testGroupRetention()); err != nil {
		t.Fatal(err)
	}
	id := commitSensor(t, s, 1)
	var before []byte
	if err := s.View(func(tx *Tx) error { var err error; before, err = tx.RecordEnvelope(id); return err }); err != nil {
		t.Fatal(err)
	}
	if err := s.Update(func(tx *Tx) error {
		sp := tx.Savepoint()
		r := recordEntry{EvidenceID: id, Target: "demo-web"}
		if err := tx.PutLegacy(bucketRecords, id, r); err != nil {
			return err
		}
		if err := tx.putRecord(r, []byte("uncommitted temporary copy")); err != nil {
			return err
		}
		tx.RollbackTo(sp)
		got, err := tx.RecordEnvelope(id)
		if err == nil && !bytes.Equal(got, before) {
			t.Fatal("legacy publication left a native read hint after rollback")
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
}
