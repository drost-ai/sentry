package store

import (
	"bytes"
	"github.com/drost-ai/sentry/internal/catalog"
	"testing"
	"time"
)

func TestKnownNativeReadCombinesLegacyPrecedenceInOneBackendCall(t *testing.T) {
	e := newEnv(t)
	s := e.open(t, nil)
	defer s.Close()
	if err := s.ConfigureEvidenceGroups(testGroupRetention()); err != nil {
		t.Fatal(err)
	}
	id := commitSensor(t, s, 1)
	for _, batch := range []bool{false, true} {
		if err := s.Update(func(tx *Tx) error {
			tx.PrefetchRecordFacts([]string{id})
			before := tx.breads
			if batch {
				tx.Prefetch(bucketSensorObs, []string{id})
			}
			value := tx.GetRaw(bucketSensorObs, id)
			if len(value) == 0 {
				t.Fatal("native projection missing")
			}
			if _, merged := tx.btx.(catalog.GroupOverlayReader); merged && tx.breads-before != 1 {
				t.Fatalf("known native read made %d backend calls", tx.breads-before)
			}
			sp := tx.Savepoint()
			if err := tx.PutLegacyRaw(bucketSensorObs, id, []byte("temporary override")); err != nil {
				return err
			}
			if string(tx.GetRaw(bucketSensorObs, id)) != "temporary override" {
				t.Fatal("overlay lost precedence")
			}
			tx.RollbackTo(sp)
			if !bytes.Equal(tx.GetRaw(bucketSensorObs, id), value) {
				t.Fatal("rollback lost native value")
			}
			return nil
		}); err != nil {
			t.Fatal(err)
		}
	}
	// Even a legacy override coexisting with native metadata must retain its
	// established precedence; no valid-catalog assumption removes that lookup.
	if err := s.Update(func(tx *Tx) error { return tx.PutLegacyRaw(bucketSensorObs, id, []byte{}) }); err != nil {
		t.Fatal(err)
	}
	if err := s.View(func(tx *Tx) error {
		tx.PrefetchRecordFacts([]string{id})
		v := tx.GetRaw(bucketSensorObs, id)
		if v == nil || len(v) != 0 {
			t.Fatal("empty legacy override was discarded")
		}
		return tx.err
	}); err != nil {
		t.Fatal(err)
	}
}

func TestCombinedPrefetchMergesSeveralGroupsLegacyAndUnknownKeys(t *testing.T) {
	e := newEnv(t)
	s := e.open(t, nil)
	defer s.Close()
	now := time.Now().UTC()
	s.clock = func() time.Time { return now }
	if err := s.ConfigureEvidenceGroups(testGroupRetention()); err != nil {
		t.Fatal(err)
	}
	a := commitSensor(t, s, 1)
	now = now.Add(2 * time.Second)
	b := commitSensor(t, s, 2)
	legacy := stageAndCommit(t, s, 1, []byte("HTTP record")).EvidenceID
	unknown := "ev1_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	if err := s.View(func(tx *Tx) error {
		tx.PrefetchRecordFacts([]string{a, b, legacy, unknown})
		tx.Prefetch(bucketSensorObs, []string{a, b, legacy, unknown})
		for _, id := range []string{a, b} {
			if len(tx.GetRaw(bucketSensorObs, id)) == 0 {
				t.Error("missing native projection", id)
			}
		}
		for _, id := range []string{legacy, unknown} {
			if tx.GetRaw(bucketSensorObs, id) != nil {
				t.Error("invented sensor projection", id)
			}
		}
		return tx.err
	}); err != nil {
		t.Fatal(err)
	}
}
