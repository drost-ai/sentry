package store

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/drost-ai/sentry/internal/contract"
)

func linkedSensor(t *testing.T, s *Store, seq uint64) string {
	t.Helper()
	r := layoutSensorRecord(seq)
	out, err := s.CommitSensorRecords(layoutSensor, []*contract.SensorRecord{r}, []SensorHook{func(tx *Tx, rec *contract.SensorRecord, id string, obs *contract.SensorObservation) error {
		obs.Durability.Archive = contract.ArchivePending
		return tx.Put(sensorCustodyBucket, id, sensorCustodyState{id, rec.Identity.Target, contract.ArchivePending})
	}})
	if err != nil || len(out) != 1 || out[0].Err != nil {
		t.Fatal(out, err)
	}
	return out[0].Receipt.EvidenceID
}
func sensorProjectionRaw(t *testing.T, s *Store, id string) []byte {
	t.Helper()
	var raw []byte
	if err := s.View(func(tx *Tx) error { raw = bytes.Clone(tx.GetRaw(bucketSensorObs, id)); return tx.err }); err != nil {
		t.Fatal(err)
	}
	return raw
}
func TestSensorArchiveProjectionDoesNotRewriteImmutableFields(t *testing.T) {
	s := newEnv(t).open(t, nil)
	defer s.Close()
	commitSensor(t, s, 1)
	id := linkedSensor(t, s, 2)
	before := sensorProjectionRaw(t, s, id)
	for _, state := range []string{contract.ArchiveCommitted, contract.ArchiveOverdue, contract.ArchiveLost, contract.ArchivePending} {
		if err := s.Update(func(tx *Tx) error {
			sp := tx.Savepoint()
			if err := tx.SetArchiveState(id, state); err != nil {
				return err
			}
			if err := tx.Put(sensorCustodyBucket, id, sensorCustodyState{id, layoutSensor.Target, state}); err != nil {
				return err
			}
			o, found, err := tx.SensorObservation(id)
			if err != nil || !found || o.Durability.Archive != state {
				return fmt.Errorf("snapshot did not expose current custody: %v %v", o, err)
			}
			tx.RollbackTo(sp)
			o, _, err = tx.SensorObservation(id)
			if err != nil || o.Durability.Archive == state && state != contract.ArchivePending {
				return fmt.Errorf("aborted custody state escaped: %v", err)
			}
			if err := tx.SetArchiveState(id, state); err != nil {
				return err
			}
			return tx.Put(sensorCustodyBucket, id, sensorCustodyState{id, layoutSensor.Target, state})
		}); err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(before, sensorProjectionRaw(t, s, id)) {
			t.Fatal("custody transition rewrote immutable projection")
		}
		obs, found, err := s.SensorObservation(id)
		if err != nil || !found || obs.Durability.Archive != state {
			t.Fatal(obs, found, err)
		}
	}
}
func TestSensorCustodyLinksFailClosedAndLegacyOverridesWork(t *testing.T) {
	s := newEnv(t).open(t, nil)
	defer s.Close()
	commitSensor(t, s, 1)
	id := linkedSensor(t, s, 2)
	for _, kind := range []string{"missing", "foreign", "invalid"} {
		if err := s.Update(func(tx *Tx) error {
			switch kind {
			case "missing":
				return tx.Delete(sensorCustodyBucket, id)
			case "foreign":
				return tx.Put(sensorCustodyBucket, id, sensorCustodyState{id, "other-target", contract.ArchiveCommitted})
			default:
				return tx.Put(sensorCustodyBucket, id, sensorCustodyState{id, layoutSensor.Target, "made_up"})
			}
		}); err != nil {
			t.Fatal(err)
		}
		if _, _, err := s.SensorObservation(id); !errors.Is(err, ErrIntegrity) {
			t.Fatal("broken link was served", kind, err)
		}
	}
	if err := s.Update(func(tx *Tx) error {
		return tx.Put(sensorCustodyBucket, id, sensorCustodyState{id, layoutSensor.Target, contract.ArchivePending})
	}); err != nil {
		t.Fatal(err)
	}
	// Existing unlinked rows and explicit setters retain their old contract.
	legacyID := layoutSensorRecord(1).Identity.EvidenceID()
	if err := s.Update(func(tx *Tx) error { return tx.SetSensorArchiveState(legacyID, contract.ArchiveCommitted) }); err != nil {
		t.Fatal(err)
	}
	if obs, _, err := s.SensorObservation(legacyID); err != nil || obs.Durability.Archive != contract.ArchiveCommitted {
		t.Fatal(obs, err)
	}
	if err := s.Update(func(tx *Tx) error {
		if _, err := tx.ExpireRaw(id, "test"); err != nil {
			return err
		}
		if err := tx.Delete(sensorCustodyBucket, id); err != nil {
			return err
		}
		return tx.ExpireDerived(id, "test")
	}); err != nil {
		t.Fatal("index cleanup unnecessarily needs deleted custody", err)
	}
}
func TestSensorArchiveQueryBatchesCustodyAndKeepsPagination(t *testing.T) {
	e := newEnv(t)
	s := e.open(t, nil)
	defer s.Close()
	commitSensor(t, s, 1)
	recs := make([]*contract.SensorRecord, 256)
	for i := range recs {
		recs[i] = layoutSensorRecord(uint64(i + 2))
	}
	out, err := s.CommitSensorRecords(layoutSensor, recs, []SensorHook{func(tx *Tx, r *contract.SensorRecord, id string, o *contract.SensorObservation) error {
		o.Durability.Archive = contract.ArchivePending
		return tx.Put(sensorCustodyBucket, id, sensorCustodyState{id, r.Identity.Target, contract.ArchivePending})
	}})
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range out {
		if r.Err != nil {
			t.Fatal(r.Err)
		}
	}
	seen := map[string]bool{}
	after := ""
	before := s.BackendReads()
	for i := 0; i < 30; i++ {
		rows, next, _, err := s.QuerySensorObservations(SensorScan{Target: layoutSensor.Target, After: after, Limit: 17, ScanLimit: 45, Keep: func(o *contract.SensorObservation) bool { return o.Identity.Sequence%2 == 0 }})
		if err != nil {
			t.Fatal(err)
		}
		for _, o := range rows {
			if seen[o.EvidenceID] || o.Durability.Archive != contract.ArchivePending {
				t.Fatal("duplicate or stale query result", o)
			}
			seen[o.EvidenceID] = true
		}
		if next == "" {
			break
		}
		if next == after {
			t.Fatal("cursor made no progress")
		}
		after = next
	}
	reads := s.BackendReads() - before
	if len(seen) != 128 {
		t.Fatal("filtered pagination lost records", len(seen))
	}
	if e.postgres() && reads > 100 {
		t.Fatal("query issues custody reads per record", reads)
	}
}

func TestSensorCustodyLayoutRefusesSchema12Writer(t *testing.T) {
	probe := os.Getenv("SENTRY_SCHEMA12_WRITER_PROBE")
	if probe == "" {
		t.Skip("requires actual schema-12 predecessor probe")
	}
	e := newEnv(t)
	s := e.open(t, nil)
	commitSensor(t, s, 1)
	id := linkedSensor(t, s, 2)
	raw, _ := json.Marshal(struct{ Dir, KeyFile, Installation, DSN, Schema string }{e.dir, e.keyFile, testInstallation, e.runtimeDSN, pgSchema})
	path := filepath.Join(t.TempDir(), "probe.json")
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	out, err := exec.Command(probe, path).CombinedOutput()
	exit, ok := err.(*exec.ExitError)
	if !ok || exit.ExitCode() != 42 || !strings.Contains(string(out), fmt.Sprintf("schema=12: unsupported catalog schema version %d", SchemaVersion)) {
		t.Fatalf("predecessor not refused: %s %v", out, err)
	}
	reopened := e.open(t, nil)
	defer reopened.Close()
	o, found, err := reopened.SensorObservation(id)
	if err != nil || !found || o.Durability.Archive != contract.ArchivePending {
		t.Fatal("old writer refusal changed state", o, found, err)
	}
}
