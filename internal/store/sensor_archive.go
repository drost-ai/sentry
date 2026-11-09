package store

import (
	"encoding/json"
	"fmt"

	"github.com/drost-ai/sentry/internal/contract"
)

// Schema13 keeps immutable sensor projections stable across custody changes.
// The internal marker is never returned by the projected API. Legacy rows keep
// their stored archive field and can be read without rewriting the catalog.
const sensorCustodyBucket = "custody"

type storedSensorObservation struct {
	contract.SensorObservation
	ArchiveFromCustody bool `json:"archive_from_custody,omitempty"`
	ArchiveFromNative  bool `json:"archive_from_native,omitempty"`
}
type sensorCustodyState struct {
	EvidenceID string `json:"evidence_id"`
	Target     string `json:"target"`
	State      string `json:"state"`
}

func (t *Tx) sensorArchiveState(id, target string) (string, bool, error) {
	var c sensorCustodyState
	found, err := t.Get(sensorCustodyBucket, id, &c)
	if err != nil || !found {
		return "", found, err
	}
	if c.EvidenceID != id || c.Target != target {
		return "", false, fmt.Errorf("%w: sensor custody identity mismatch", ErrIntegrity)
	}
	switch c.State {
	case contract.ArchiveLocalOnly, contract.ArchivePending, contract.ArchiveCommitted, contract.ArchiveOverdue, contract.ArchiveLost:
	default:
		return "", false, fmt.Errorf("%w: invalid sensor custody state", ErrIntegrity)
	}
	return c.State, true, nil
}
func (t *Tx) putSensorObservation(obs contract.SensorObservation) error {
	stored := storedSensorObservation{SensorObservation: obs}
	if g, err := t.NativeCustodyAdmission(obs.EvidenceID, obs.Target); err != nil {
		return err
	} else if g != nil {
		if obs.Durability.Archive != contract.ArchivePending {
			return ErrIntegrity
		}
		stored.ArchiveFromNative = true
		stored.Durability.Archive = ""
		return t.Put(bucketSensorObs, obs.EvidenceID, stored)
	}
	if obs.Durability.Archive != "" && obs.Durability.Archive != contract.ArchiveLocalOnly {
		state, found, err := t.sensorArchiveState(obs.EvidenceID, obs.Target)
		if err != nil {
			return err
		}
		if found {
			if state != obs.Durability.Archive {
				return fmt.Errorf("%w: inconsistent initial sensor custody", ErrIntegrity)
			}
			stored.ArchiveFromCustody = true
			stored.Durability.Archive = ""
		}
	}
	return t.Put(bucketSensorObs, obs.EvidenceID, stored)
}

// reflectSensorArchiveState preserves legacy setter behavior. A linked row's
// current state is supplied by the custody update in this same transaction;
// its projection is still decoded/validated, including corruption failures.
func (t *Tx) reflectSensorArchiveState(id, state string) error {
	var stored storedSensorObservation
	found, err := t.Get(bucketSensorObs, id, &stored)
	if err != nil || !found {
		return err
	}

	if stored.ArchiveFromNative {
		var row recordEntry
		present, err := t.readRecordEntry(id, &row)
		if err != nil {
			return err
		}
		if !present || row.Group != "" {
			return fmt.Errorf("%w: native base custody must use coverage or materialize first", ErrIntegrity)
		}
		current, handled, err := t.ResolveNativeCustody(id)
		if err != nil {
			return err
		}
		if !handled || current == nil || current.Target != stored.Target {
			return ErrIntegrity
		}
		return nil
	}
	if stored.ArchiveFromCustody {
		if stored.EvidenceID != id {
			return fmt.Errorf("%w: sensor projection identity mismatch", ErrIntegrity)
		}
		if _, found, err := t.sensorArchiveState(id, stored.Target); err != nil {
			return err
		} else if !found {
			return fmt.Errorf("%w: linked sensor custody is missing", ErrIntegrity)
		}
		return nil
	}
	stored.Durability.Archive = state
	return t.Put(bucketSensorObs, id, stored)
}
func (t *Tx) PrefetchSensorObservations(ids []string) {
	t.Prefetch(bucketSensorObs, ids)
	linked := make([]string, 0, len(ids))
	for _, id := range ids {
		var header struct {
			Linked bool `json:"archive_from_custody"`
		}
		// Parsing remains authoritative in the actual read. An unrelated
		// malformed row outside a query's selected results must not fail it.
		if raw := t.GetRaw(bucketSensorObs, id); raw != nil && json.Unmarshal(raw, &header) == nil && header.Linked {
			linked = append(linked, id)
		}
	}
	t.Prefetch(sensorCustodyBucket, linked)
}
