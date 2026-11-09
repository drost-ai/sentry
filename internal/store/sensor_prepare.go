package store

import (
	"encoding/json"

	"github.com/drost-ai/sentry/internal/contract"
	"github.com/drost-ai/sentry/internal/seal"
)

// preparedSensorRecord contains immutable bytes only. It conveys no source,
// replay, policy or custody authority; those are checked in every commit attempt.
type preparedSensorRecord struct {
	prepared
	archiveBytes int64
}

// prepareSensorRecords performs bounded encryption before writer admission.
// No durable receipt, journal position or mutable projection is prepared here.
// The unchanged SSB1 bytes are published through the catalog or the explicit
// experimental shared-file path; only immutable data is prepared here.
func (s *Store) prepareSensorRecords(b ProducerBinding, recs []*contract.SensorRecord) ([]preparedSensorRecord, error) {
	out := make([]preparedSensorRecord, len(recs))
	fatal := make([]error, len(recs))
	eachBounded(len(recs), func(i int) {
		rec := recs[i]
		switch {
		case rec.Identity.Installation != s.inst:
			out[i].err = contract.Errorf(contract.ErrTargetOutOfScope, "record names a different installation")
		case rec.Identity.Target != b.Target || rec.Identity.Producer != b.Producer:
			out[i].err = contract.Errorf(contract.ErrTargetOutOfScope, "sensor credential is not bound to this target/producer")
		default:
			canonical, err := json.Marshal(rec)
			if err != nil {
				fatal[i] = err
				return
			}
			p := preparedSensorRecord{prepared: prepared{evidenceID: rec.Identity.EvidenceID(), digestMAC: s.MAC([]byte("record"), canonical)}}
			if s.faults != nil && s.faults.BeforeSensorSeal != nil {
				if err := s.faults.BeforeSensorSeal(); err != nil {
					fatal[i] = err
					return
				}
			}
			p.archiveBytes = int64(len(canonical))
			p.envelope, err = seal.SealBytes(s.key, envelopeContext(p.evidenceID), canonical)
			if err != nil {
				fatal[i] = err
				return
			}
			out[i] = p
		}
	})
	for _, err := range fatal {
		if err != nil {
			return nil, err
		}
	}
	return out, nil
}
