package store

import "errors"

// EnvelopeResult preserves per-record verification/unavailability outcomes.
// Batch reads share one bounded snapshot; no SQL writer or file effect is held.
type EnvelopeResult struct {
	Bytes []byte
	Err   error
}

func (s *Store) RecordEnvelopeBatch(ids []string) (map[string]EnvelopeResult, error) {
	return s.RecordEnvelopeBatchPlaced(ids, ArchivePlacements{})
}

func (s *Store) RecordEnvelopeBatchPlaced(ids []string, hints ArchivePlacements) (map[string]EnvelopeResult, error) {
	if len(ids) == 0 || len(ids) > 32 {
		return nil, errors.New("envelope batch must contain1..32records")
	}
	out := map[string]EnvelopeResult{}
	err := s.View(func(tx *Tx) error {
		tx.PrefetchArchivePlacements(ids, hints)
		tx.Prefetch(bucketRecords, ids)
		tx.Prefetch(bucketEnvelopes, ids)
		for _, id := range ids {
			value, err := tx.RecordEnvelope(id)
			out[id] = EnvelopeResult{Bytes: value, Err: err}
		}
		return tx.err
	})
	return out, err
}
