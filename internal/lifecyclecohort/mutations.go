package lifecyclecohort

import (
	"encoding/json"
	"sort"
	"strings"

	"github.com/drost-ai/sentry/internal/catalog"
)

type mutations struct{ batch catalog.Batch }

func (m *mutations) put(bucket, key string, value []byte) error {
	m.batch.PutBuckets = append(m.batch.PutBuckets, bucket)
	m.batch.PutKeys = append(m.batch.PutKeys, []byte(key))
	m.batch.PutValues = append(m.batch.PutValues, value)
	return nil
}
func (m *mutations) putJSON(bucket, key string, v any) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	return m.put(bucket, key, b)
}
func (m *mutations) remove(bucket, key string) {
	m.batch.DeleteBuckets = append(m.batch.DeleteBuckets, bucket)
	m.batch.DeleteKeys = append(m.batch.DeleteKeys, []byte(key))
}
func (m *mutations) apply(tx catalog.Tx) error {
	if batch, ok := tx.(catalog.BatchWriter); ok {
		return batch.WriteBatch(m.batch)
	}
	for i, b := range m.batch.DeleteBuckets {
		if err := tx.Delete(b, m.batch.DeleteKeys[i]); err != nil {
			return err
		}
	}
	for i, b := range m.batch.PutBuckets {
		if err := tx.Put(b, m.batch.PutKeys[i], m.batch.PutValues[i]); err != nil {
			return err
		}
	}
	return nil
}
func getMany(tx catalog.Tx, bucket string, keys []string) (map[string][]byte, error) {
	if reader, ok := tx.(catalog.BatchReader); ok {
		raw := make([][]byte, len(keys))
		for i, k := range keys {
			raw[i] = []byte(k)
		}
		return reader.GetMany(bucket, raw)
	}
	out := map[string][]byte{}
	for _, key := range keys {
		v, err := tx.Get(bucket, []byte(key))
		if err != nil {
			return nil, err
		}
		if v != nil {
			out[key] = v
		}
	}
	return out, nil
}

// The durable result retains exact retired/retained membership. Aggregate
// counts are derived from it, never separately updated or guessed on replay.
// Expiring this result requires a later explicit horizon/replay contract.
type retirementRecord struct {
	CohortID          string
	Source            Source
	Retired, Retained []uint64
}

func (r retirementRecord) result() Result {
	return Result{CohortID: r.CohortID, Retired: len(r.Retired), Retained: len(r.Retained), Complete: true}
}
func (r retirementRecord) validate(id, installation string) error {
	if r.CohortID != id || len(id) != 68 || !strings.HasPrefix(id, "lc1_") || r.Source.validate() != nil || r.Source.Installation != installation || len(r.Retired) == 0 || len(r.Retired)+len(r.Retained) > MaxMembers {
		return ErrInvalid
	}
	all := append(append([]uint64(nil), r.Retired...), r.Retained...)
	sort.Slice(all, func(i, j int) bool { return all[i] < all[j] })
	for i, n := range all {
		if n == 0 || i > 0 && n == all[i-1] {
			return ErrInvalid
		}
	}
	return nil
}
