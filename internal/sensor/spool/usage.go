package spool

import (
	"encoding/binary"
	"errors"
	"go.etcd.io/bbolt"
	"math"
	"strings"
)

const bucketUsage = "usage_v1"

func usageClass(bucket string) string {
	if strings.HasPrefix(bucket, recordsPrefix) {
		return "records"
	}
	return bucket
}
func usageValue(b *bbolt.Bucket, key string) int64 {
	raw := b.Get([]byte(key))
	if len(raw) != 8 {
		return 0
	}
	return int64(binary.BigEndian.Uint64(raw))
}
func setUsage(b *bbolt.Bucket, key string, n int64) error {
	if n < 0 {
		return errors.New("sensor spool usage underflow")
	}
	var v [8]byte
	binary.BigEndian.PutUint64(v[:], uint64(n))
	return b.Put([]byte(key), v[:])
}
func (s *Spool) usageDelta(tx *bbolt.Tx, bucket string, delta int64) error {
	b := tx.Bucket([]byte(bucketUsage))
	class := usageClass(bucket)
	for _, key := range []string{class, "total"} {
		old := usageValue(b, key)
		if delta > 0 && old > math.MaxInt64-delta {
			return errors.New("sensor spool usage overflow")
		}
		if err := setUsage(b, key, old+delta); err != nil {
			return err
		}
	}
	return nil
}
func (s *Spool) putValue(tx *bbolt.Tx, bucket string, key, value []byte) error {
	b := tx.Bucket([]byte(bucket))
	old := b.Get(key)
	delta := int64(len(value) - len(old))
	if old == nil {
		delta += int64(len(key))
	}
	if err := b.Put(key, value); err != nil {
		return err
	}
	return s.usageDelta(tx, bucket, delta)
}
func (s *Spool) deleteValue(tx *bbolt.Tx, bucket string, key []byte) error {
	b := tx.Bucket([]byte(bucket))
	old := b.Get(key)
	if old == nil {
		return nil
	}
	delta := -int64(len(key) + len(old))
	if err := b.Delete(key); err != nil {
		return err
	}
	return s.usageDelta(tx, bucket, delta)
}

// Rebuild once at Open, including pre-upgrade metadata, never on each commit.
func (s *Spool) rebuildUsage(tx *bbolt.Tx) error {
	totals := map[string]int64{}
	if err := tx.ForEach(func(name []byte, b *bbolt.Bucket) error {
		if string(name) == bucketUsage {
			return nil
		}
		class := usageClass(string(name))
		return b.ForEach(func(k, v []byte) error {
			if v == nil {
				return errors.New("unexpected nested sensor spool bucket")
			}
			totals[class] += int64(len(k) + len(v))
			return nil
		})
	}); err != nil {
		return err
	}
	b := tx.Bucket([]byte(bucketUsage))
	var keys [][]byte
	b.ForEach(func(k, v []byte) error { keys = append(keys, append([]byte(nil), k...)); return nil })
	for _, key := range keys {
		if err := b.Delete(key); err != nil {
			return err
		}
	}
	var total int64
	for class, n := range totals {
		if err := setUsage(b, class, n); err != nil {
			return err
		}
		total += n
	}
	return setUsage(b, "total", total)
}
func logicalUsage(tx *bbolt.Tx) (int64, map[string]int64) {
	b := tx.Bucket([]byte(bucketUsage))
	classes := map[string]int64{}
	overhead := int64(0)
	b.ForEach(func(k, v []byte) error {
		overhead += int64(len(k) + len(v))
		if string(k) != "total" {
			classes[string(k)] = usageValue(b, string(k))
		}
		return nil
	})
	classes[bucketUsage] = overhead
	return usageValue(b, "total") + overhead, classes
}
