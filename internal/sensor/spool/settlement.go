package spool

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"errors"

	"github.com/drost-ai/sentry/internal/contract"
	"github.com/drost-ai/sentry/internal/producerhistory"
	"go.etcd.io/bbolt"
)

// history reads the target's current epoch, allocated sequence and pending
// records under the same mutex/transaction used by commit and delivery.
func (s *Spool) history(target string, fn func(*producerhistory.State, uint64, producerhistory.Scope, *bbolt.Tx) error) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	m := s.meta.Targets[target]
	if m == nil {
		return errors.New("settlement target is not configured")
	}
	return s.db.Update(func(tx *bbolt.Tx) error {
		b := tx.Bucket([]byte(bucketMeta))
		key := []byte("producer_history/" + target)
		var st producerhistory.State
		if raw := b.Get(key); raw != nil {
			if err := json.Unmarshal(raw, &st); err != nil {
				return err
			}
		}
		terminal := m.LastSeq
		if pending := tx.Bucket([]byte(recordsPrefix + target)); pending != nil {
			k, _ := pending.Cursor().First()
			if k != nil {
				if len(k) != 8 {
					return errors.New("invalid sensor spool sequence")
				}
				seq := binary.BigEndian.Uint64(k)
				if seq == 0 || seq > terminal {
					return errors.New("sensor spool sequence exceeds allocation")
				}
				terminal = seq - 1
			}
		}
		if err := fn(&st, terminal, producerhistory.Scope{Epoch: m.Epoch, Target: target, Producer: m.Producer}, tx); err != nil {
			return err
		}
		data, err := json.Marshal(st)
		if err != nil {
			return err
		}
		return s.putValue(tx, bucketMeta, key, data)
	})
}
func (s *Spool) PrepareSettlement(target string, remote contract.ProducerState) (req *contract.ProducerSettlement, err error) {
	err = s.history(target, func(st *producerhistory.State, terminal uint64, scope producerhistory.Scope, _ *bbolt.Tx) error {
		var e error
		req, e = st.Prepare(remote, scope, terminal)
		return e
	})
	return
}
func (s *Spool) RefineSettlement(target string, req contract.ProducerSettlement, missing []producerhistory.Missing) error {
	return s.history(target, func(st *producerhistory.State, terminal uint64, scope producerhistory.Scope, tx *bbolt.Tx) error {
		return st.Refine(req, missing, terminal, func(seq uint64) (string, error) {
			if tx.Bucket([]byte(bucketRejected)).Get(rejectedKey(target, scope.Epoch, seq)) != nil {
				return contract.AbsentRejected, nil
			}
			return contract.AbsentLost, nil
		})
	})
}
func (s *Spool) ConfirmSettlement(target string, req contract.ProducerSettlement, r contract.SettlementReceipt) error {
	return s.history(target, func(st *producerhistory.State, _ uint64, scope producerhistory.Scope, tx *bbolt.Tx) error {
		if err := st.Confirm(req, r); err != nil {
			return err
		}
		// These reasons are only required while an absence must still be proved.
		// A validated durable settlement floor fences their terminal identities.
		prefix := []byte(target + "/" + scope.Epoch + "/")
		until := rejectedKey(target, scope.Epoch, r.ReplayFloor)
		b := tx.Bucket([]byte(bucketRejected))
		c := b.Cursor()
		var keys [][]byte
		for key, _ := c.Seek(prefix); key != nil && bytes.HasPrefix(key, prefix) && bytes.Compare(key, until) <= 0; key, _ = c.Next() {
			keys = append(keys, append([]byte(nil), key...))
			if len(keys) >= 4096 {
				break
			}
		}
		for _, key := range keys {
			if err := s.deleteValue(tx, bucketRejected, key); err != nil {
				return err
			}
		}
		return nil
	})
}
func (s *Spool) RebaseSettlement(target string, req contract.ProducerSettlement) error {
	return s.history(target, func(st *producerhistory.State, _ uint64, _ producerhistory.Scope, _ *bbolt.Tx) error {
		return st.Rebase(req)
	})
}
