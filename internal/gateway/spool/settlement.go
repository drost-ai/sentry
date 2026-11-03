package spool

import (
	"encoding/json"
	"errors"

	"github.com/drost-ai/sentry/internal/contract"
	"github.com/drost-ai/sentry/internal/producerhistory"
	"go.etcd.io/bbolt"
)

func (s *Spool) Installation() string { return s.inst }

// terminalThrough reads durable allocation and outbox state in the same
// transaction. Missing allocated rows were removed after acknowledgement;
// retained rejections are terminal. A still-sealed row holds the prefix back.
func (s *Spool) terminalThrough(tx *bbolt.Tx) (uint64, error) {
	b := tx.Bucket([]byte(bucketRecords))
	terminal := b.Sequence()
	c := b.Cursor()
	for k, v := c.First(); k != nil; k, v = c.Next() {
		var r record
		if err := json.Unmarshal(v, &r); err != nil {
			return 0, err
		}
		if r.Seq == 0 || string(k) != string(seqKey(r.Seq)) || r.Seq > terminal {
			return 0, errors.New("invalid spool record identity")
		}
		if r.State == "sealed" {
			return r.Seq - 1, nil
		}
		if r.State != "rejected" {
			return 0, errors.New("unknown spool record state")
		}
	}
	return terminal, nil
}

func (s *Spool) history(fn func(*producerhistory.State, uint64, *bbolt.Tx) error) error {
	return s.db.Update(func(tx *bbolt.Tx) error {
		b := tx.Bucket([]byte(bucketMeta))
		key := []byte("producer_history")
		var st producerhistory.State
		if raw := b.Get(key); raw != nil {
			if err := json.Unmarshal(raw, &st); err != nil {
				return err
			}
		}
		terminal, err := s.terminalThrough(tx)
		if err != nil {
			return err
		}
		if err := fn(&st, terminal, tx); err != nil {
			return err
		}
		data, err := json.Marshal(st)
		if err != nil {
			return err
		}
		return b.Put(key, data)
	})
}

func (s *Spool) PrepareSettlement(remote contract.ProducerState) (req *contract.ProducerSettlement, err error) {
	err = s.history(func(st *producerhistory.State, terminal uint64, tx *bbolt.Tx) error {
		var e error
		req, e = st.Prepare(remote, producerhistory.Scope{Epoch: s.epoch, Target: s.target, Producer: s.producer}, terminal)
		return e
	})
	return
}
func (s *Spool) RefineSettlement(req contract.ProducerSettlement, missing []producerhistory.Missing) error {
	return s.history(func(st *producerhistory.State, terminal uint64, tx *bbolt.Tx) error {
		return st.Refine(req, missing, terminal, func(seq uint64) (string, error) {
			v := tx.Bucket([]byte(bucketRecords)).Get(seqKey(seq))
			if v == nil {
				return contract.AbsentLost, nil
			}
			var r record
			if err := json.Unmarshal(v, &r); err != nil {
				return "", err
			}
			if r.State != "rejected" {
				return "", errors.New("nonterminal record in settlement")
			}
			return contract.AbsentRejected, nil
		})
	})
}
func (s *Spool) ConfirmSettlement(req contract.ProducerSettlement, r contract.SettlementReceipt) error {
	return s.history(func(st *producerhistory.State, _ uint64, _ *bbolt.Tx) error { return st.Confirm(req, r) })
}
func (s *Spool) RebaseSettlement(req contract.ProducerSettlement) error {
	return s.history(func(st *producerhistory.State, _ uint64, _ *bbolt.Tx) error { return st.Rebase(req) })
}
