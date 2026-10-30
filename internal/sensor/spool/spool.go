// Package spool is the sensor agent's encrypted local spool and outbox
// (docs/e05-sensor-contract.md section 8). Sensor records are sealed with
// the node's spool key under the next sequence of their target's epoch, in
// the same local transaction that stores the source checkpoints they
// advance, so a crash neither loses committed source positions nor
// replays sealed records twice. Records are deleted only after the
// platform acknowledged a durable commit. A byte quota bounds the spool;
// when it is full, Commit refuses and the caller leaves its source unread
// (backlog), reporting a gap only for source data actually discarded.
//
// The spool is owned by one agent process (bbolt file lock). It holds no
// platform credentials.
package spool

import (
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"time"

	"go.etcd.io/bbolt"

	"github.com/drost-ai/sentry/internal/contract"
	"github.com/drost-ai/sentry/internal/seal"
)

const (
	bucketMeta     = "meta"
	bucketCursors  = "cursors"
	bucketRejected = "rejected"
	// bucketPending holds sealed source events waiting for attribution
	// (their source cursor has advanced; they are published or reported
	// lost from here, never silently dropped).
	bucketPending = "pending"
	recordsPrefix = "records/"
)

// ErrFull means the spool's byte quota would be exceeded.
var ErrFull = errors.New("sensor spool is full")

// MaxRecordBytes bounds one sealed record's plaintext.
const MaxRecordBytes = 2 << 20

// Options configure Open.
type Options struct {
	Dir          string
	KeyFile      string
	Installation string
	// Producers maps each target to this node's producer name for it.
	Producers map[string]string
	MaxBytes  int64
	Clock     func() time.Time
}

type targetMeta struct {
	Epoch   string `json:"epoch"`
	LastSeq uint64 `json:"last_sequence"`
	// Producer is the producer the epoch's records are sealed under
	// (empty in spools written before it was recorded).
	Producer string `json:"producer,omitempty"`
}

type meta struct {
	Targets   map[string]*targetMeta `json:"targets"`
	UsedBytes int64                  `json:"used_bytes"`
	Delivered uint64                 `json:"delivered"`
	Rejected  uint64                 `json:"rejected"`
}

// Spool is the agent's spool.
type Spool struct {
	db    *bbolt.DB
	key   *seal.Key
	opts  Options
	mu    sync.Mutex
	meta  meta
	wake  chan struct{}
	clock func() time.Time
	// settled: records Open moved out of an outbox (Settled).
	settled map[string]Settled
}

// Open opens (or creates) the spool in dir, sealing with the key file.
func Open(opts Options) (*Spool, error) {
	if err := os.MkdirAll(opts.Dir, 0o700); err != nil {
		return nil, err
	}
	if err := seal.CheckPrivateDir(opts.Dir); err != nil {
		return nil, err
	}
	key, err := seal.LoadKeyFile(opts.KeyFile)
	if err != nil {
		return nil, err
	}
	db, err := bbolt.Open(filepath.Join(opts.Dir, "spool.db"), 0o600, &bbolt.Options{Timeout: 5 * time.Second})
	if err != nil {
		return nil, fmt.Errorf("sensor spool: %w", err)
	}
	if opts.Clock == nil {
		opts.Clock = time.Now
	}
	s := &Spool{db: db, key: key, opts: opts, wake: make(chan struct{}, 1), clock: opts.Clock, settled: map[string]Settled{}}
	err = db.Update(func(tx *bbolt.Tx) error {
		for _, b := range []string{bucketMeta, bucketCursors, bucketRejected, bucketPending} {
			if _, err := tx.CreateBucketIfNotExists([]byte(b)); err != nil {
				return err
			}
		}
		if raw := tx.Bucket([]byte(bucketMeta)).Get([]byte("meta")); raw != nil {
			if err := json.Unmarshal(raw, &s.meta); err != nil {
				return fmt.Errorf("sensor spool meta: %w", err)
			}
		}
		if s.meta.Targets == nil {
			s.meta.Targets = map[string]*targetMeta{}
		}
		for target, producer := range opts.Producers {
			b, err := tx.CreateBucketIfNotExists([]byte(recordsPrefix + target))
			if err != nil {
				return err
			}
			m := s.meta.Targets[target]
			if m == nil {
				s.meta.Targets[target] = &targetMeta{Epoch: contract.NewEpoch(), Producer: producer}
				continue
			}
			if m.Producer == producer {
				continue
			}
			// A target's producer changes when its planes change or the
			// installation is reinstalled. Records still pending under the
			// old producer cannot be delivered with the new one's
			// credential: they are settled (moved out of the outbox with
			// their reason, counted for the agent to state as a loss)
			// while the old epoch can still open them, and the new
			// producer starts its own epoch. A spool written before the
			// producer was recorded is judged by its oldest pending record.
			old := m.Producer
			if old == "" {
				first, found, err := s.oldestProducer(b, target, m)
				if err != nil {
					return err
				}
				if !found || first == producer {
					m.Producer = producer
					continue
				}
				old = first
			}
			settled, err := s.settle(tx, b, target, m, "sealed under producer "+old+", which this node no longer uses (planes changed or reinstalled)")
			if err != nil {
				return err
			}
			settled.Producer = old
			s.settled[target] = settled
			s.meta.Targets[target] = &targetMeta{Epoch: contract.NewEpoch(), Producer: producer}
		}
		return s.putMeta(tx)
	})
	if err != nil {
		db.Close()
		return nil, err
	}
	return s, nil
}

// Settled are records Open moved out of a target's outbox because they
// were sealed under the target's previous producer.
type Settled struct {
	Producer string `json:"producer"`
	// ByPlane counts them per plane ("" for records that name none).
	ByPlane map[string]int64 `json:"by_plane"`
}

// Total is the number of settled records.
func (s Settled) Total() int64 {
	var n int64
	for _, c := range s.ByPlane {
		n += c
	}
	return n
}

// Settled returns, per target, the records Open settled.
func (s *Spool) Settled() map[string]Settled { return s.settled }

// oldestProducer reads the producer of a target's oldest pending record.
func (s *Spool) oldestProducer(b *bbolt.Bucket, target string, m *targetMeta) (string, bool, error) {
	k, v := b.Cursor().First()
	if k == nil {
		return "", false, nil
	}
	plain, err := seal.OpenBytes(s.key, sealContext(target, m.Epoch, binary.BigEndian.Uint64(k)), v, MaxRecordBytes)
	if err != nil {
		return "", false, fmt.Errorf("sensor spool record %d failed authentication: %w", binary.BigEndian.Uint64(k), err)
	}
	var rec contract.SensorRecord
	if err := json.Unmarshal(plain, &rec); err != nil {
		return "", false, err
	}
	return rec.Identity.Producer, true, nil
}

// settle moves every pending record of a target out of its outbox into
// the rejected records with reason, counting them per plane.
func (s *Spool) settle(tx *bbolt.Tx, b *bbolt.Bucket, target string, m *targetMeta, reason string) (Settled, error) {
	out := Settled{ByPlane: map[string]int64{}}
	var keys [][]byte
	err := b.ForEach(func(k, v []byte) error {
		seq := binary.BigEndian.Uint64(k)
		plain, err := seal.OpenBytes(s.key, sealContext(target, m.Epoch, seq), v, MaxRecordBytes)
		if err != nil {
			return fmt.Errorf("sensor spool record %d failed authentication: %w", seq, err)
		}
		var rec contract.SensorRecord
		json.Unmarshal(plain, &rec)
		out.ByPlane[rec.Plane()]++
		s.meta.UsedBytes -= int64(len(v))
		s.meta.Rejected++
		keys = append(keys, append([]byte(nil), k...))
		return nil
	})
	if err != nil {
		return out, err
	}
	rb := tx.Bucket([]byte(bucketRejected))
	for _, k := range keys {
		if err := b.Delete(k); err != nil {
			return out, err
		}
		if err := rb.Put([]byte(fmt.Sprintf("%s/%016x", target, binary.BigEndian.Uint64(k))), []byte(reason)); err != nil {
			return out, err
		}
	}
	if s.meta.UsedBytes < 0 {
		s.meta.UsedBytes = 0
	}
	return out, nil
}

func (s *Spool) putMeta(tx *bbolt.Tx) error {
	raw, err := json.Marshal(s.meta)
	if err != nil {
		return err
	}
	return tx.Bucket([]byte(bucketMeta)).Put([]byte("meta"), raw)
}

// Close closes the spool.
func (s *Spool) Close() error { return s.db.Close() }

// Epoch returns a target's current epoch.
func (s *Spool) Epoch(target string) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	if m := s.meta.Targets[target]; m != nil {
		return m.Epoch
	}
	return ""
}

// Changed is signaled after records are sealed.
func (s *Spool) Changed() <-chan struct{} { return s.wake }

func seqKey(seq uint64) []byte {
	var k [8]byte
	binary.BigEndian.PutUint64(k[:], seq)
	return k[:]
}

func sealContext(target, epoch string, seq uint64) string {
	return fmt.Sprintf("sensor-spool/%s/%s/%d", target, epoch, seq)
}

// Changes are what one Commit stores besides records: source cursors and
// pending (unattributed) source events added or resolved.
type Changes struct {
	Cursors        map[string][]byte
	PendingAdd     map[string][]byte // key -> plaintext event
	PendingResolve []string          // keys published or reported lost
	// Derive, when set, is called once the batch's identities are
	// assigned: it returns records that cite them (a log record citing
	// its fragments) and cursor updates that may name them; both are
	// sealed in the same transaction, after the batch, overriding Cursors
	// key by key.
	Derive func(ids []contract.EvidenceIdentity) ([]*contract.SensorRecord, map[string][]byte, error)
}

// Commit seals records (each assigned the next sequence of its target's
// epoch, its identity and seal time filled in) and stores the cursor
// updates, all in one transaction. A record that fails validation fails
// the whole commit (nothing is written); a full spool returns ErrFull.
func (s *Spool) Commit(recs []*contract.SensorRecord, cursors map[string][]byte) ([]contract.EvidenceIdentity, error) {
	return s.CommitChanges(recs, Changes{Cursors: cursors})
}

// CommitChanges is Commit with pending-event changes in the same
// transaction.
func (s *Spool) CommitChanges(recs []*contract.SensorRecord, ch Changes) ([]contract.EvidenceIdentity, error) {
	cursors := map[string][]byte{}
	for k, v := range ch.Cursors {
		cursors[k] = v
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.clock().UTC()
	ids := make([]contract.EvidenceIdentity, len(recs))
	type sealed struct {
		target string
		seq    uint64
		data   []byte
	}
	var out []sealed
	var added int64
	next := map[string]uint64{}
	all := recs
	if ch.Derive != nil {
		all = append([]*contract.SensorRecord(nil), recs...)
	}
	for i := 0; i < len(all); i++ {
		rec := all[i]
		target := rec.Identity.Target
		m := s.meta.Targets[target]
		producer := s.opts.Producers[target]
		if m == nil || producer == "" {
			return nil, fmt.Errorf("sensor spool: target %s is not configured", target)
		}
		seq, ok := next[target]
		if !ok {
			seq = m.LastSeq
		}
		seq++
		next[target] = seq
		rec.Format = contract.FormatSensorRecord
		rec.Identity = contract.EvidenceIdentity{Installation: s.opts.Installation, Target: target, Producer: producer, Epoch: m.Epoch, Sequence: seq}
		if rec.Times.SealedAt.IsZero() || rec.Times.SealedAt.Before(rec.Times.ObservedAt) {
			rec.Times.SealedAt = now
			if now.Before(rec.Times.ObservedAt) {
				rec.Times.SealedAt = rec.Times.ObservedAt
			}
		}
		if err := rec.Validate(); err != nil {
			return nil, fmt.Errorf("sensor record %d (%s): %w", i, rec.Kind, err)
		}
		plain, err := json.Marshal(rec)
		if err != nil {
			return nil, err
		}
		if len(plain) > MaxRecordBytes {
			return nil, fmt.Errorf("sensor record %d (%s) is %d bytes", i, rec.Kind, len(plain))
		}
		data, err := seal.SealBytes(s.key, sealContext(target, m.Epoch, seq), plain)
		if err != nil {
			return nil, err
		}
		added += int64(len(data))
		out = append(out, sealed{target, seq, data})
		if i < len(recs) {
			ids[i] = rec.Identity
		}
		if i == len(recs)-1 && ch.Derive != nil {
			derived, dc, err := ch.Derive(ids)
			if err != nil {
				return nil, err
			}
			all = append(all, derived...)
			for k, v := range dc {
				cursors[k] = v
			}
		}
	}
	if len(recs) == 0 && ch.Derive != nil {
		derived, dc, err := ch.Derive(nil)
		if err != nil || len(derived) > 0 {
			return nil, errors.Join(err, errors.New("sensor spool: derived records need a batch to derive from"))
		}
		for k, v := range dc {
			cursors[k] = v
		}
	}
	pending := map[string][]byte{}
	for k, v := range ch.PendingAdd {
		data, err := seal.SealBytes(s.key, "sensor-spool/pending/"+k, v)
		if err != nil {
			return nil, err
		}
		pending[k] = data
		added += int64(len(data))
	}
	if s.opts.MaxBytes > 0 && s.meta.UsedBytes+added > s.opts.MaxBytes {
		return nil, ErrFull
	}
	err := s.db.Update(func(tx *bbolt.Tx) error {
		for _, r := range out {
			if err := tx.Bucket([]byte(recordsPrefix+r.target)).Put(seqKey(r.seq), r.data); err != nil {
				return err
			}
		}
		cb := tx.Bucket([]byte(bucketCursors))
		for k, v := range cursors {
			if err := cb.Put([]byte(k), v); err != nil {
				return err
			}
		}
		pb := tx.Bucket([]byte(bucketPending))
		for k, v := range pending {
			if err := pb.Put([]byte(k), v); err != nil {
				return err
			}
		}
		for _, k := range ch.PendingResolve {
			if v := pb.Get([]byte(k)); v != nil {
				added -= int64(len(v))
				if err := pb.Delete([]byte(k)); err != nil {
					return err
				}
			}
		}
		for t, seq := range next {
			s.meta.Targets[t].LastSeq = seq
		}
		s.meta.UsedBytes += added
		return s.putMeta(tx)
	})
	if err != nil {
		// Revert the in-memory sequence advance.
		raw := []byte(nil)
		s.db.View(func(tx *bbolt.Tx) error {
			raw = append(raw, tx.Bucket([]byte(bucketMeta)).Get([]byte("meta"))...)
			return nil
		})
		json.Unmarshal(raw, &s.meta)
		return nil, err
	}
	if len(out) > 0 {
		select {
		case s.wake <- struct{}{}:
		default:
		}
	}
	return ids, nil
}

// PendingEvents returns the pending (unattributed) events, decrypted, in
// key order.
func (s *Spool) PendingEvents(max int) (map[string][]byte, []string, error) {
	out := map[string][]byte{}
	var keys []string
	err := s.db.View(func(tx *bbolt.Tx) error {
		c := tx.Bucket([]byte(bucketPending)).Cursor()
		for k, v := c.First(); k != nil && len(keys) < max; k, v = c.Next() {
			plain, err := seal.OpenBytes(s.key, "sensor-spool/pending/"+string(k), v, MaxRecordBytes)
			if err != nil {
				return fmt.Errorf("pending event %s failed authentication: %w", k, err)
			}
			out[string(k)] = plain
			keys = append(keys, string(k))
		}
		return nil
	})
	return out, keys, err
}

// Cursor returns a stored source cursor.
func (s *Spool) Cursor(name string) []byte {
	var out []byte
	s.db.View(func(tx *bbolt.Tx) error {
		out = append(out, tx.Bucket([]byte(bucketCursors)).Get([]byte(name))...)
		return nil
	})
	return out
}

// Pending is one sealed record awaiting delivery.
type Pending struct {
	Target string
	Seq    uint64
	Record json.RawMessage
	Size   int
}

// PendingWindow returns up to n records of target awaiting delivery, in
// sequence order, decrypted and authenticated, bounded to maxBytes.
func (s *Spool) PendingWindow(target string, n, maxBytes int) ([]Pending, error) {
	s.mu.Lock()
	m := s.meta.Targets[target]
	s.mu.Unlock()
	if m == nil {
		return nil, fmt.Errorf("sensor spool: target %s is not configured", target)
	}
	var out []Pending
	total := 0
	err := s.db.View(func(tx *bbolt.Tx) error {
		c := tx.Bucket([]byte(recordsPrefix + target)).Cursor()
		for k, v := c.First(); k != nil && len(out) < n; k, v = c.Next() {
			seq := binary.BigEndian.Uint64(k)
			plain, err := seal.OpenBytes(s.key, sealContext(target, m.Epoch, seq), v, MaxRecordBytes)
			if err != nil {
				return fmt.Errorf("sensor spool record %d failed authentication: %w", seq, err)
			}
			if total+len(plain) > maxBytes && len(out) > 0 {
				break
			}
			total += len(plain)
			out = append(out, Pending{Target: target, Seq: seq, Record: plain, Size: len(v)})
		}
		return nil
	})
	return out, err
}

// MarkDelivered deletes records the platform acknowledged as durably
// committed (or as duplicates of a durable commit).
func (s *Spool) MarkDelivered(target string, seqs []uint64) error {
	return s.remove(target, seqs, false, "")
}

// MarkRejected moves records the platform permanently rejected out of the
// outbox, keeping a bounded copy of the reason for the operator. They are
// lost evidence; the caller reports them as a gap.
func (s *Spool) MarkRejected(target string, seqs []uint64, reason string) error {
	return s.remove(target, seqs, true, reason)
}

func (s *Spool) remove(target string, seqs []uint64, rejected bool, reason string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.db.Update(func(tx *bbolt.Tx) error {
		b := tx.Bucket([]byte(recordsPrefix + target))
		for _, seq := range seqs {
			v := b.Get(seqKey(seq))
			if v == nil {
				continue
			}
			s.meta.UsedBytes -= int64(len(v))
			if err := b.Delete(seqKey(seq)); err != nil {
				return err
			}
			if rejected {
				s.meta.Rejected++
				rb := tx.Bucket([]byte(bucketRejected))
				key := []byte(fmt.Sprintf("%s/%016x", target, seq))
				if err := rb.Put(key, []byte(reason)); err != nil {
					return err
				}
			} else {
				s.meta.Delivered++
			}
		}
		if s.meta.UsedBytes < 0 {
			s.meta.UsedBytes = 0
		}
		return s.putMeta(tx)
	})
}

// Stats summarizes the spool.
type Stats struct {
	UsedBytes int64          `json:"used_bytes"`
	MaxBytes  int64          `json:"max_bytes"`
	Pending   map[string]int `json:"pending_records"`
	Delivered uint64         `json:"delivered_records"`
	Rejected  uint64         `json:"rejected_records"`
}

// Stats returns the spool's accounting.
func (s *Spool) Stats() Stats {
	s.mu.Lock()
	st := Stats{UsedBytes: s.meta.UsedBytes, MaxBytes: s.opts.MaxBytes, Pending: map[string]int{}, Delivered: s.meta.Delivered, Rejected: s.meta.Rejected}
	targets := make([]string, 0, len(s.meta.Targets))
	for t := range s.meta.Targets {
		targets = append(targets, t)
	}
	s.mu.Unlock()
	s.db.View(func(tx *bbolt.Tx) error {
		for _, t := range targets {
			if b := tx.Bucket([]byte(recordsPrefix + t)); b != nil {
				st.Pending[t] = b.Stats().KeyN
			}
		}
		return nil
	})
	return st
}
