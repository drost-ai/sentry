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
	"sort"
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
	// bucketQuarantine holds sealed records (and pending events) moved out
	// of the outbox unread: sealed under a producer the node no longer
	// uses, or under a spool key it no longer has. They keep their sealed
	// bytes and decryption context (target, epoch, sequence, key ID) until
	// the quarantine policy purges them; they are never delivered.
	bucketQuarantine = "quarantine"
	// bucketNotices holds the losses the agent has not yet stated (Notice),
	// written in the transaction that quarantined the records and deleted
	// only in the one that seals their gap records (Changes.AckNotices).
	bucketNotices = "notices"
	recordsPrefix = "records/"
)

// Quarantine defaults: the bytes and age kept (the oldest beyond either
// are purged when the spool opens).
const (
	DefaultQuarantineMaxAge = 7 * 24 * time.Hour
	defaultQuarantineShare  = 4 // MaxBytes / 4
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
	// QuarantineMaxBytes and QuarantineMaxAge bound the quarantine
	// (defaults: MaxBytes/4, or 64 MiB without a quota; 7 days).
	QuarantineMaxBytes int64
	QuarantineMaxAge   time.Duration
	Clock              func() time.Time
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
	// KeyID is the spool key everything in the spool is sealed with
	// (empty in spools written before it was recorded).
	KeyID            string `json:"key_id,omitempty"`
	Quarantined      uint64 `json:"quarantined,omitempty"`
	QuarantinedBytes int64  `json:"quarantined_bytes,omitempty"`
	Purged           uint64 `json:"purged,omitempty"`
}

// quarantined is a sealed record or pending event moved out of the
// outbox, with what it takes to open it (its context and key ID).
type quarantined struct {
	Reason   string    `json:"reason"`
	At       time.Time `json:"at"`
	Target   string    `json:"target,omitempty"`
	Producer string    `json:"producer,omitempty"`
	Epoch    string    `json:"epoch,omitempty"`
	Seq      uint64    `json:"sequence,omitempty"`
	Context  string    `json:"context"`
	KeyID    string    `json:"key_id,omitempty"`
	Sealed   []byte    `json:"sealed"`
}

// Notice is a loss the spool recorded that the agent has not yet stated:
// records it quarantined, counted per plane ("" when it could not read
// them). Target "" is unattributed source events, whose target is
// unknown. A notice is replayed at every Open until the agent commits
// its gap records with Changes.AckNotices.
type Notice struct {
	Key      string           `json:"key"`
	Target   string           `json:"target"`
	Producer string           `json:"producer,omitempty"`
	Epoch    string           `json:"epoch,omitempty"`
	ByPlane  map[string]int64 `json:"by_plane"`
	Reason   string           `json:"reason"`
	At       time.Time        `json:"at"`
}

// Total is the number of records the notice counts.
func (n Notice) Total() int64 {
	var t int64
	for _, c := range n.ByPlane {
		t += c
	}
	return t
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
	// notices: the losses not yet stated (Notices, Settled).
	notices []Notice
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
	s := &Spool{db: db, key: key, opts: opts, wake: make(chan struct{}, 1), clock: opts.Clock}
	err = db.Update(s.load)
	if err != nil {
		db.Close()
		return nil, err
	}
	return s, nil
}

// load sets up the spool's buckets and state in Open's transaction: it
// reads the meta, quarantines what the node can no longer deliver,
// purges the quarantine and reads the notices.
func (s *Spool) load(tx *bbolt.Tx) error {
	for _, b := range []string{bucketMeta, bucketCursors, bucketRejected, bucketPending, bucketQuarantine, bucketNotices, bucketUsage} {
		if _, err := tx.CreateBucketIfNotExists([]byte(b)); err != nil {
			return err
		}
	}
	legacy := true
	if raw := tx.Bucket([]byte(bucketMeta)).Get([]byte("meta")); raw != nil {
		var err error
		legacy, err = decodeSpoolMeta(raw, &s.meta)
		if err != nil {
			return fmt.Errorf("sensor spool meta: %w", err)
		}
	}
	if err := s.migrateCursors(tx, legacy); err != nil {
		return err
	}
	if s.meta.Targets == nil {
		s.meta.Targets = map[string]*targetMeta{}
	}
	for t, m := range s.meta.Targets {
		if m == nil {
			delete(s.meta.Targets, t)
		}
	}
	now := s.clock().UTC()
	// A spool sealed with another key (the node's key Secret was
	// replaced while its state was kept) cannot be read: everything it
	// holds is quarantined unread and stated as a loss of known count,
	// planes unknown, instead of failing the agent. A spool written
	// before the key was recorded is tried on its first sealed record.
	if (s.meta.KeyID != "" && s.meta.KeyID != s.key.ID()) || (s.meta.KeyID == "" && !s.opensWithKey(tx)) {
		if err := s.quarantineUnreadable(tx, now); err != nil {
			return err
		}
	}
	s.meta.KeyID = s.key.ID()
	for target, producer := range s.opts.Producers {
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
		// credential: they are quarantined with their sealed bytes and
		// context, a notice of their loss is recorded in the same
		// transaction for the agent to state, and the new producer
		// starts its own epoch. A spool written before the producer was
		// recorded is judged by its oldest pending record.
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
		reason := "sealed under producer " + old + ", which this node no longer uses (planes changed or reinstalled)"
		if err := s.quarantineTarget(tx, b, target, old, m, true, reason, now); err != nil {
			return err
		}
		s.meta.Targets[target] = &targetMeta{Epoch: contract.NewEpoch(), Producer: producer}
	}
	if err := s.purgeQuarantine(tx, now); err != nil {
		return err
	}
	if err := s.loadNotices(tx); err != nil {
		return err
	}
	data, err := json.Marshal([]any{spoolStateFormat, s.meta})
	if err != nil {
		return err
	}
	if err := tx.Bucket([]byte(bucketMeta)).Put([]byte("meta"), data); err != nil {
		return err
	}
	return s.rebuildUsage(tx)
}

// quarantineTarget moves every record of a target's outbox into the
// quarantine and records the notice of their loss. With read, the
// records are opened to count them per plane; without (another key),
// they are counted unread.
func (s *Spool) quarantineTarget(tx *bbolt.Tx, b *bbolt.Bucket, target, producer string, m *targetMeta, read bool, reason string, now time.Time) error {
	notice := Notice{Target: target, Producer: producer, Epoch: m.Epoch, ByPlane: map[string]int64{}, Reason: reason, At: now}
	qb := tx.Bucket([]byte(bucketQuarantine))
	var keys [][]byte
	err := b.ForEach(func(k, v []byte) error {
		seq := binary.BigEndian.Uint64(k)
		ctx := sealContext(target, m.Epoch, seq)
		plane := ""
		if read {
			plain, err := seal.OpenBytes(s.key, ctx, v, MaxRecordBytes)
			if err != nil {
				return fmt.Errorf("sensor spool record %d failed authentication: %w", seq, err)
			}
			var rec contract.SensorRecord
			json.Unmarshal(plain, &rec)
			plane = rec.Plane()
		}
		notice.ByPlane[plane]++
		q, err := json.Marshal(quarantined{Reason: reason, At: now, Target: target, Producer: producer, Epoch: m.Epoch, Seq: seq, Context: ctx, KeyID: s.meta.KeyID, Sealed: v})
		if err != nil {
			return err
		}
		if err := qb.Put([]byte(fmt.Sprintf("%s/%s/%016x", target, m.Epoch, seq)), q); err != nil {
			return err
		}
		s.meta.UsedBytes -= int64(len(v))
		s.meta.Quarantined++
		s.meta.QuarantinedBytes += int64(len(q))
		keys = append(keys, append([]byte(nil), k...))
		return nil
	})
	if err != nil {
		return err
	}
	for _, k := range keys {
		if err := b.Delete(k); err != nil {
			return err
		}
	}
	if s.meta.UsedBytes < 0 {
		s.meta.UsedBytes = 0
	}
	if len(keys) == 0 {
		return nil
	}
	return putNotice(tx, notice)
}

// quarantineUnreadable quarantines everything sealed with the spool's
// previous key: every target's outbox (its epoch restarts) and the
// pending events, whose targets are unknown.
func (s *Spool) quarantineUnreadable(tx *bbolt.Tx, now time.Time) error {
	reason := "sealed with a spool key this node no longer has (its key was replaced)"
	if s.meta.KeyID != "" {
		reason = "sealed with spool key " + s.meta.KeyID + ", which this node no longer has (its key was replaced)"
	}
	for target, m := range s.meta.Targets {
		b := tx.Bucket([]byte(recordsPrefix + target))
		if b == nil {
			continue
		}
		if err := s.quarantineTarget(tx, b, target, m.Producer, m, false, reason, now); err != nil {
			return err
		}
		s.meta.Targets[target] = &targetMeta{Epoch: contract.NewEpoch(), Producer: m.Producer}
	}
	pb, qb := tx.Bucket([]byte(bucketPending)), tx.Bucket([]byte(bucketQuarantine))
	var keys [][]byte
	if err := pb.ForEach(func(k, v []byte) error {
		q, err := json.Marshal(quarantined{Reason: reason, At: now, Context: "sensor-spool/pending/" + string(k), KeyID: s.meta.KeyID, Sealed: v})
		if err != nil {
			return err
		}
		if err := qb.Put([]byte("pending/"+string(k)), q); err != nil {
			return err
		}
		s.meta.UsedBytes -= int64(len(v))
		s.meta.Quarantined++
		s.meta.QuarantinedBytes += int64(len(q))
		keys = append(keys, append([]byte(nil), k...))
		return nil
	}); err != nil {
		return err
	}
	for _, k := range keys {
		if err := pb.Delete(k); err != nil {
			return err
		}
	}
	if s.meta.UsedBytes < 0 {
		s.meta.UsedBytes = 0
	}
	if len(keys) == 0 {
		return nil
	}
	return putNotice(tx, Notice{Target: "", ByPlane: map[string]int64{"": int64(len(keys))}, Reason: "source events awaiting attribution " + reason, At: now})
}

// opensWithKey reports whether the spool's first sealed record (or, with
// none, its first pending event) opens with the spool key; an empty spool
// does.
func (s *Spool) opensWithKey(tx *bbolt.Tx) bool {
	for target, m := range s.meta.Targets {
		if b := tx.Bucket([]byte(recordsPrefix + target)); b != nil {
			if k, v := b.Cursor().First(); k != nil {
				_, err := seal.OpenBytes(s.key, sealContext(target, m.Epoch, binary.BigEndian.Uint64(k)), v, MaxRecordBytes)
				return err == nil
			}
		}
	}
	if k, v := tx.Bucket([]byte(bucketPending)).Cursor().First(); k != nil {
		_, err := seal.OpenBytes(s.key, "sensor-spool/pending/"+string(k), v, MaxRecordBytes)
		return err == nil
	}
	return true
}

func putNotice(tx *bbolt.Tx, n Notice) error {
	n.Key = fmt.Sprintf("%s/%s/%s/%016x", n.Target, n.Producer, n.Epoch, n.At.UnixNano())
	raw, err := json.Marshal(n)
	if err != nil {
		return err
	}
	return tx.Bucket([]byte(bucketNotices)).Put([]byte(n.Key), raw)
}

func (s *Spool) loadNotices(tx *bbolt.Tx) error {
	s.notices = nil
	return tx.Bucket([]byte(bucketNotices)).ForEach(func(_, v []byte) error {
		var n Notice
		if err := json.Unmarshal(v, &n); err != nil {
			return err
		}
		s.notices = append(s.notices, n)
		return nil
	})
}

// purgeQuarantine deletes quarantined entries older than the policy's age
// and, oldest first, those beyond its bytes.
func (s *Spool) purgeQuarantine(tx *bbolt.Tx, now time.Time) error {
	maxAge, maxBytes := s.opts.QuarantineMaxAge, s.opts.QuarantineMaxBytes
	if maxAge <= 0 {
		maxAge = DefaultQuarantineMaxAge
	}
	if maxBytes <= 0 {
		maxBytes = s.opts.MaxBytes / defaultQuarantineShare
		if maxBytes <= 0 {
			maxBytes = 64 << 20
		}
	}
	type entry struct {
		key  []byte
		at   time.Time
		size int64
	}
	var all []entry
	var total int64
	qb := tx.Bucket([]byte(bucketQuarantine))
	if err := qb.ForEach(func(k, v []byte) error {
		var q struct {
			At time.Time `json:"at"`
		}
		json.Unmarshal(v, &q)
		all = append(all, entry{append([]byte(nil), k...), q.At, int64(len(v))})
		total += int64(len(v))
		return nil
	}); err != nil {
		return err
	}
	sort.Slice(all, func(i, j int) bool { return all[i].at.Before(all[j].at) })
	for _, e := range all {
		if now.Sub(e.at) <= maxAge && total <= maxBytes {
			break
		}
		if err := qb.Delete(e.key); err != nil {
			return err
		}
		total -= e.size
		s.meta.Purged++
	}
	s.meta.QuarantinedBytes = total
	return nil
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

// Settled returns, per target, the records quarantined under a previous
// producer whose loss the agent has not yet stated (from the notices).
func (s *Spool) Settled() map[string]Settled {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := map[string]Settled{}
	for _, n := range s.notices {
		st, ok := out[n.Target]
		if !ok {
			st = Settled{ByPlane: map[string]int64{}}
		}
		st.Producer = n.Producer
		for p, c := range n.ByPlane {
			st.ByPlane[p] += c
		}
		out[n.Target] = st
	}
	return out
}

// Notices returns the losses the agent has not yet stated.
func (s *Spool) Notices() []Notice {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]Notice(nil), s.notices...)
}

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

func (s *Spool) putMeta(tx *bbolt.Tx) error {
	raw, err := json.Marshal([]any{spoolStateFormat, s.meta})
	if err != nil {
		return err
	}
	return s.putValue(tx, bucketMeta, []byte("meta"), raw)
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
	// AckNotices are notices (Notice.Key) whose gap records this commit
	// seals: they are deleted in the same transaction.
	AckNotices []string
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
	err := s.db.Update(func(tx *bbolt.Tx) error {
		before, _ := logicalUsage(tx)
		for _, r := range out {
			if err := s.putValue(tx, recordsPrefix+r.target, seqKey(r.seq), r.data); err != nil {
				return err
			}
		}
		for k, v := range cursors {
			if len(v) > MaxCursorBytes {
				return errors.New("sensor checkpoint exceeds its size bound")
			}
			encrypted, err := seal.SealBytes(s.key, s.cursorContext(k), v)
			if err != nil {
				return err
			}
			if err := s.putValue(tx, bucketCursors, []byte(k), encrypted); err != nil {
				return err
			}
		}
		pb := tx.Bucket([]byte(bucketPending))
		for k, v := range pending {
			if old := pb.Get([]byte(k)); old != nil {
				added -= int64(len(old))
			}
			if err := s.putValue(tx, bucketPending, []byte(k), v); err != nil {
				return err
			}
		}
		for _, k := range ch.PendingResolve {
			if v := pb.Get([]byte(k)); v != nil {
				added -= int64(len(v))
				if err := s.deleteValue(tx, bucketPending, []byte(k)); err != nil {
					return err
				}
			}
		}
		for _, k := range ch.AckNotices {
			if err := s.deleteValue(tx, bucketNotices, []byte(k)); err != nil {
				return err
			}
		}
		for t, seq := range next {
			s.meta.Targets[t].LastSeq = seq
		}
		s.meta.UsedBytes += added
		if err := s.putMeta(tx); err != nil {
			return err
		}
		after, _ := logicalUsage(tx)
		if s.opts.MaxBytes > 0 && after > s.opts.MaxBytes && after > before {
			return ErrFull
		}
		return nil
	})
	if err != nil {
		// Revert the in-memory sequence advance.
		raw := []byte(nil)
		s.db.View(func(tx *bbolt.Tx) error {
			raw = append(raw, tx.Bucket([]byte(bucketMeta)).Get([]byte("meta"))...)
			return nil
		})
		decodeSpoolMeta(raw, &s.meta)
		return nil, err
	}
	if len(ch.AckNotices) > 0 {
		acked := map[string]bool{}
		for _, k := range ch.AckNotices {
			acked[k] = true
		}
		kept := s.notices[:0]
		for _, n := range s.notices {
			if !acked[n.Key] {
				kept = append(kept, n)
			}
		}
		s.notices = kept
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
func (s *Spool) Cursor(name string) []byte { value, _ := s.ReadCursor(name); return value }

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
	if len(reason) > 512 {
		reason = reason[:512]
	}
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
			if err := s.deleteValue(tx, recordsPrefix+target, seqKey(seq)); err != nil {
				return err
			}
			if rejected {
				s.meta.Rejected++
				key := rejectedKey(target, s.meta.Targets[target].Epoch, seq)
				if err := s.putValue(tx, bucketRejected, key, []byte(reason)); err != nil {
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

// Epoch-bound rejection metadata distinguishes a current refusal from an
// older target binding that reused a sequence. Legacy unscoped keys remain.
func rejectedKey(target, epoch string, seq uint64) []byte {
	return []byte(fmt.Sprintf("%s/%s/%016x", target, epoch, seq))
}

// Stats summarizes the spool.
type Stats struct {
	PayloadBytes     int64            `json:"payload_bytes"`
	FileBytes        int64            `json:"file_bytes"`
	ClassBytes       map[string]int64 `json:"class_bytes"`
	OverQuota        bool             `json:"over_quota"`
	UsedBytes        int64            `json:"used_bytes"`
	MaxBytes         int64            `json:"max_bytes"`
	Pending          map[string]int   `json:"pending_records"`
	Delivered        uint64           `json:"delivered_records"`
	Rejected         uint64           `json:"rejected_records"`
	Quarantined      uint64           `json:"quarantined_records"`
	QuarantinedBytes int64            `json:"quarantined_bytes"`
	Purged           uint64           `json:"purged_records"`
	Notices          int              `json:"unstated_notices"`
}

// Stats returns the spool's accounting.
func (s *Spool) Stats() Stats {
	s.mu.Lock()
	st := Stats{PayloadBytes: s.meta.UsedBytes, MaxBytes: s.opts.MaxBytes, Pending: map[string]int{}, Delivered: s.meta.Delivered, Rejected: s.meta.Rejected,
		Quarantined: s.meta.Quarantined, QuarantinedBytes: s.meta.QuarantinedBytes, Purged: s.meta.Purged, Notices: len(s.notices)}
	targets := make([]string, 0, len(s.meta.Targets))
	for t := range s.meta.Targets {
		targets = append(targets, t)
	}
	s.mu.Unlock()
	s.db.View(func(tx *bbolt.Tx) error {
		st.UsedBytes, st.ClassBytes = logicalUsage(tx)
		st.OverQuota = st.MaxBytes > 0 && st.UsedBytes > st.MaxBytes
		for _, t := range targets {
			if b := tx.Bucket([]byte(recordsPrefix + t)); b != nil {
				st.Pending[t] = b.Stats().KeyN
			}
		}
		return nil
	})
	if info, err := os.Stat(s.db.Path()); err == nil {
		st.FileBytes = info.Size()
	}
	return st
}
