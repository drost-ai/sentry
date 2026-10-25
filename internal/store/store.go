// Package store is the platform's single-owner local catalog and encrypted
// evidence store. It is backed by one bbolt database file plus a directory of
// sealed blob files, both owned by exactly one sentry-platform process (bbolt
// holds an exclusive file lock).
//
// Durability meaning (local profile):
//
//   - A blob is staged only after its sealed file is fsync'd, renamed into
//     place and its directory fsync'd. Staged blobs are invisible to readers.
//   - A record is local_durable when the bbolt transaction that publishes it
//     commits. bbolt fsyncs on commit (fdatasync on Linux; File.Sync, i.e.
//     F_FULLFSYNC, on macOS). The same transaction appends the journal event,
//     so the live stream never shows uncommitted state.
//   - Nothing survives loss of the host or its disk. There is no replication
//     and no remote archive; archive state is always local_only.
//
// The Tx type gives other platform packages (auth, detect, action)
// transactional access to named buckets so each state change and its journal
// event commit atomically. The bucket/JSON interface is the migration seam to
// a later PostgreSQL catalog.
package store

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"go.etcd.io/bbolt"

	"github.com/drost-ai/sentry/internal/contract"
	"github.com/drost-ai/sentry/internal/seal"
)

// Bucket names owned by this package. Other packages use their own names
// through Tx.
const (
	bucketMeta         = "meta"
	bucketJournal      = "journal"
	bucketCheckpoints  = "checkpoints"
	bucketAudit        = "audit"
	bucketRecords      = "records"
	bucketObservations = "observations"
	bucketObsTime      = "obs_by_time"
	bucketStaged       = "staged_blobs"
	bucketBlobs        = "blobs"
	bucketEpochs       = "producer_epochs"
)

// SchemaVersion of the catalog layout. Open refuses unknown versions.
const SchemaVersion = 1

// Options configure Open.
type Options struct {
	Dir              string
	KeyFile          string
	Installation     string
	Clock            func() time.Time
	JournalRetention uint64 // 0 keeps every event
	Faults           *Faults
}

// Faults are test-only hooks at durability boundaries. A hook returning an
// error aborts the operation at that point; a hook may also terminate the
// process to simulate a crash.
type Faults struct {
	AfterBlobSync      func() error
	AfterBlobRename    func() error
	BeforeRecordCommit func() error
	AfterRecordCommit  func()
}

// RecoveryReport describes what Open repaired.
type RecoveryReport struct {
	RemovedTempFiles   int    `json:"removed_temp_files"`
	RemovedOrphanBlobs int    `json:"removed_orphan_blobs"`
	PendingStaged      int    `json:"pending_staged_blobs"`
	Records            int    `json:"records"`
	JournalHead        uint64 `json:"journal_head"`
	JournalFloor       uint64 `json:"journal_floor"`
}

// Store is the open catalog.
type Store struct {
	db        *bbolt.DB
	dir       string
	key       *seal.Key
	mac       []byte
	inst      string
	clock     func() time.Time
	retention uint64
	faults    *Faults
	recovery  RecoveryReport

	notifyMu sync.Mutex
	notifyCh chan struct{}

	nested atomic.Pointer[func(stack string)]
	txMu   sync.Mutex
	inTx   map[uint64]int
}

// ErrLocked is returned when another process owns the catalog.
var ErrLocked = errors.New("catalog is locked by another process (single-owner store)")

// Open opens or initializes the store in opts.Dir.
func Open(opts Options) (*Store, error) {
	if !contract.ValidName(opts.Installation) {
		return nil, errors.New("store: invalid installation name")
	}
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
	for _, sub := range []string{"blobs", filepath.Join("blobs", "staging")} {
		if err := os.MkdirAll(filepath.Join(opts.Dir, sub), 0o700); err != nil {
			return nil, err
		}
	}
	db, err := bbolt.Open(filepath.Join(opts.Dir, "catalog.db"), 0o600, &bbolt.Options{Timeout: time.Second})
	if err != nil {
		if errors.Is(err, bbolt.ErrTimeout) {
			return nil, ErrLocked
		}
		return nil, err
	}
	clock := opts.Clock
	if clock == nil {
		clock = func() time.Time { return time.Now().UTC() }
	}
	s := &Store{
		db: db, dir: opts.Dir, key: key, mac: key.Subkey(seal.PurposeMAC), inst: opts.Installation,
		clock: clock, retention: opts.JournalRetention, faults: opts.Faults, notifyCh: make(chan struct{}),
	}
	if err := s.initMeta(); err != nil {
		db.Close()
		return nil, err
	}
	if err := s.recover(); err != nil {
		db.Close()
		return nil, err
	}
	return s, nil
}

func (s *Store) initMeta() error {
	return s.db.Update(func(tx *bbolt.Tx) error {
		b, err := tx.CreateBucketIfNotExists([]byte(bucketMeta))
		if err != nil {
			return err
		}
		if v := b.Get([]byte("installation")); v != nil {
			if string(v) != s.inst {
				return fmt.Errorf("store belongs to installation %q, not %q", v, s.inst)
			}
		} else if err := b.Put([]byte("installation"), []byte(s.inst)); err != nil {
			return err
		}
		if v := b.Get([]byte("key_id")); v != nil {
			if string(v) != s.key.ID() {
				return fmt.Errorf("store was created with key %s; the configured key is %s", v, s.key.ID())
			}
		} else if err := b.Put([]byte("key_id"), []byte(s.key.ID())); err != nil {
			return err
		}
		if v := b.Get([]byte("schema_version")); v != nil {
			if string(v) != fmt.Sprint(SchemaVersion) {
				return fmt.Errorf("unsupported catalog schema version %s", v)
			}
		} else if err := b.Put([]byte("schema_version"), []byte(fmt.Sprint(SchemaVersion))); err != nil {
			return err
		}
		return nil
	})
}

// recover removes incomplete staging files and blob files that no catalog
// entry references (crash between rename and the staging transaction; such
// blobs were never acknowledged to the producer).
func (s *Store) recover() error {
	staging := filepath.Join(s.dir, "blobs", "staging")
	entries, err := os.ReadDir(staging)
	if err != nil {
		return err
	}
	for _, e := range entries {
		if err := os.Remove(filepath.Join(staging, e.Name())); err != nil {
			return err
		}
		s.recovery.RemovedTempFiles++
	}
	known := map[string]bool{}
	err = s.db.View(func(tx *bbolt.Tx) error {
		if b := tx.Bucket([]byte(bucketBlobs)); b != nil {
			if err := b.ForEach(func(k, _ []byte) error { known[string(k)] = true; return nil }); err != nil {
				return err
			}
		}
		if b := tx.Bucket([]byte(bucketStaged)); b != nil {
			s.recovery.PendingStaged = b.Stats().KeyN
		}
		if b := tx.Bucket([]byte(bucketRecords)); b != nil {
			s.recovery.Records = b.Stats().KeyN
		}
		s.recovery.JournalHead = headOf(tx)
		s.recovery.JournalFloor = floorOf(tx)
		return nil
	})
	if err != nil {
		return err
	}
	shards, err := os.ReadDir(filepath.Join(s.dir, "blobs"))
	if err != nil {
		return err
	}
	for _, shard := range shards {
		if !shard.IsDir() || shard.Name() == "staging" {
			continue
		}
		files, err := os.ReadDir(filepath.Join(s.dir, "blobs", shard.Name()))
		if err != nil {
			return err
		}
		for _, f := range files {
			id := strings.TrimSuffix(f.Name(), ".ssb")
			if !known[id] {
				if err := os.Remove(filepath.Join(s.dir, "blobs", shard.Name(), f.Name())); err != nil {
					return err
				}
				s.recovery.RemovedOrphanBlobs++
			}
		}
	}
	return nil
}

// Close releases the catalog lock.
func (s *Store) Close() error { return s.db.Close() }

// Recovery returns what Open repaired.
func (s *Store) Recovery() RecoveryReport { return s.recovery }

// Installation returns the installation name.
func (s *Store) Installation() string { return s.inst }

// Key returns the platform master key (for derived subkeys).
func (s *Store) Key() *seal.Key { return s.key }

// Now returns the store clock.
func (s *Store) Now() time.Time { return s.clock() }

// Dir returns the state directory.
func (s *Store) Dir() string { return s.dir }

// MAC returns a keyed digest used for catalog comparisons that must not
// expose plaintext digests (for example duplicate detection).
func (s *Store) MAC(parts ...[]byte) string {
	m := hmac.New(sha256.New, s.mac)
	for _, p := range parts {
		var n [8]byte
		binary.BigEndian.PutUint64(n[:], uint64(len(p)))
		m.Write(n[:])
		m.Write(p)
	}
	return hex.EncodeToString(m.Sum(nil))
}

// Tx is a catalog transaction.
type Tx struct {
	tx       *bbolt.Tx
	s        *Store
	appended bool
	onCommit []func()
}

// OnCommit registers f to run after the read-write transaction commits
// (never if it rolls back). Use it to wake waiters about committed state.
func (t *Tx) OnCommit(f func()) { t.onCommit = append(t.onCommit, f) }

// Update runs fn in a read-write transaction. Journal waiters are notified
// and OnCommit callbacks run after a successful commit.
//
// Code running inside fn must use its Tx and never open another
// transaction: a nested Update deadlocks, and a nested View can wait behind
// a writer that is itself waiting for the outer read to finish (bbolt
// remaps the file under an exclusive lock when it grows).
func (s *Store) Update(fn func(*Tx) error) error {
	defer s.enterTx()()
	var appended bool
	var commit []func()
	err := s.db.Update(func(btx *bbolt.Tx) error {
		t := &Tx{tx: btx, s: s}
		if err := fn(t); err != nil {
			return err
		}
		appended, commit = t.appended, t.onCommit
		return nil
	})
	if err == nil {
		if appended {
			s.notify()
		}
		for _, f := range commit {
			f()
		}
	}
	return err
}

// View runs fn in a read-only transaction. The nesting rule of Update
// applies.
func (s *Store) View(fn func(*Tx) error) error {
	defer s.enterTx()()
	return s.db.View(func(btx *bbolt.Tx) error { return fn(&Tx{tx: btx, s: s}) })
}

// DetectNestedTx installs fn to be called with the goroutine's stack when a
// transaction is opened on a goroutine that already holds one. Tests use it
// to prove no code path nests transactions; it costs a stack read per
// transaction, so production leaves it unset.
func (s *Store) DetectNestedTx(fn func(stack string)) { s.nested.Store(&fn) }

func (s *Store) enterTx() func() {
	hook := s.nested.Load()
	if hook == nil {
		return func() {}
	}
	var buf [64]byte
	n := runtime.Stack(buf[:], false)
	id, _ := strconv.ParseUint(strings.Fields(strings.TrimPrefix(string(buf[:n]), "goroutine "))[0], 10, 64)
	s.txMu.Lock()
	if s.inTx == nil {
		s.inTx = map[uint64]int{}
	}
	depth := s.inTx[id]
	s.inTx[id] = depth + 1
	s.txMu.Unlock()
	if depth > 0 {
		stack := make([]byte, 16<<10)
		(*hook)(string(stack[:runtime.Stack(stack, false)]))
	}
	return func() {
		s.txMu.Lock()
		if s.inTx[id]--; s.inTx[id] == 0 {
			delete(s.inTx, id)
		}
		s.txMu.Unlock()
	}
}

// Store returns the owning store.
func (t *Tx) Store() *Store { return t.s }

// Writable reports whether t can modify state.
func (t *Tx) Writable() bool { return t.tx.Writable() }

func (t *Tx) bucket(name string, create bool) (*bbolt.Bucket, error) {
	if b := t.tx.Bucket([]byte(name)); b != nil {
		return b, nil
	}
	if !create {
		return nil, nil
	}
	return t.tx.CreateBucketIfNotExists([]byte(name))
}

// Get decodes the JSON value at bucket/key into out.
func (t *Tx) Get(bucket, key string, out any) (bool, error) {
	raw := t.GetRaw(bucket, key)
	if raw == nil {
		return false, nil
	}
	return true, json.Unmarshal(raw, out)
}

// GetRaw returns the raw value (valid only during the transaction).
func (t *Tx) GetRaw(bucket, key string) []byte {
	b, _ := t.bucket(bucket, false)
	if b == nil {
		return nil
	}
	return b.Get([]byte(key))
}

// Put stores v as JSON.
func (t *Tx) Put(bucket, key string, v any) error {
	data, err := json.Marshal(v)
	if err != nil {
		return err
	}
	return t.PutRaw(bucket, key, data)
}

// PutRaw stores raw bytes.
func (t *Tx) PutRaw(bucket, key string, data []byte) error {
	b, err := t.bucket(bucket, true)
	if err != nil {
		return err
	}
	return b.Put([]byte(key), data)
}

// Delete removes bucket/key.
func (t *Tx) Delete(bucket, key string) error {
	b, err := t.bucket(bucket, false)
	if err != nil || b == nil {
		return err
	}
	return b.Delete([]byte(key))
}

// ErrStop ends a ForEach scan early without error.
var ErrStop = errors.New("stop iteration")

// ForEach scans keys with prefix in ascending order, starting after the key
// `after` when non-empty.
func (t *Tx) ForEach(bucket, prefix, after string, fn func(key string, raw []byte) error) error {
	b, _ := t.bucket(bucket, false)
	if b == nil {
		return nil
	}
	c := b.Cursor()
	var k, v []byte
	if after != "" {
		k, v = c.Seek([]byte(after))
		if k != nil && string(k) == after {
			k, v = c.Next()
		}
	} else {
		k, v = c.Seek([]byte(prefix))
	}
	for ; k != nil && bytes.HasPrefix(k, []byte(prefix)); k, v = c.Next() {
		if err := fn(string(k), v); err != nil {
			if errors.Is(err, ErrStop) {
				return nil
			}
			return err
		}
	}
	return nil
}

// ForEachReverse scans keys with prefix in descending order.
func (t *Tx) ForEachReverse(bucket, prefix string, fn func(key string, raw []byte) error) error {
	b, _ := t.bucket(bucket, false)
	if b == nil {
		return nil
	}
	c := b.Cursor()
	upper := append([]byte(prefix), 0xff)
	k, v := c.Seek(upper)
	if k == nil {
		k, v = c.Last()
	} else {
		k, v = c.Prev()
	}
	for ; k != nil && bytes.HasPrefix(k, []byte(prefix)); k, v = c.Prev() {
		if err := fn(string(k), v); err != nil {
			if errors.Is(err, ErrStop) {
				return nil
			}
			return err
		}
	}
	return nil
}

// NextSequence returns the next value of a per-bucket counter.
func (t *Tx) NextSequence(bucket string) (uint64, error) {
	b, err := t.bucket(bucket, true)
	if err != nil {
		return 0, err
	}
	return b.NextSequence()
}

// Checkpoint returns a named consumer checkpoint.
func (t *Tx) Checkpoint(name string) uint64 {
	raw := t.GetRaw(bucketCheckpoints, name)
	if len(raw) != 8 {
		return 0
	}
	return binary.BigEndian.Uint64(raw)
}

// SetCheckpoint records a consumer checkpoint in the same transaction as the
// consumer's durable consequences.
func (t *Tx) SetCheckpoint(name string, seq uint64) error {
	var b [8]byte
	binary.BigEndian.PutUint64(b[:], seq)
	return t.PutRaw(bucketCheckpoints, name, b[:])
}

// Audit appends an audit entry.
func (t *Tx) Audit(entry contract.AuditEntry) error {
	_, err := t.AuditSeq(entry)
	return err
}

// AuditSeq appends an audit entry and returns its sequence.
func (t *Tx) AuditSeq(entry contract.AuditEntry) (uint64, error) {
	seq, err := t.NextSequence(bucketAudit)
	if err != nil {
		return 0, err
	}
	entry.Sequence = seq
	entry.RecordedAt = t.s.clock()
	return seq, t.Put(bucketAudit, seqKey(seq), entry)
}

// SealValue seals a small sensitive value with a fresh data key.
func (t *Tx) SealValue(context string, plaintext []byte) ([]byte, error) {
	return seal.SealBytes(t.s.key, "platform/value/"+context, plaintext)
}

// IsSealedValue reports whether b has the sealed-value header, without
// authenticating it (see seal.HasHeader).
func IsSealedValue(b []byte) bool { return seal.HasHeader(b) }

// OpenValue opens a value sealed by SealValue.
func (t *Tx) OpenValue(context string, sealed []byte, max int64) ([]byte, error) {
	return seal.OpenBytes(t.s.key, "platform/value/"+context, sealed, max)
}

func seqKey(seq uint64) string {
	var b [8]byte
	binary.BigEndian.PutUint64(b[:], seq)
	return string(b[:])
}

// SeqKey encodes a sequence as an order-preserving key.
func SeqKey(seq uint64) string { return seqKey(seq) }

// TimeKey encodes t as an order-preserving 16-hex-digit key component.
func TimeKey(t time.Time) string { return fmt.Sprintf("%016x", uint64(t.UnixNano())) }
