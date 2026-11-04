// Package catalog defines the transactional key-value contract the platform
// catalog is built on (docs/e03-custody-contract.md section 5). A backend
// stores byte-ordered keys in named buckets and per-bucket counters, and
// runs read-only snapshot transactions and serializable read-write
// transactions. internal/store builds the platform's operations (journal,
// checkpoints, records, actions) on top of it, so every backend runs the
// same platform code. Implementations: boltcat (bbolt, local profile) and
// pgcat (PostgreSQL). catalogtest is the conformance suite every backend
// passes.
package catalog

import (
	"context"
	"errors"
)

// Backend is a transactional catalog.
type Backend interface {
	// Update runs fn in a read-write transaction and commits it when fn
	// returns nil. A backend may run fn more than once (after a
	// serialization failure); fn must not have effects outside its
	// transaction. Update returns fn's error, or the commit error.
	Update(ctx context.Context, fn func(Tx) error) error
	// View runs fn in a read-only transaction over one committed snapshot.
	View(ctx context.Context, fn func(Tx) error) error
	// Describe reports what the backend is, without secrets.
	Describe() Description
	Close() error
}

// Size is a catalog's footprint: Bytes on disk and the part holding live
// data (InUse). A bbolt file never shrinks; its freed pages are reused, so
// InUse is what grows with retained evidence.
type Size struct {
	Bytes int64 `json:"bytes"`
	InUse int64 `json:"in_use_bytes"`
}

// Sizer is implemented by backends that can report their Size.
type Sizer interface {
	Size(ctx context.Context) (Size, error)
}

// Description identifies a backend for health, logs and reports.
type Description struct {
	Kind      string `json:"kind"`      // bbolt | postgresql
	Version   string `json:"version"`   // library or server version
	Isolation string `json:"isolation"` // read-write isolation
	Location  string `json:"location"`  // path or host/database/schema, never credentials
	// Durability says what a successful commit guarantees.
	Durability string `json:"durability"`
	// WriterLanes is 1 normally, 3 only for the explicit PostgreSQL experiment.
	WriterLanes int `json:"writer_lanes,omitempty"`
}

// Tx is one transaction. Keys and values passed in are not retained after
// the call returns unless documented; returned values are owned by the
// caller.
type Tx interface {
	// Get returns the value of key in bucket, or nil if absent.
	Get(bucket string, key []byte) ([]byte, error)
	// GetForShare returns the same snapshot value and pins an existing row
	// against update/delete until this write transaction ends. It is used
	// for commit-time fencing. An absent key is not locked. Read-only
	// transactions return ErrReadOnly. A serialized backend's writer lock
	// already supplies this protection.
	GetForShare(bucket string, key []byte) ([]byte, error)

	Put(bucket string, key, value []byte) error
	// Delete removes key; deleting an absent key is not an error.
	Delete(bucket string, key []byte) error
	// Scan calls fn for each key of bucket within opts in key order. fn
	// may call Get on the same transaction; it must not call Put or
	// Delete (the store's write overlay buffers writes until commit).
	// Returning ErrStop from fn ends the scan without error.
	Scan(bucket string, opts ScanOptions, fn func(key, value []byte) error) error
	// Counter returns the bucket's counter (0 if never set).
	Counter(bucket string) (uint64, error)
	SetCounter(bucket string, value uint64) error
	Writable() bool
}

// ScanOptions select a key range. Keys must start with Prefix. Ascending
// scans start at the first key >= Start (> Start when Exclusive), or at the
// first key with Prefix when Start is nil. Descending scans start at the
// last key <= Start (< Start when Exclusive), or at the last key with
// Prefix.
type ScanOptions struct {
	// PageRows is a performance hint for backends that fetch pages. It never
	// limits the total scan. Nonpositive values use the backend default;
	// implementations may cap or ignore the hint.
	PageRows  int
	Prefix    []byte
	Start     []byte
	Exclusive bool
	Reverse   bool
}

// BucketLister is implemented by transactions that can list the buckets
// holding entries or counters (backups and migrations copy them all).
type BucketLister interface {
	Buckets() ([]string, error)
}

// ListBuckets lists a transaction's buckets.
func ListBuckets(tx Tx) ([]string, error) {
	l, ok := tx.(BucketLister)
	if !ok {
		return nil, errors.New("catalog: this backend cannot list its buckets")
	}
	return l.Buckets()
}

// ErrStop ends a scan early without error.
var ErrStop = errors.New("stop iteration")

// ErrLocked means another process owns the catalog.
var ErrLocked = errors.New("catalog is locked by another process (single-owner catalog)")

// ErrReadOnly is returned by writes in a read-only transaction.
var ErrReadOnly = errors.New("catalog: write in a read-only transaction")

// ErrFenced means this process no longer owns the catalog: another owner
// took it over, so this process must not commit anything.
var ErrFenced = errors.New("catalog: ownership was taken over by another process; refusing to commit")

// PrefixEnd returns the smallest key greater than every key starting with
// prefix, or nil if there is none (an empty or all-0xff prefix).
func PrefixEnd(prefix []byte) []byte {
	end := append([]byte(nil), prefix...)
	for i := len(end) - 1; i >= 0; i-- {
		if end[i] < 0xff {
			end[i]++
			return end[:i+1]
		}
	}
	return nil
}

// Batch is a set of writes applied together (BatchWriter). Parallel slices
// keep it cheap to pass to a database as arrays.
type Batch struct {
	PutBuckets     []string
	PutKeys        [][]byte
	PutValues      [][]byte
	DeleteBuckets  []string
	DeleteKeys     [][]byte
	CounterBuckets []string
	CounterValues  []uint64
}

// BatchWriter is implemented by transactions that apply a whole batch in
// few round trips. Callers fall back to Put, Delete and SetCounter.
type BatchWriter interface {
	WriteBatch(Batch) error
}

// BatchReader is implemented by transactions that read many keys of one
// bucket in one round trip. The result holds the keys that exist; callers
// fall back to Get.
type BatchReader interface {
	GetMany(bucket string, keys [][]byte) (map[string][]byte, error)
}
