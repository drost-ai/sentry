// Package boltcat is the bbolt catalog backend: one file, one writer at a
// time, fsync per commit (fdatasync on Linux, F_FULLFSYNC on macOS), an
// exclusive file lock so a second process cannot open it. It is the local
// profile's catalog (docs/evidence-storage.md).
package boltcat

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"os"
	"time"

	"go.etcd.io/bbolt"

	"github.com/drost-ai/sentry/internal/catalog"
	"github.com/drost-ai/sentry/internal/catalog/writerdiag"
)

// counterBucket holds per-bucket counters. bbolt's own bucket sequence was
// the counter of E01/E02 catalogs; Counter reads it when this bucket has no
// entry, so existing catalogs keep their journal head and audit sequence.
const counterBucket = "\x00counters"

// Backend is an open bbolt catalog.
type Backend struct {
	readScopes catalog.GroupReadScopes
	db         *bbolt.DB
	path       string
}

// Open opens or creates the catalog file at path (mode 0600). The
// freelist is kept as a map: allocation stays cheap however many pages
// retention has freed (the on-disk format is the same).
func Open(path string) (*Backend, error) {
	db, err := bbolt.Open(path, 0o600, &bbolt.Options{Timeout: time.Second, FreelistType: bbolt.FreelistMapType})
	if err != nil {
		if errors.Is(err, bbolt.ErrTimeout) {
			return nil, catalog.ErrLocked
		}
		return nil, err
	}
	return &Backend{db: db, path: path}, nil
}

// OpenReadOnly opens an existing bbolt catalog for reading only (a shared
// lock: it fails with catalog.ErrLocked while a writer holds the file).
// Nothing is ever written to it.
func OpenReadOnly(path string) (*Backend, error) {
	if _, err := os.Stat(path); err != nil {
		return nil, err
	}
	db, err := bbolt.Open(path, 0o600, &bbolt.Options{Timeout: time.Second, ReadOnly: true})
	if err != nil {
		if errors.Is(err, bbolt.ErrTimeout) {
			return nil, catalog.ErrLocked
		}
		return nil, err
	}
	return &Backend{db: db, path: path}, nil
}

// OpenBackupReadOnly opens a portable backup for a full content verification.
// A platform that cannot provide read-ahead still uses the ordinary reader.
func OpenBackupReadOnly(path string) (*Backend, error) {
	b, err := OpenReadOnly(path)
	if err == nil {
		b.AdviseBackupReadAhead()
	}
	return b, err
}

// DB exposes the underlying database for consistent file snapshots
// (backup) and tests.
func (b *Backend) DB() *bbolt.DB { return b.db }

// Describe reports the backend.
func (b *Backend) Describe() catalog.Description {
	return catalog.Description{Kind: "bbolt", Version: "go.etcd.io/bbolt v1.5.0", Isolation: "single writer (serial)", Location: b.path, Durability: "file synced before a commit returns"}
}

// Close releases the file lock.
func (b *Backend) Close() error { return b.db.Close() }

// Size reports the file's size and the part not on the freelist.
func (b *Backend) Size(context.Context) (catalog.Size, error) {
	fi, err := os.Stat(b.path)
	if err != nil {
		return catalog.Size{}, err
	}
	free := int64(b.db.Stats().FreeAlloc)
	return catalog.Size{Bytes: fi.Size(), InUse: max(fi.Size()-free, 0)}, nil
}

// Update runs fn in a read-write transaction.
func (b *Backend) Update(ctx context.Context, fn func(catalog.Tx) error) error {
	var releaseScope func()
	var scopeErr error
	ctx, releaseScope, scopeErr = b.readScopes.Enter(ctx)
	if scopeErr != nil {
		return scopeErr
	}
	defer releaseScope()

	if err := ctx.Err(); err != nil {
		return err
	}
	if !writerdiag.Enabled() {
		return b.db.Update(func(btx *bbolt.Tx) error {
			t := &tx{tx: btx, ctx: ctx}
			if err := fn(t); err != nil {
				return err
			}
			if t.guardErr != nil {
				return t.guardErr
			}
			return ctx.Err()
		})
	}
	// bbolt takes its writer lock and begins inside Update: mutex_wait
	// here includes the begin; commit includes the file sync.
	class, start := writerdiag.ClassOf(ctx), time.Now()
	var held, done time.Time
	err := b.db.Update(func(btx *bbolt.Tx) error {
		held = time.Now()
		t := &tx{tx: btx, ctx: ctx}
		err := fn(t)
		if err == nil {
			err = t.guardErr
		}
		done = time.Now()
		if err != nil {
			return err
		}
		return ctx.Err()
	})
	end := time.Now()
	writerdiag.Count(class, writerdiag.CountTransactions, 1)
	writerdiag.Count(class, writerdiag.CountAttempts, 1)
	if err != nil {
		writerdiag.Count(class, writerdiag.CountFailed, 1)
	}
	if !held.IsZero() {
		writerdiag.Record(class, writerdiag.PhaseMutexWait, held.Sub(start))
		writerdiag.Record(class, writerdiag.PhaseCallback, done.Sub(held))
		writerdiag.Record(class, writerdiag.PhaseCommit, end.Sub(done))
		writerdiag.Record(class, writerdiag.PhaseHeld, end.Sub(held))
	}
	return err
}

// View runs fn in a read-only transaction.
func (b *Backend) View(ctx context.Context, fn func(catalog.Tx) error) error {
	var releaseScope func()
	var scopeErr error
	ctx, releaseScope, scopeErr = b.readScopes.Enter(ctx)
	if scopeErr != nil {
		return scopeErr
	}
	defer releaseScope()

	if err := ctx.Err(); err != nil {
		return err
	}
	return b.db.View(func(btx *bbolt.Tx) error {
		t := &tx{tx: btx, ctx: ctx}
		if err := fn(t); err != nil {
			return err
		}
		if t.guardErr != nil {
			return t.guardErr
		}
		return ctx.Err()
	})
}

type tx struct {
	ctx       context.Context
	guardErr  error
	tx        *bbolt.Tx
	groupWork catalog.GroupWork
}

func (t *tx) Writable() bool { return t.tx.Writable() }

// Buckets lists the buckets holding entries or counters.
func (t *tx) Buckets() ([]string, error) {
	seen := map[string]bool{}
	var out []string
	err := t.tx.ForEach(func(name []byte, b *bbolt.Bucket) error {
		if string(name) == groupStates || string(name) == groupData || string(name) == groupAllocation {
			return nil
		}
		if string(name) == counterBucket {
			return b.ForEach(func(k, _ []byte) error {
				if !seen[string(k)] {
					seen[string(k)] = true
					out = append(out, string(k))
				}
				return nil
			})
		}
		if !seen[string(name)] {
			seen[string(name)] = true
			out = append(out, string(name))
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	extra, err := catalog.ExportGroupBuckets(t)
	out = append(out, extra...)
	return out, err
}

func (t *tx) bucket(name string, create bool) (*bbolt.Bucket, error) {
	if b := t.tx.Bucket([]byte(name)); b != nil {
		return b, nil
	}
	if !create {
		return nil, nil
	}
	if !t.tx.Writable() {
		return nil, catalog.ErrReadOnly
	}
	return t.tx.CreateBucketIfNotExists([]byte(name))
}

func (t *tx) Get(bucket string, key []byte) ([]byte, error) {
	if v, handled, err := catalog.ExportGroupGet(t, bucket, key); handled {
		return v, err
	}
	b, _ := t.bucket(bucket, false)
	if b == nil {
		return nil, nil
	}
	v := b.Get(key)
	if v == nil {
		return nil, nil
	}
	return bytes.Clone(v), nil
}

func (t *tx) Put(bucket string, key, value []byte) error {
	if handled, err := catalog.ExportGroupPut(t, bucket, key, value); handled {
		return err
	}
	b, err := t.bucket(bucket, true)
	if err != nil {
		return err
	}
	if value == nil {
		value = []byte{}
	}
	return b.Put(key, value)
}

func (t *tx) Delete(bucket string, key []byte) error {
	if handled, err := catalog.ExportGroupDelete(t, bucket, key); handled {
		return err
	}
	if !t.tx.Writable() {
		return catalog.ErrReadOnly
	}
	b, _ := t.bucket(bucket, false)
	if b == nil {
		return nil
	}
	return b.Delete(key)
}

func (t *tx) Scan(bucket string, o catalog.ScanOptions, fn func(k, v []byte) error) error {
	if handled, err := catalog.ExportGroupScan(t, bucket, o, fn); handled {
		return err
	}
	b, _ := t.bucket(bucket, false)
	if b == nil {
		return nil
	}
	c := b.Cursor()
	var k, v []byte
	if !o.Reverse {
		start := o.Prefix
		if o.Start != nil && bytes.Compare(o.Start, start) > 0 {
			start = o.Start
		}
		k, v = c.Seek(start)
		if o.Exclusive && o.Start != nil && k != nil && bytes.Equal(k, o.Start) {
			k, v = c.Next()
		}
	} else {
		if o.Start != nil {
			k, v = c.Seek(o.Start)
			if k == nil {
				k, v = c.Last()
			} else if !bytes.Equal(k, o.Start) || o.Exclusive {
				k, v = c.Prev()
			}
		} else if end := catalog.PrefixEnd(o.Prefix); end == nil {
			k, v = c.Last()
		} else {
			k, v = c.Seek(end)
			if k == nil {
				k, v = c.Last()
			} else {
				k, v = c.Prev()
			}
		}
	}
	for ; k != nil; k, v = step(c, o.Reverse) {
		if !bytes.HasPrefix(k, o.Prefix) {
			if o.Reverse && bytes.Compare(k, o.Prefix) > 0 {
				continue // above the prefix range (descending from a later start)
			}
			break
		}
		if err := fn(k, v); err != nil {
			if errors.Is(err, catalog.ErrStop) {
				return nil
			}
			return err
		}
	}
	return nil
}

func step(c *bbolt.Cursor, reverse bool) ([]byte, []byte) {
	if reverse {
		return c.Prev()
	}
	return c.Next()
}

func (t *tx) Counter(bucket string) (uint64, error) {
	if bucket == catalog.GroupRegistryBucket {
		return 0, nil
	}
	if _, _, ok := catalog.ParseGroupBucket(bucket); ok {
		return 0, nil
	}
	cb := t.tx.Bucket([]byte(counterBucket))
	if cb != nil {
		if v := cb.Get([]byte(bucket)); len(v) == 8 {
			return binary.BigEndian.Uint64(v), nil
		}
	}
	if b := t.tx.Bucket([]byte(bucket)); b != nil {
		return b.Sequence(), nil
	}
	return 0, nil
}

func (t *tx) SetCounter(bucket string, value uint64) error {
	if !t.Writable() {
		return catalog.ErrReadOnly
	}
	_, _, alias := catalog.ParseGroupBucket(bucket)
	if bucket == catalog.GroupRegistryBucket || alias {
		if value != 0 {
			return errors.New("group export has no counters")
		}
		return nil
	}
	cb, err := t.bucket(counterBucket, true)
	if err != nil {
		return err
	}
	var v [8]byte
	binary.BigEndian.PutUint64(v[:], value)
	return cb.Put([]byte(bucket), v[:])
}

// GetForShare uses bbolt's existing single-writer exclusion.
func (t *tx) GetForShare(bucket string, key []byte) ([]byte, error) {
	if !t.Writable() {
		return nil, catalog.ErrReadOnly
	}
	return t.Get(bucket, key)
}

func (t *tx) checkGroupRead(state catalog.GroupState) error {
	err := catalog.CheckGroupRead(t.ctx, state)
	if err != nil && t.guardErr == nil {
		t.guardErr = err
	}
	return err
}

func (b *Backend) InstallGroupReadScope(factory func(context.Context) (context.Context, func(), error)) error {
	return b.readScopes.Install(factory)
}
