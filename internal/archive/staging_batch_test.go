package archive

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/drost-ai/sentry/internal/catalog"
	"github.com/drost-ai/sentry/internal/catalog/boltcat"
	"github.com/drost-ai/sentry/internal/catalog/pgcat"
	"github.com/drost-ai/sentry/internal/contract"
	"github.com/drost-ai/sentry/internal/pgtest"
	"github.com/drost-ai/sentry/internal/seal"
	"github.com/drost-ai/sentry/internal/store"
	"github.com/drost-ai/sentry/internal/work"
)

var errStagingBatchCommit = errors.New("injected final cleanup transaction rollback")

type stagingBatchBackend struct {
	catalog.Backend
	calls  atomic.Int64
	failAt atomic.Int64
}

func (b *stagingBatchBackend) Update(ctx context.Context, fn func(catalog.Tx) error) error {
	fail := b.calls.Add(1) == b.failAt.Load()
	return b.Backend.Update(ctx, func(tx catalog.Tx) error {
		if err := fn(tx); err != nil {
			return err
		}
		if fail {
			return errStagingBatchCommit
		}
		return nil
	})
}

type stagingBatchEnv struct {
	a       *Archiver
	backend *stagingBatchBackend
	clock   atomic.Int64
	dir     string
	key     string
	dsn     string
	items   []work.Item
	lease   work.Lease
}

func newStagingBatchEnv(t *testing.T, count int) *stagingBatchEnv {
	t.Helper()
	root := t.TempDir()
	e := &stagingBatchEnv{dir: filepath.Join(root, "state"), key: filepath.Join(root, "platform.key")}
	e.clock.Store(time.Now().UTC().UnixNano())
	if err := os.Mkdir(e.dir, 0700); err != nil {
		t.Fatal(err)
	}
	if _, err := seal.GenerateKeyFile(e.key, "staging-batch-test"); err != nil {
		t.Fatal(err)
	}
	if os.Getenv("SENTRY_TEST_CATALOG") == "postgresql" {
		db := pgtest.Shared(t).NewDatabase(t)
		e.dsn = db.RuntimeDSN
		if _, err := pgcat.Migrate(context.Background(), pgcat.MigrateOptions{OwnerDSN: db.OwnerDSN, Schema: "staging_batch", RuntimeRole: "sentry_runtime", AllowInsecureLocal: true}); err != nil {
			t.Fatal(err)
		}
	}
	e.open(t)
	t.Cleanup(func() { e.a.st.Close() })
	if err := e.a.st.Update(func(tx *store.Tx) error {
		for range count {
			id := contract.NewID("sg")
			if err := tx.Put(bucketSegments, id, Segment{ID: id, State: StateCommitted, Target: "target", Class: "routine"}); err != nil {
				return err
			}
			if err := tx.PutRaw(bucketActive, id, nil); err != nil {
				return err
			}
			if err := work.Enqueue(tx, QueueSegments, work.LaneBulk, id, e.a.st.Now(), nil); err != nil {
				return err
			}
			item, err := work.Get(tx, QueueSegments, id)
			if err != nil {
				return err
			}
			e.items = append(e.items, *item)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	for _, item := range e.items {
		if err := os.WriteFile(e.a.stagingPath(item.Key), []byte("terminal synthetic scratch"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	e.acquire(t, "batch-owner")
	return e
}

func (e *stagingBatchEnv) open(t *testing.T) {
	t.Helper()
	var db catalog.Backend
	var err error
	if e.dsn != "" {
		db, err = pgcat.Open(context.Background(), pgcat.Options{DSN: e.dsn, Schema: "staging_batch", AllowInsecureLocal: true})
	} else {
		db, err = boltcat.Open(filepath.Join(e.dir, "catalog.db"))
	}
	if err != nil {
		t.Fatal(err)
	}
	e.backend = &stagingBatchBackend{Backend: db}
	st, err := store.Open(store.Options{Dir: e.dir, KeyFile: e.key, Installation: "staging-batch-test", Catalog: e.backend, Clock: func() time.Time { return time.Unix(0, e.clock.Load()).UTC() }})
	if err != nil {
		db.Close()
		t.Fatal(err)
	}
	staging := filepath.Join(e.dir, "staging")
	if err := os.MkdirAll(staging, 0700); err != nil {
		t.Fatal(err)
	}
	e.a = &Archiver{st: st, cfg: Config{StagingDir: staging, SegmentMaxRecords: 256}, log: slog.New(slog.NewTextHandler(io.Discard, nil))}
}

func (e *stagingBatchEnv) acquire(t *testing.T, owner string) {
	t.Helper()
	lease, err := work.Acquire(e.a.st, LeaseName, owner, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	e.lease = lease
}

func (e *stagingBatchEnv) checkWork(t *testing.T, present bool) {
	t.Helper()
	if err := e.a.st.View(func(tx *store.Tx) error {
		for _, captured := range e.items {
			item, err := work.Get(tx, QueueSegments, captured.Key)
			if err != nil {
				return err
			}
			if (item != nil) != present || (tx.GetRaw(bucketActive, captured.Key) != nil) != present {
				t.Fatalf("batch lost an obligation or completed only a subset: %s item=%v active=%v expected=%v", captured.Key, item != nil, tx.GetRaw(bucketActive, captured.Key) != nil, present)
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}

func TestTerminalStagingBatchUsesTwoOwnedTransactionsAndOneBarrier(t *testing.T) {
	e := newStagingBatchEnv(t, terminalStagingBatch)
	syncs := 0
	e.a.Faults = &Faults{BeforeStagingDirectorySync: func() error { syncs++; e.checkWork(t, true); return nil }}
	before := e.a.st.Commits()
	if err := e.a.cleanupTerminalStaging(context.Background(), e.lease, e.items); err != nil {
		t.Fatal(err)
	}
	if syncs != 1 || e.a.st.Commits()-before != 2 {
		t.Fatal("cleanup was not one bounded owned batch", syncs, e.a.st.Commits()-before)
	}
	e.checkWork(t, false)
	for _, item := range e.items {
		if _, err := os.Stat(e.a.stagingPath(item.Key)); !errors.Is(err, os.ErrNotExist) {
			t.Fatal("batch left terminal scratch", err)
		}
	}
}

func TestTerminalStagingBatchSyncFailureRetriesAlreadyAbsentFiles(t *testing.T) {
	e := newStagingBatchEnv(t, 3)
	failure := errors.New("injected common staging barrier failure")
	syncs := 0
	e.a.Faults = &Faults{BeforeStagingDirectorySync: func() error { syncs++; return failure }}
	if err := e.a.cleanupTerminalStaging(context.Background(), e.lease, e.items); !errors.Is(err, failure) {
		t.Fatal("cleanup acknowledged before its common barrier", err)
	}
	e.checkWork(t, true)
	for _, item := range e.items {
		if _, err := os.Stat(e.a.stagingPath(item.Key)); !errors.Is(err, os.ErrNotExist) {
			t.Fatal("fixture did not reach the post-unlink barrier", err)
		}
	}
	e.a.Faults.BeforeStagingDirectorySync = func() error { syncs++; return nil }
	if err := e.a.cleanupTerminalStaging(context.Background(), e.lease, e.items); err != nil {
		t.Fatal(err)
	}
	if syncs != 2 {
		t.Fatal("already-absent retry skipped its barrier", syncs)
	}
	e.checkWork(t, false)
}

func TestTerminalStagingStepDrainsMoreThanOneBoundedPage(t *testing.T) {
	e := newStagingBatchEnv(t, 2*terminalStagingBatch+3)
	syncs := 0
	e.a.Faults = &Faults{BeforeStagingDirectorySync: func() error { syncs++; return nil }}
	before := e.a.st.Commits()
	if err := e.a.Step(context.Background(), e.lease); err != nil {
		t.Fatal(err)
	}
	if syncs != 3 || e.a.st.Commits()-before != 6 {
		t.Fatal("Step omitted or exceeded its bounded cleanup pages", syncs, e.a.st.Commits()-before)
	}
	e.checkWork(t, false)
}

func TestStepTerminalCollectorIgnoresPendingPrefixAndKeepsBoundedBatches(t *testing.T) {
	e := newStagingBatchEnv(t, 2*terminalStagingBatch+3)
	var pending []work.Item
	if err := e.a.st.Update(func(tx *store.Tx) error {
		for range terminalStagingBatch + 4 {
			id := contract.NewID("sg")
			// This intentionally has no upload dependencies. Advancing it is
			// forbidden here: only a later ordinary due-work pass owns that.
			if err := tx.Put(bucketSegments, id, Segment{ID: id, State: StateSealed}); err != nil {
				return err
			}
			if err := tx.PutRaw(bucketActive, id, nil); err != nil {
				return err
			}
			if err := work.Enqueue(tx, QueueSegments, work.LaneBulk, id, e.a.st.Now().Add(-time.Second), nil); err != nil {
				return err
			}
			item, err := work.Get(tx, QueueSegments, id)
			if err != nil {
				return err
			}
			pending = append(pending, *item)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	syncs := 0
	e.a.Faults = &Faults{BeforeStagingDirectorySync: func() error { syncs++; return nil }}
	collector := terminalStagingCollector{a: e.a, ctx: context.Background(), lease: e.lease}
	before := e.a.st.Commits()
	for _, item := range e.items {
		if err := collector.flushFull(); err != nil {
			t.Fatal(err)
		}
		if err := collector.add(item); err != nil {
			t.Fatal(err)
		}
		if len(collector.items) > terminalStagingBatch {
			t.Fatal("Step collector retained an unbounded list")
		}
	}
	if err := collector.flush(); err != nil {
		t.Fatal(err)
	}
	if syncs != 3 || e.a.st.Commits()-before != 6 || len(collector.items) != 0 {
		t.Fatal("known terminal work was hidden by pending prefix", syncs, e.a.st.Commits()-before)
	}
	e.checkWork(t, false)
	if err := e.a.st.View(func(tx *store.Tx) error {
		for _, captured := range pending {
			seg, err := GetSegment(tx, captured.Key)
			if err != nil {
				return err
			}
			item, err := work.Get(tx, QueueSegments, captured.Key)
			if err != nil {
				return err
			}
			if seg == nil || seg.State != StateSealed || item == nil || work.CheckItem(item, captured) != nil {
				t.Fatal("terminal-only collector advanced or retried pending work", seg, item)
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}

func TestTerminalStagingBatchRejectsMissingAuthorityBeforeFileEffects(t *testing.T) {
	for _, kind := range []string{"lease", "missing-item", "changed-item", "too-many", "duplicate"} {
		t.Run(kind, func(t *testing.T) {
			e := newStagingBatchEnv(t, terminalStagingBatch+1)
			items := e.items[:2]
			lease := e.lease
			want := work.ErrItemChanged
			switch kind {
			case "lease":
				lease, want = work.Lease{}, work.ErrLeaseLost
			case "missing-item":
				if err := e.a.st.Update(func(tx *store.Tx) error { return work.Complete(tx, items[1]) }); err != nil {
					t.Fatal(err)
				}
			case "changed-item":
				if err := e.a.st.Update(func(tx *store.Tx) error {
					return work.Enqueue(tx, QueueSegments, work.LaneBulk, items[1].Key, e.a.st.Now(), map[string]string{"new": "input"})
				}); err != nil {
					t.Fatal(err)
				}
			case "too-many":
				items, want = e.items, store.ErrIntegrity
			case "duplicate":
				items, want = []work.Item{items[0], items[0]}, store.ErrIntegrity
			}
			if err := e.a.cleanupTerminalStaging(context.Background(), lease, items); !errors.Is(err, want) {
				t.Fatal("stale/missing authority accepted", err, want)
			}
			for _, item := range e.items {
				if _, err := os.Stat(e.a.stagingPath(item.Key)); err != nil {
					t.Fatal("refused batch already touched a file", err)
				}
			}
		})
	}
}

func TestTerminalStagingBatchRechecksAllInputsAndRollsBackCompletion(t *testing.T) {
	for _, kind := range []string{"changed-item", "missing-item", "lost-lease", "commit-rollback"} {
		t.Run(kind, func(t *testing.T) {
			e := newStagingBatchEnv(t, 3)
			want := work.ErrItemChanged
			if kind == "commit-rollback" {
				e.backend.failAt.Store(e.backend.calls.Load() + 2)
				want = errStagingBatchCommit
			} else {
				e.a.Faults = &Faults{BeforeStagingDirectorySync: func() error {
					switch kind {
					case "lost-lease":
						e.clock.Add(int64(2 * time.Hour))
						e.acquire(t, "new-batch-owner")
					default:
						return e.a.st.Update(func(tx *store.Tx) error {
							if kind == "missing-item" {
								return work.Complete(tx, e.items[2])
							}
							return work.Enqueue(tx, QueueSegments, work.LaneBulk, e.items[2].Key, e.a.st.Now(), map[string]string{"new": "input"})
						})
					}
					return nil
				}}
				if kind == "lost-lease" {
					want = work.ErrLeaseLost
				}
			}
			capturedLease := e.lease
			if err := e.a.cleanupTerminalStaging(context.Background(), capturedLease, e.items); !errors.Is(err, want) {
				t.Fatal("batch completed with stale final input", kind, err, want)
			}
			if kind != "missing-item" {
				e.checkWork(t, true)
			} else if err := e.a.st.View(func(tx *store.Tx) error {
				for i, item := range e.items {
					current, err := work.Get(tx, QueueSegments, item.Key)
					if err != nil {
						return err
					}
					if (current != nil) != (i != 2) || tx.GetRaw(bucketActive, item.Key) == nil {
						t.Fatal("final stale item completed unrelated work")
					}
				}
				return nil
			}); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestTerminalStagingPartialFailureRetainsBatchAndRecoversAfterRestart(t *testing.T) {
	e := newStagingBatchEnv(t, 3)
	bad := e.a.stagingPath(e.items[1].Key)
	if err := os.Remove(bad); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(bad, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(bad, "occupied"), []byte("owned test obstacle"), 0600); err != nil {
		t.Fatal(err)
	}
	syncs := 0
	e.a.Faults = &Faults{BeforeStagingDirectorySync: func() error { syncs++; return nil }}
	err := e.a.cleanupTerminalStaging(context.Background(), e.lease, e.items)
	var failed *terminalStagingFailure
	if !errors.As(err, &failed) || len(failed.retry) != 1 || failed.retry[0].Key != e.items[1].Key || syncs != 1 {
		t.Fatal("partial failure lost common barrier or exact failed item", err, syncs)
	}
	e.checkWork(t, true)
	if _, err := os.Stat(e.a.stagingPath(e.items[0].Key)); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("fixture did not exercise partial unlink", err)
	}
	if err := e.a.st.Close(); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(bad, "occupied")); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(bad); err != nil {
		t.Fatal(err)
	}
	e.clock.Add(int64(2 * time.Hour))
	e.open(t)
	e.acquire(t, "restart-owner")
	if _, err := e.a.Recover(); err != nil {
		t.Fatal(err)
	}
	if err := e.a.Step(context.Background(), e.lease); err != nil {
		t.Fatal(err)
	}
	e.checkWork(t, false)
}

func TestTerminalStagingFailureDoesNotStarveHealthyDueItems(t *testing.T) {
	e := newStagingBatchEnv(t, 3)
	bad := e.a.stagingPath(e.items[1].Key)
	if err := os.Remove(bad); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(bad, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(bad, "occupied"), []byte("owned test obstacle"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := e.a.Step(context.Background(), e.lease); err == nil {
		t.Fatal("terminal failure hidden")
	}
	if err := e.a.st.View(func(tx *store.Tx) error {
		for i, item := range e.items {
			current, err := work.Get(tx, QueueSegments, item.Key)
			if err != nil {
				return err
			}
			if (current != nil) != (i == 1) || (tx.GetRaw(bucketActive, item.Key) != nil) != (i == 1) {
				t.Fatal("bad file starved independent terminal cleanup", i, current)
			}
			if current != nil && (current.Attempts != 1 || !current.DueAt.After(e.a.st.Now())) {
				t.Fatal("bad file busy-looped without existing backoff", current)
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}
