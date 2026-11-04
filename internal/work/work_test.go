package work

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/drost-ai/sentry/internal/catalog"
	"github.com/drost-ai/sentry/internal/catalog/pgcat"
	"github.com/drost-ai/sentry/internal/pgtest"
	"github.com/drost-ai/sentry/internal/seal"
	"github.com/drost-ai/sentry/internal/store"
)

type storeEnv struct {
	dir, key, dsn string
	now           *time.Time
	mu            *sync.Mutex
}

func newStoreEnv(t *testing.T) storeEnv {
	t.Helper()
	root := t.TempDir()
	e := storeEnv{dir: filepath.Join(root, "state"), key: filepath.Join(root, "k"), mu: &sync.Mutex{}}
	os.Mkdir(e.dir, 0o700)
	seal.GenerateKeyFile(e.key, "test")
	now := time.Date(2026, 10, 26, 18, 0, 0, 0, time.UTC)
	e.now = &now
	if os.Getenv("SENTRY_TEST_CATALOG") == "postgresql" {
		db := pgtest.Shared(t).NewDatabase(t)
		if _, err := pgcat.Migrate(context.Background(), pgcat.MigrateOptions{OwnerDSN: db.OwnerDSN, Schema: "sentry_work", RuntimeRole: "sentry_runtime", AllowInsecureLocal: true}); err != nil {
			t.Fatal(err)
		}
		e.dsn = db.RuntimeDSN
	}
	return e
}

func (e storeEnv) advance(d time.Duration) {
	e.mu.Lock()
	*e.now = e.now.Add(d)
	e.mu.Unlock()
}

func (e storeEnv) open(t *testing.T) *store.Store {
	t.Helper()
	var db catalog.Backend
	if e.dsn != "" {
		b, err := pgcat.Open(context.Background(), pgcat.Options{ExperimentalWriterLanes: pgtest.WriterLanes(), DSN: e.dsn, Schema: "sentry_work", AllowInsecureLocal: true})
		if err != nil {
			t.Fatal(err)
		}
		db = b
	}
	s, err := store.Open(store.Options{Dir: e.dir, KeyFile: e.key, Installation: "work-test", Catalog: db,
		Clock: func() time.Time { e.mu.Lock(); defer e.mu.Unlock(); return *e.now }})
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// Work is idempotent per key, kept in due order, and committed with the
// transition that caused it: a rolled-back transition leaves no work.
func TestOutboxItemsCommitWithTheirTransition(t *testing.T) {
	e := newStoreEnv(t)
	s := e.open(t)
	defer s.Close()
	now := s.Now()
	err := s.Update(func(tx *store.Tx) error {
		if err := tx.PutRaw("state", "a", []byte("changed")); err != nil {
			return err
		}
		for i, key := range []string{"late", "early", "middle"} {
			if err := Enqueue(tx, "q", LaneBulk, key, now.Add(time.Duration(3-i)*time.Minute), map[string]int{"n": i}); err != nil {
				return err
			}
		}
		// Enqueueing again keeps the item and moves it earlier.
		return Enqueue(tx, "q", LaneBulk, "late", now.Add(-time.Minute), nil)
	})
	if err != nil {
		t.Fatal(err)
	}
	boom := errors.New("transition failed")
	s.Update(func(tx *store.Tx) error {
		tx.PutRaw("state", "b", []byte("rolled back"))
		Enqueue(tx, "q", LaneBulk, "never", now, nil)
		return boom
	})
	s.View(func(tx *store.Tx) error {
		due, err := Due(tx, "q", now.Add(10*time.Minute), 10)
		if err != nil {
			t.Fatal(err)
		}
		var keys []string
		for _, it := range due {
			keys = append(keys, it.Key)
		}
		if fmt.Sprint(keys) != "[late middle early]" {
			t.Fatalf("due order %v", keys)
		}
		if due[0].Payload == nil || string(due[0].Payload) != `{"n":0}` {
			t.Fatalf("payload %s", due[0].Payload)
		}
		if notYet, _ := Due(tx, "q", now, 10); len(notYet) != 1 || notYet[0].Key != "late" {
			t.Fatalf("due now %v", notYet)
		}
		st, _ := Stats(tx, "q", now, 100)
		if st.Depth != 3 || st.Due != 1 || st.Lane != LaneBulk {
			t.Fatalf("stats %+v", st)
		}
		return nil
	})
}

// E03-A09/A10 (SC-04): a worker that paused while holding its lease may
// finish its external effect, but cannot commit after a newer owner took
// over. The new owner reconciles the item; the consequence is committed
// once, and the work found after a restart (no wakeup) is processed.
func TestStaleWorkerCannotCommitAfterTakeover(t *testing.T) {
	e := newStoreEnv(t)
	s := e.open(t)
	s.Update(func(tx *store.Tx) error { return Enqueue(tx, "archive", LaneBulk, "seg-1", s.Now(), nil) })
	// External store: idempotent by key (a later owner adopts an object
	// the stale owner already wrote).
	var extMu sync.Mutex
	external := map[string]int{}
	upload := func(key string) { extMu.Lock(); external[key]++; extMu.Unlock() }
	consequence := func(lease Lease, it Item) error {
		return s.Update(func(tx *store.Tx) error {
			if err := lease.Check(tx); err != nil {
				return err
			}
			n := 0
			if v := tx.GetRaw("committed", it.Key); v != nil {
				n = int(v[0])
			}
			if err := tx.PutRaw("committed", it.Key, []byte{byte(n + 1)}); err != nil {
				return err
			}
			return Complete(tx, it)
		})
	}
	stale, err := Acquire(s, "archive-worker", "worker-a", time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	var item Item
	s.View(func(tx *store.Tx) error { items, _ := Due(tx, "archive", s.Now(), 1); item = items[0]; return nil })
	upload(item.Key) // worker A finishes its upload, then pauses
	// A second owner may not take an unexpired lease, but takes it over
	// once it expires.
	if _, err := Acquire(s, "archive-worker", "worker-b", time.Minute); !errors.Is(err, ErrLeaseHeld) {
		t.Fatalf("second owner took a live lease: %v", err)
	}
	e.advance(2 * time.Minute)
	fresh, err := Acquire(s, "archive-worker", "worker-b", time.Minute)
	if err != nil || fresh.Generation != stale.Generation+1 {
		t.Fatalf("takeover %+v %v", fresh, err)
	}
	upload(item.Key) // the new owner repeats the idempotent effect
	if err := consequence(fresh, item); err != nil {
		t.Fatal(err)
	}
	// Worker A resumes and tries to commit.
	if err := consequence(stale, item); !errors.Is(err, ErrLeaseLost) {
		t.Fatalf("stale owner committed: %v", err)
	}
	s.View(func(tx *store.Tx) error {
		if v := tx.GetRaw("committed", item.Key); len(v) != 1 || v[0] != 1 {
			t.Fatalf("consequence committed %v times", v)
		}
		if it, _ := Get(tx, "archive", item.Key); it != nil {
			t.Fatal("item not completed")
		}
		return nil
	})
	if external[item.Key] != 2 {
		t.Fatalf("external effects %d", external[item.Key])
	}

	// Durable rediscovery: work committed before a crash is found by the
	// runner's start-up scan, without any wakeup.
	s.Update(func(tx *store.Tx) error {
		tx.PutRaw("state", "x", []byte("transition"))
		return Enqueue(tx, "archive", LaneBulk, "seg-2", s.Now(), nil)
	})
	s.Close()
	s = e.open(t)
	defer s.Close()
	e.advance(2 * time.Minute) // worker-b's lease expired with its process
	done := make(chan struct{})
	r := &Runner{Store: s, Name: "archive-worker", Owner: "worker-c", Queue: "archive", ScanEvery: time.Hour, Handle: func(ctx context.Context, lease Lease, it Item) error {
		upload(it.Key)
		err := consequence(lease, it)
		if it.Key == "seg-2" && err == nil {
			close(done)
		}
		return err
	}}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go r.Run(ctx)
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("work committed before the restart was not found")
	}
}

// A failing handler retries with backoff and records its cause; it never
// blocks other due items.
func TestRunnerRetriesWithoutBlockingOtherItems(t *testing.T) {
	e := newStoreEnv(t)
	s := e.open(t)
	defer s.Close()
	s.Update(func(tx *store.Tx) error {
		Enqueue(tx, "q", LaneControl, "bad", s.Now(), nil)
		return Enqueue(tx, "q", LaneControl, "good", s.Now(), nil)
	})
	var mu sync.Mutex
	handled := map[string]int{}
	r := &Runner{Store: s, Name: "q-worker", Owner: "w", Queue: "q", ScanEvery: 50 * time.Millisecond, Handle: func(ctx context.Context, lease Lease, it Item) error {
		mu.Lock()
		handled[it.Key]++
		mu.Unlock()
		if it.Key == "bad" {
			return errors.New("synthetic failure")
		}
		return s.Update(func(tx *store.Tx) error {
			if err := lease.Check(tx); err != nil {
				return err
			}
			return Complete(tx, it)
		})
	}}
	ctx, cancel := context.WithCancel(context.Background())
	go r.Run(ctx)
	deadline := time.Now().Add(5 * time.Second)
	for {
		var goodLeft, badRetried bool
		s.View(func(tx *store.Tx) error {
			good, _ := Get(tx, "q", "good")
			bad, _ := Get(tx, "q", "bad")
			goodLeft, badRetried = good != nil, bad != nil && bad.Attempts == 1
			return nil
		})
		if (!goodLeft && badRetried) || time.Now().After(deadline) {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	cancel()
	s.View(func(tx *store.Tx) error {
		bad, _ := Get(tx, "q", "bad")
		good, _ := Get(tx, "q", "good")
		if good != nil || bad == nil || bad.Attempts != 1 || bad.LastError != "synthetic failure" || !bad.DueAt.After(s.Now()) {
			t.Fatalf("good %+v bad %+v", good, bad)
		}
		return nil
	})
	mu.Lock()
	defer mu.Unlock()
	if handled["bad"] != 1 {
		t.Fatalf("failed item retried before its backoff: %d", handled["bad"])
	}
}
