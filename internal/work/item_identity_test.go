package work

import (
	"context"
	"errors"
	"reflect"
	"sync/atomic"
	"testing"
	"time"

	"github.com/drost-ai/sentry/internal/catalog"
	"github.com/drost-ai/sentry/internal/catalog/pgcat"
	"github.com/drost-ai/sentry/internal/pgtest"
	"github.com/drost-ai/sentry/internal/store"
)

// A current worker lease does not make an old item current: another role can
// complete it and enqueue a different job under the same logical queue/key.
func TestStaleItemCannotMutateItsReplacement(t *testing.T) {
	for _, op := range []string{"complete", "retry", "defer"} {
		t.Run(op, func(t *testing.T) {
			e := newStoreEnv(t)
			s := e.open(t)
			defer s.Close()
			var old, replacement *Item
			if err := s.Update(func(tx *store.Tx) error {
				if err := Enqueue(tx, "custody", LaneControl, "evidence", s.Now(), map[string]bool{"local": true}); err != nil {
					return err
				}
				var err error
				old, err = Get(tx, "custody", "evidence")
				return err
			}); err != nil {
				t.Fatal(err)
			}
			if err := s.Update(func(tx *store.Tx) error {
				if err := Complete(tx, *old); err != nil {
					return err
				}
				if err := Enqueue(tx, "custody", LaneControl, "evidence", s.Now(), map[string]bool{"remote": true}); err != nil {
					return err
				}
				var err error
				replacement, err = Get(tx, "custody", "evidence")
				return err
			}); err != nil {
				t.Fatal(err)
			}
			if old.ID == replacement.ID {
				t.Fatal("fixture did not replace item identity")
			}
			err := s.Update(func(tx *store.Tx) error {
				if err := tx.PutRaw("consequence", "stale", []byte("must roll back")); err != nil {
					return err
				}
				switch op {
				case "complete":
					return Complete(tx, *old)
				case "retry":
					return Retry(tx, *old, s.Now().Add(time.Hour), "old attempt failed")
				default:
					return Defer(tx, *old, s.Now().Add(time.Hour), nil)
				}
			})
			if !errors.Is(err, ErrItemChanged) {
				t.Fatalf("stale item was not rejected: %v", err)
			}
			if err := s.View(func(tx *store.Tx) error {
				if tx.GetRaw("consequence", "stale") != nil {
					t.Fatal("stale consequence committed before work fence")
				}

				got, err := Get(tx, "custody", "evidence")
				if err != nil {
					return err
				}
				if !reflect.DeepEqual(got, replacement) {
					t.Fatalf("stale %s changed replacement: got %+v want %+v", op, got, replacement)
				}
				due, err := Due(tx, "custody", s.Now(), 10)
				if err != nil {
					return err
				}
				if len(due) != 1 || due[0].ID != replacement.ID {
					t.Fatalf("replacement lost its due index: %+v", due)
				}
				return nil
			}); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestChangedPayloadIsNotTheCapturedWork(t *testing.T) {
	e := newStoreEnv(t)
	s := e.open(t)
	defer s.Close()
	var old *Item
	if err := s.Update(func(tx *store.Tx) error {
		if err := Enqueue(tx, "q", LaneControl, "key", s.Now(), map[string]bool{"local": true}); err != nil {
			return err
		}
		var err error
		old, err = Get(tx, "q", "key")
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if err := s.Update(func(tx *store.Tx) error {
		return Enqueue(tx, "q", LaneControl, "key", s.Now(), map[string]bool{"remote": true})
	}); err != nil {
		t.Fatal(err)
	}
	if err := s.Update(func(tx *store.Tx) error { return Complete(tx, *old) }); !errors.Is(err, ErrItemChanged) {
		t.Fatal("changed payload was consumed", err)
	}
	if err := s.View(func(tx *store.Tx) error {
		cur, err := Get(tx, "q", "key")
		if err != nil {
			return err
		}
		if cur == nil || cur.ID != old.ID || string(cur.Payload) != `{"remote":true}` {
			t.Fatal("new hint lost", cur)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}

func TestWorkFenceRechecksAfterRealConcurrentUpdate(t *testing.T) {
	t.Setenv("SENTRY_TEST_WRITER_LANES", "3")
	e := newStoreEnv(t)
	db := pgtest.Shared(t).NewDatabase(t)
	if _, err := pgcat.Migrate(context.Background(), pgcat.MigrateOptions{OwnerDSN: db.OwnerDSN, Schema: "sentry_work", RuntimeRole: "sentry_runtime", AllowInsecureLocal: true}); err != nil {
		t.Fatal(err)
	}
	e.dsn = db.RuntimeDSN
	s := e.open(t)
	defer s.Close()
	var old *Item
	if err := s.Update(func(tx *store.Tx) error {
		if err := Enqueue(tx, "q", LaneControl, "key", s.Now(), map[string]bool{"local": true}); err != nil {
			return err
		}
		var err error
		old, err = Get(tx, "q", "key")
		return err
	}); err != nil {
		t.Fatal(err)
	}
	entered, release := make(chan struct{}), make(chan struct{})
	var attempts atomic.Int32
	done := make(chan error, 1)
	go func() {
		done <- s.Update(func(tx *store.Tx) error {
			attempt := attempts.Add(1)
			if err := tx.PutRaw("effects", "old-result", []byte("must never commit")); err != nil {
				return err
			}
			if err := Complete(tx, *old); err != nil {
				return err
			}
			if attempt == 1 {
				close(entered)
				<-release
			}
			return nil
		})
	}()
	select {
	case <-entered:
	case <-time.After(5 * time.Second):
		close(release)
		<-done
		t.Fatal("worker did not reach its first attempt")
	}
	changed := make(chan error, 1)
	go func() {
		changed <- s.UpdateGroupedLane(catalog.LaneIngest, func(tx *store.Tx) error {
			return Enqueue(tx, "q", LaneControl, "key", s.Now(), map[string]bool{"remote": true})
		})
	}()
	select {
	case err := <-changed:
		if err != nil {
			close(release)
			<-done
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		close(release)
		<-done
		<-changed
		t.Fatal("second writer did not commit the refreshed work")
	}
	close(release)
	if err := <-done; !errors.Is(err, ErrItemChanged) {
		t.Fatal("retried worker accepted old input", err)
	}
	if attempts.Load() < 2 {
		t.Fatal("fixture did not produce a real serialization retry", attempts.Load())
	}
	if err := s.View(func(tx *store.Tx) error {
		if tx.GetRaw("effects", "old-result") != nil {
			t.Fatal("stale consequence escaped retried transaction")
		}
		cur, err := Get(tx, "q", "key")
		if err != nil {
			return err
		}
		if cur == nil || string(cur.Payload) != `{"remote":true}` {
			t.Fatal("fresh work lost", cur)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}

func TestWorkSnapshotFenceKeepsIdenticalEnqueueIdempotent(t *testing.T) {
	e := newStoreEnv(t)
	s := e.open(t)
	defer s.Close()
	var captured *Item
	if err := s.Update(func(tx *store.Tx) error {
		if err := Enqueue(tx, "q", LaneControl, "same", s.Now(), nil); err != nil {
			return err
		}
		var err error
		captured, err = Get(tx, "q", "same")
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if err := s.Update(func(tx *store.Tx) error { return Enqueue(tx, "q", LaneControl, "same", s.Now().Add(time.Minute), nil) }); err != nil {
		t.Fatal(err)
	}
	if err := s.Update(func(tx *store.Tx) error { return Complete(tx, *captured) }); err != nil {
		t.Fatal("coalesced unchanged request became stale", err)
	}
	if err := s.Update(func(tx *store.Tx) error { return Complete(tx, *captured) }); err != nil {
		t.Fatal("absent completion lost idempotence", err)
	}
}

func TestLostLeaseTakesPriorityOverChangedWork(t *testing.T) {
	e := newStoreEnv(t)
	s := e.open(t)
	defer s.Close()
	if err := s.Update(func(tx *store.Tx) error { return Enqueue(tx, "q", LaneControl, "key", s.Now(), nil) }); err != nil {
		t.Fatal(err)
	}
	lease, err := Acquire(s, "priority-worker", "owner", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	runctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	r := &Runner{Store: s, Name: "priority-worker", Queue: "q", Handle: func(context.Context, Lease, Item) error { cancel(); return errors.Join(ErrItemChanged, ErrLeaseLost) }}
	r.init()
	if !r.drain(runctx, lease) {
		t.Fatal("changed-item branch hid lost worker ownership")
	}
}

// These requests can have identical keys and payloads but denote a new job or
// a different scheduling/retry snapshot. Each captured field has a consumer.
func TestWorkFenceRejectsIdentityScheduleAndRetryChanges(t *testing.T) {
	for _, change := range []string{"same-payload-replacement", "earlier-due", "retry-at-same-due"} {
		t.Run(change, func(t *testing.T) {
			e := newStoreEnv(t)
			s := e.open(t)
			defer s.Close()
			var old *Item
			if err := s.Update(func(tx *store.Tx) error {
				if err := Enqueue(tx, "q", LaneControl, "same", s.Now().Add(time.Hour), nil); err != nil {
					return err
				}
				var err error
				old, err = Get(tx, "q", "same")
				return err
			}); err != nil {
				t.Fatal(err)
			}
			if err := s.Update(func(tx *store.Tx) error {
				switch change {
				case "same-payload-replacement":
					if err := Complete(tx, *old); err != nil {
						return err
					}
					return Enqueue(tx, "q", LaneControl, "same", old.DueAt, nil)
				case "earlier-due":
					return Enqueue(tx, "q", LaneControl, "same", s.Now(), nil)
				default:
					return Retry(tx, *old, old.DueAt, "new attempt")
				}
			}); err != nil {
				t.Fatal(err)
			}
			var fresh *Item
			if err := s.View(func(tx *store.Tx) error { var err error; fresh, err = Get(tx, "q", "same"); return err }); err != nil {
				t.Fatal(err)
			}
			if err := s.Update(func(tx *store.Tx) error { return Complete(tx, *old) }); !errors.Is(err, ErrItemChanged) {
				t.Fatalf("%s was not fenced: %v", change, err)
			}
			if err := s.View(func(tx *store.Tx) error {
				got, err := Get(tx, "q", "same")
				if err != nil {
					return err
				}
				if !reflect.DeepEqual(got, fresh) {
					t.Fatal("fresh input changed", got, fresh)
				}
				return nil
			}); err != nil {
				t.Fatal(err)
			}
		})
	}
}
