package retention_test

import (
	"context"
	"errors"
	"github.com/drost-ai/sentry/internal/catalog"
	"github.com/drost-ai/sentry/internal/retention"
	"github.com/drost-ai/sentry/internal/store"
	"sync/atomic"
	"testing"
	"time"
)

func TestExpiryObserverCountsOnlyConfirmedTransactions(t *testing.T) {
	e := newEnv(t)
	var events []retention.ExpiryCommit
	e.ret.SetExpiryObserver(func(v retention.ExpiryCommit) { events = append(events, v) })
	id := e.commit("/observer", []byte("exact bytes"))
	abort := errors.New("abort after expiry changes")
	err := retention.UpdateForExpiryObserverTest(e.ret, func(tx *store.Tx) error {
		if _, err := tx.ExpireRaw(id, "observer rollback"); err != nil {
			return err
		}
		return abort
	})
	if !errors.Is(err, abort) || len(events) != 0 {
		t.Fatal("aborted mutation credited", events, err)
	}
	if err := e.readErr(id); err != nil {
		t.Fatal("rollback lost raw", err)
	}
	if err := retention.UpdateForExpiryObserverTest(e.ret, func(tx *store.Tx) error { _, err := tx.ExpireRaw(id, "observer confirmed"); return err }); err != nil {
		t.Fatal(err)
	}
	if len(events) != 1 || events[0].Raw != 1 || events[0].Derived != 0 || events[0].Sequence == 0 || events[0].StartedAt.IsZero() || events[0].CompletedAt.Before(events[0].StartedAt) {
		t.Fatal(events)
	}
	if err := retention.UpdateForExpiryObserverTest(e.ret, func(*store.Tx) error { return nil }); err != nil {
		t.Fatal(err)
	}
	if len(events) != 1 {
		t.Fatal("no-op credited")
	}
}

type uncertainExpiryBackend struct {
	catalog.Backend
	mode atomic.Int32
}

func (b *uncertainExpiryBackend) Update(ctx context.Context, fn func(catalog.Tx) error) error {
	mode := b.mode.Swap(0)
	err := b.Backend.Update(ctx, func(tx catalog.Tx) error {
		if err := fn(tx); err != nil {
			return err
		}
		if mode == 1 {
			return errors.New("simulated commit rejection")
		}
		return nil
	})
	if err == nil && mode == 2 {
		return errors.New("simulated unknown commit reply")
	}
	return err
}
func TestExpiryObserverUnknownReplyGetsNoCreditPostgreSQL(t *testing.T) {
	e := newEnv(t)
	if e.dsn == "" {
		t.Skip("PostgreSQL commit fault wrapper")
	}
	var backend *uncertainExpiryBackend
	e.wrapCatalog = func(b catalog.Backend) catalog.Backend { backend = &uncertainExpiryBackend{Backend: b}; return backend }
	e.reopen()
	var events []retention.ExpiryCommit
	e.ret.SetExpiryObserver(func(v retention.ExpiryCommit) { events = append(events, v) })
	id := e.commit("/observer-unknown", []byte("known committed input"))
	for _, mode := range []int32{1, 2} {
		backend.mode.Store(mode)
		if err := retention.UpdateForExpiryObserverTest(e.ret, func(tx *store.Tx) error { _, err := tx.ExpireRaw(id, "observer commit fault"); return err }); err == nil {
			t.Fatal("fault did not fire", mode)
		}
		if len(events) != 0 {
			t.Fatal("unconfirmed expiry credited", mode, events)
		}
	}
	// Read state confirms the unknown reply actually committed, but recovery
	// must not retroactively place its work in a later measurement interval.
	if err := e.readErr(id); !errors.Is(err, store.ErrExpired) {
		t.Fatal("unknown commit did not persist", err)
	}
	if err := retention.UpdateForExpiryObserverTest(e.ret, func(*store.Tx) error { time.Sleep(time.Millisecond); return nil }); err != nil {
		t.Fatal(err)
	}
	if len(events) != 0 {
		t.Fatal("recovery credited old work", events)
	}
}
