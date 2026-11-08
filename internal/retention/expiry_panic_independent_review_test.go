package retention_test

import (
	"context"
	"errors"
	"path/filepath"
	"sync/atomic"
	"testing"

	"github.com/drost-ai/sentry/internal/catalog"
	"github.com/drost-ai/sentry/internal/catalog/boltcat"
	"github.com/drost-ai/sentry/internal/retention"
	"github.com/drost-ai/sentry/internal/store"
)

type reviewExpiryPanicBackend struct {
	catalog.Backend
	mode atomic.Int32
}

func (b *reviewExpiryPanicBackend) Update(ctx context.Context, fn func(catalog.Tx) error) error {
	mode := b.mode.Swap(0)
	err := b.Backend.Update(ctx, func(tx catalog.Tx) error {
		if err := fn(tx); err != nil {
			return err
		}
		if mode == 1 {
			panic("review panic before commit")
		}
		return nil
	})
	if err == nil && mode == 2 {
		panic("review panic after commit")
	}
	return err
}

func TestReviewExpiryRecoveredPanicGetsNoCredit(t *testing.T) {
	for _, mode := range []int32{1, 2} {
		t.Run(map[int32]string{1: "before_commit", 2: "after_commit"}[mode], func(t *testing.T) {
			e := newEnv(t)
			id := e.commit("/recovered-panic", []byte("confirmed original bytes"))
			var backend *reviewExpiryPanicBackend
			e.wrapCatalog = func(b catalog.Backend) catalog.Backend {
				backend = &reviewExpiryPanicBackend{Backend: b}
				return backend
			}
			if e.dsn != "" {
				e.reopen()
			} else {
				// env's wrapCatalog seam applies to explicit catalogs only.
				// Reopen the real bbolt file explicitly for this fault wrapper.
				if err := e.st.Close(); err != nil {
					t.Fatal(err)
				}
				b, err := boltcat.Open(filepath.Join(e.dir, "catalog.db"))
				if err != nil {
					t.Fatal(err)
				}
				backend = &reviewExpiryPanicBackend{Backend: b}
				e.st, err = store.Open(store.Options{Dir: e.dir, KeyFile: e.keyFile, Installation: inst, Catalog: backend, Clock: e.now})
				if err != nil {
					t.Fatal(err)
				}
				e.ret = retention.New(e.st, e.arch, nil)
			}
			var events []retention.ExpiryCommit
			e.ret.SetExpiryObserver(func(v retention.ExpiryCommit) { events = append(events, v) })
			backend.mode.Store(mode)
			var recovered any
			func() {
				defer func() { recovered = recover() }()
				_ = retention.UpdateForExpiryObserverTest(e.ret, func(tx *store.Tx) error { _, err := tx.ExpireRaw(id, "recovered panic review"); return err })
			}()
			if recovered == nil {
				t.Fatal("panic not injected")
			}
			if len(events) != 0 {
				t.Fatal("recovered panic credited an unconfirmed return", events)
			}
			err := e.readErr(id)
			if mode == 1 && err != nil {
				t.Fatal("precommit panic did not roll back", err)
			}
			if mode == 2 && !errors.Is(err, store.ErrExpired) {
				t.Fatal("postcommit panic did not persist", err)
			}
		})
	}
}
