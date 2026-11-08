package store

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/drost-ai/sentry/internal/catalog"
	"github.com/drost-ai/sentry/internal/contract"
)

type reviewPhysicalPanicBackend struct {
	catalog.Backend
	mode atomic.Int32
}

func (b *reviewPhysicalPanicBackend) Update(ctx context.Context, fn func(catalog.Tx) error) error {
	mode := b.mode.Swap(0)
	err := b.Backend.Update(ctx, func(tx catalog.Tx) error {
		if err := fn(tx); err != nil {
			return err
		}
		if mode == 1 {
			panic("review physical precommit panic")
		}
		return nil
	})
	if err == nil && mode == 2 {
		panic("review physical postcommit panic")
	}
	return err
}
func TestReviewPhysicalRecoveredPanicGetsNoCredit(t *testing.T) {
	for _, mode := range []int32{1, 2} {
		t.Run(map[int32]string{1: "before_commit", 2: "after_commit"}[mode], func(t *testing.T) {
			var events []EvidenceGroupPhysical
			s := physicalObservationFixture(t, &Faults{AfterEvidenceGroupPhysical: func(v EvidenceGroupPhysical) { events = append(events, v) }})
			backend := &reviewPhysicalPanicBackend{Backend: s.db}
			s.db = backend
			backend.mode.Store(mode)
			var recovered any
			func() {
				defer func() { recovered = recover() }()
				_ = s.CollectEvidenceGroup(context.Background(), "eg_observed", true, func(*Tx) error { return nil })
			}()
			if recovered == nil || len(events) != 0 {
				t.Fatal("panic absent or credited", recovered, events)
			}
			if err := s.View(func(tx *Tx) error {
				g, err := tx.EvidenceGroup("eg_observed")
				if err == nil && g.RawCollected != (mode == 2) {
					t.Fatal("wrong durable outcome", g.RawCollected, mode)
				}
				return err
			}); err != nil {
				t.Fatal(err)
			}
			if err := s.CollectEvidenceGroup(context.Background(), "eg_observed", true, func(*Tx) error { return nil }); err != nil {
				t.Fatal(err)
			}
			if (mode == 1 && len(events) != 1) || (mode == 2 && len(events) != 0) {
				t.Fatal("retry/no-op credited wrong attempt", events)
			}
		})
	}
}

type reviewPhysicalRetryBackend struct {
	catalog.Backend
	retry atomic.Bool
}

func (b *reviewPhysicalRetryBackend) Update(ctx context.Context, fn func(catalog.Tx) error) error {
	if !b.retry.Swap(false) {
		return b.Backend.Update(ctx, fn)
	}
	sentinel := errors.New("review first attempt rollback")
	err := b.Backend.Update(ctx, func(tx catalog.Tx) error {
		if err := fn(tx); err != nil {
			return err
		}
		return sentinel
	})
	if !errors.Is(err, sentinel) {
		return err
	}
	return b.Backend.Update(ctx, fn)
}
func TestReviewPhysicalRetryUsesFinalAttemptMetadata(t *testing.T) {
	var events []EvidenceGroupPhysical
	s := physicalObservationFixture(t, &Faults{AfterEvidenceGroupPhysical: func(v EvidenceGroupPhysical) { events = append(events, v) }})
	backend := &reviewPhysicalRetryBackend{Backend: s.db}
	s.db = backend
	backend.retry.Store(true)
	attempts := 0
	err := s.CollectEvidenceGroup(context.Background(), "eg_observed", true, func(tx *Tx) error {
		attempts++
		if attempts != 1 {
			return nil
		}
		g, err := tx.EvidenceGroup("eg_observed")
		if err != nil {
			return err
		}
		// Fault-only uncommitted metadata distinguishes the rolled-back attempt.
		g.Count, g.Target, g.Kind = 99, "wrong-target", contract.SensorProcessExec
		return tx.Put("evidence_groups", g.ID, g)
	})
	if err != nil {
		t.Fatal(err)
	}
	if attempts != 2 || len(events) != 1 || events[0].Members != 2 || events[0].Target != binding.Target || events[0].Kind != contract.SensorLogFragment || events[0].Drops != 1 {
		t.Fatal("stale attempt metadata observed", attempts, events)
	}
}

func TestReviewPhysicalObserverRunsAfterOperationFinish(t *testing.T) {
	entered, release := make(chan struct{}), make(chan struct{})
	var once sync.Once
	unblock := func() { once.Do(func() { close(release) }) }
	defer unblock()
	s := physicalObservationFixture(t, &Faults{AfterEvidenceGroupPhysical: func(EvidenceGroupPhysical) { close(entered); <-release }})
	done := make(chan error, 1)
	go func() {
		done <- s.CollectEvidenceGroup(context.Background(), "eg_observed", true, func(*Tx) error { return nil })
	}()
	select {
	case <-entered:
	case <-time.After(5 * time.Second):
		t.Fatal("observer did not start")
	}
	closed := make(chan error, 1)
	go func() { closed <- s.Close() }()
	select {
	case err := <-closed:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Store.Close still waits for lifecycle operation during observer")
	}
	unblock()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}
