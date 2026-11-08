package store

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/drost-ai/sentry/internal/catalog"
)

type reviewGlobalDrainBackend struct {
	catalog.Backend
	updates atomic.Int32
}

func (b *reviewGlobalDrainBackend) Update(ctx context.Context, fn func(catalog.Tx) error) error {
	b.updates.Add(1)
	return b.Backend.Update(ctx, fn)
}

// These are real-time channel-controlled probes. The proposed runtime drain
// budget is250ms; the1.5s watchdog provides scheduling slack and is not a new
// product latency limit. Runtime code is intentionally unchanged in this copy.
func reviewHoldGlobalFallbackReader(t *testing.T, s *Store) func() {
	t.Helper()
	if s.scopedNative || s.scopedPhysical {
		t.Fatal("fixture must exercise the conservative global fallback")
	}
	// Install after fixture setup so this counts actual attempted collection
	// Update entry, including an attempt rejected before its callback.
	s.db = &reviewGlobalDrainBackend{Backend: s.db}
	entered, leave := make(chan struct{}), make(chan struct{})
	done := make(chan error, 1)
	var once sync.Once
	release := func() { once.Do(func() { close(leave) }) }
	go func() { done <- s.View(func(*Tx) error { close(entered); <-leave; return nil }) }()
	select {
	case <-entered:
	case <-time.After(3 * time.Second):
		t.Fatal("original real Store View was not admitted")
	}
	t.Cleanup(func() {
		release()
		select {
		case err := <-done:
			if err != nil {
				t.Error(err)
			}
		case <-time.After(3 * time.Second):
			t.Error("original reader did not leave")
		}
	})
	return release
}

func reviewFallbackNoEffect(t *testing.T, s *Store, before NativeGroupStatistics, credits, authorized *atomic.Int32) {
	t.Helper()
	spy, ok := s.db.(*reviewGlobalDrainBackend)
	if !ok || spy.updates.Load() != 0 {
		t.Fatal("pre-effect drain failure entered backend Update", ok, spy)
	}
	if credits.Load() != 0 || authorized.Load() != 0 || s.NativeGroupStatistics().Drops != before.Drops {
		t.Fatal("unadmitted collection produced authorization/effect/credit", credits.Load(), authorized.Load(), s.NativeGroupStatistics())
	}
	if err := s.View(func(tx *Tx) error {
		g, err := tx.EvidenceGroup("eg_observed")
		if err != nil {
			return err
		}
		if g == nil || g.RawCollected {
			t.Fatal("drain failure changed collection progress", g)
		}
		native, err := tx.nativeGroups()
		if err != nil {
			return err
		}
		state, found, err := native.GroupState("eg_observed_r")
		if err == nil && (!found || !state.Retired) {
			t.Fatal("drain failure changed native retired header", state, found)
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
}

func TestReviewGlobalFallbackDrainBudgetReopensAdmissionAndRetries(t *testing.T) {
	var credits, authorized atomic.Int32
	s := physicalObservationFixture(t, &Faults{AfterEvidenceGroupPhysical: func(EvidenceGroupPhysical) { credits.Add(1) }})
	releaseOld := reviewHoldGlobalFallbackReader(t, s)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	before := s.NativeGroupStatistics()
	collected := make(chan error, 1)
	began := time.Now()
	go func() {
		collected <- s.CollectEvidenceGroup(ctx, "eg_observed", true, func(*Tx) error { authorized.Add(1); return nil })
	}()
	awaitPayloadExclusive(t, &s.payloads)
	newView := make(chan error, 1)
	go func() { newView <- s.View(func(*Tx) error { return nil }) }()
	// The original admitted snapshot must exclude a physical drop.
	select {
	case err := <-collected:
		t.Fatal("physical collector did not wait for admitted reader", err)
	case <-time.After(20 * time.Millisecond):
	}
	var err error
	select {
	case err = <-collected:
		if ctx.Err() != nil {
			t.Fatal("local drain budget cancelled the caller", ctx.Err())
		}
		if !errors.Is(err, ErrPayloadScopeBusy) || errors.Is(err, ErrNativeCollectionRetry) {
			t.Error("local pre-effect timeout must be no-effect busy", err)
		}
	case <-time.After(1500 * time.Millisecond):
		t.Error("global fallback has no bounded local drain; new traffic remains excluded")
		cancel() // baseline cleanup only; never used to produce a passing result.
		err = <-collected
	}
	t.Logf("collector returned after%s with%v", time.Since(began), err)
	select {
	case err := <-newView:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("new Store View did not resume while original View remains admitted")
	}
	reviewFallbackNoEffect(t, s, before, &credits, &authorized)
	releaseOld()
	retry, stop := context.WithTimeout(context.Background(), 3*time.Second)
	defer stop()
	if err := s.CollectEvidenceGroup(retry, "eg_observed", true, func(*Tx) error { authorized.Add(1); return nil }); err != nil {
		t.Fatal("later retry failed", err)
	}
	if credits.Load() != 1 || authorized.Load() != 1 || s.NativeGroupStatistics().Drops != before.Drops+1 {
		t.Fatal("later retry lacked one confirmed actual drop", credits.Load(), authorized.Load(), s.NativeGroupStatistics())
	}
	if updates := s.db.(*reviewGlobalDrainBackend).updates.Load(); updates != 1 {
		t.Fatal("retry did not use exactly one backend Update", updates)
	}
}

func TestReviewGlobalFallbackDrainPreservesParentCancellation(t *testing.T) {
	var credits, authorized atomic.Int32
	s := physicalObservationFixture(t, &Faults{AfterEvidenceGroupPhysical: func(EvidenceGroupPhysical) { credits.Add(1) }})
	reviewHoldGlobalFallbackReader(t, s)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	before := s.NativeGroupStatistics()
	collected := make(chan error, 1)
	go func() {
		collected <- s.CollectEvidenceGroup(ctx, "eg_observed", true, func(*Tx) error { authorized.Add(1); return nil })
	}()
	awaitPayloadExclusive(t, &s.payloads)
	cancel()
	select {
	case err := <-collected:
		if !errors.Is(err, context.Canceled) || errors.Is(err, ErrPayloadScopeBusy) || errors.Is(err, ErrNativeCollectionRetry) {
			t.Fatal("parent cancellation was reclassified", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("parent cancellation did not stop drain")
	}
	// Check while the original reader remains admitted; cancellation must
	// reopen admission and leave both metadata and native data untouched.
	reviewFallbackNoEffect(t, s, before, &credits, &authorized)
}

func TestReviewGlobalFallbackDrainPreservesEarlierParentDeadline(t *testing.T) {
	var credits, authorized atomic.Int32
	s := physicalObservationFixture(t, &Faults{AfterEvidenceGroupPhysical: func(EvidenceGroupPhysical) { credits.Add(1) }})
	reviewHoldGlobalFallbackReader(t, s)
	// This is a real caller deadline, deliberately earlier than the proposed
	// local250ms limit. Scheduling before gate entry is also a valid no-effect
	// cancellation; no fake clock or internal state expiry is injected.
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	before := s.NativeGroupStatistics()
	err := s.CollectEvidenceGroup(ctx, "eg_observed", true, func(*Tx) error { authorized.Add(1); return nil })
	if !errors.Is(err, context.DeadlineExceeded) || errors.Is(err, ErrPayloadScopeBusy) || errors.Is(err, ErrNativeCollectionRetry) {
		t.Fatal("earlier parent deadline was reclassified as local busy", err)
	}
	reviewFallbackNoEffect(t, s, before, &credits, &authorized)
}
