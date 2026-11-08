package store

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"
)

func nativeTicket(t *testing.T, scope *nativeReaderScope) *nativeReadTicket {
	t.Helper()
	ticket, err := scope.begin()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(ticket.release)
	return ticket
}

func waitNativeClosing(t *testing.T, scope *nativeReaderScope, key nativeResource) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	for {
		scope.mu.Lock()
		closing := scope.closing[key]
		changed := scope.changedLocked()
		scope.mu.Unlock()
		if closing {
			return
		}
		select {
		case <-changed:
		case <-ctx.Done():
			t.Fatal("collector did not close its resource", ctx.Err())
		}
	}
}

func TestNativeScopeWaitsOnlyForItsActualResource(t *testing.T) {
	var scope nativeReaderScope
	a, b := nativeResource{"a", 1, 1}, nativeResource{"b", 2, 1}
	old := nativeTicket(t, &scope)
	if err := old.pin(a); err != nil {
		t.Fatal(err)
	}
	result := make(chan func(bool), 1)
	go func() {
		finish, err := scope.collect(t.Context(), a)
		if err != nil {
			t.Error(err)
		}
		result <- finish
	}()
	waitNativeClosing(t, &scope, a)
	later := nativeTicket(t, &scope)
	if err := later.pin(b); err != nil {
		t.Fatal("unrelated later reader blocked", err)
	}
	if err := later.pin(a); !errors.Is(err, errNativeSnapshotExpired) {
		t.Fatal("late access did not explicitly expire", err)
	}
	select {
	case <-result:
		t.Fatal("collection crossed actual resource reader")
	default:
	}
	// Existing readers may keep using already-pinned immutable bytes while the
	// collector waits. Unrelated pins must not prolong the eventual collection.
	if err := old.pin(a); err != nil {
		t.Fatal(err)
	}
	old.release()
	var finish func(bool)
	select {
	case finish = <-result:
	case <-time.After(5 * time.Second):
		t.Fatal("unrelated pin prolonged collection")
	}
	if finish == nil {
		t.Fatal("missing collector completion")
	}
	finish(true)
	finish(false) // one terminal outcome, even with an erroneous duplicate call
	retry, err := scope.collect(t.Context(), a)
	if err != nil {
		t.Fatal("fenced binding prevented an authorized cleanup retry", err)
	}
	retry(true)
	if len(scope.fences) != 1 || len(scope.retired) != 1 {
		t.Fatal("retry duplicated a fence")
	}
	if err := later.pin(a); !errors.Is(err, errNativeSnapshotExpired) {
		t.Fatal("completed resource became readable", err)
	}
	reused := nativeTicket(t, &scope)
	if err := reused.pin(nativeResource{"replacement", 1, 2}); err != nil {
		t.Fatal("prior slot generation blocked its replacement", err)
	}
}

func TestNativeScopeCancellationAndFailedEffectReleaseClosing(t *testing.T) {
	var scope nativeReaderScope
	key := nativeResource{"a", 1, 1}
	old := nativeTicket(t, &scope)
	if err := old.pin(key); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	result := make(chan error, 1)
	go func() { _, err := scope.collect(ctx, key); result <- err }()
	waitNativeClosing(t, &scope, key)
	cancel()
	if err := <-result; !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	later := nativeTicket(t, &scope)
	if err := later.pin(key); err != nil {
		t.Fatal("cancelled collector left a closing fence", err)
	}
	old.release()
	later.release()
	finish, err := scope.collect(t.Context(), key)
	if err != nil {
		t.Fatal(err)
	}
	finish(false)
	if err := nativeTicket(t, &scope).pin(key); err != nil {
		t.Fatal("rolled-back effect installed a retirement fence", err)
	}
}

func TestNativeScopeBackupAndFenceMemoryBounds(t *testing.T) {
	var scope nativeReaderScope
	old := nativeTicket(t, &scope)
	end, err := scope.snapshot(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := scope.collect(t.Context(), nativeResource{"a", 1, 1}); !errors.Is(err, ErrPayloadScopeBusy) {
		t.Fatal("collection crossed a backup", err)
	}
	end()
	end()
	for i := range nativeFenceLimit + 2 {
		finish, err := scope.collect(t.Context(), nativeResource{fmt.Sprint(i), 0, uint64(i + 1)})
		if err != nil {
			t.Fatal(err)
		}
		finish(true)
	}
	if len(scope.retired) != nativeFenceLimit || len(scope.fences) != nativeFenceLimit {
		t.Fatal("retirement fence memory grew unbounded", len(scope.retired), len(scope.fences))
	}
	// Once a detailed fence is forgotten, an old snapshot must fail explicitly
	// on a first pin. It cannot silently rediscover collected storage as empty.
	if err := old.pin(nativeResource{"0", 0, 1}); !errors.Is(err, errNativeSnapshotExpired) {
		t.Fatal("fence eviction admitted old snapshot", err)
	}
	if err := nativeTicket(t, &scope).pin(nativeResource{"new", 0, 99999}); err != nil {
		t.Fatal("fence pruning blocked a new snapshot", err)
	}
}
