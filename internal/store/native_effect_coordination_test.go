package store

import (
	"context"
	"errors"
	"testing"
	"time"
)

func waitGeneralCollector(t *testing.T, p *payloadScope) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	for {
		p.mu.Lock()
		waiting := p.generalWaiters > 0
		if p.changed == nil {
			p.changed = make(chan struct{})
		}
		changed := p.changed
		p.mu.Unlock()
		if waiting {
			return
		}
		select {
		case <-ctx.Done():
			t.Fatal("general collector did not register", ctx.Err())
		case <-changed:
		}
	}
}

func TestNativeEffectCoordinationDoesNotDrainLiveTransactions(t *testing.T) {
	var p payloadScope
	old, err := p.shared(t.Context(), false)
	if err != nil {
		t.Fatal(err)
	}
	native, err := p.nativeEffect(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer old()
	defer native()
	type resultValue struct {
		end func()
		err error
	}
	result := make(chan resultValue, 1)
	go func() {
		end, err := p.collect(t.Context())
		result <- resultValue{end, err}
	}()
	waitGeneralCollector(t, &p)
	p.mu.Lock()
	exclusive := p.exclusive
	p.mu.Unlock()
	if exclusive {
		t.Fatal("general collector blocked traffic while waiting for native effect")
	}
	later, err := p.shared(t.Context(), false)
	if err != nil {
		t.Fatal("unrelated later view blocked", err)
	}
	if _, err := p.nativeEffect(t.Context()); !errors.Is(err, ErrPayloadScopeBusy) {
		t.Fatal("new native effects starved waiting general collector", err)
	}
	if _, err := p.collectArchive(t.Context()); !errors.Is(err, ErrPayloadScopeBusy) {
		t.Fatal("new archive collection starved waiting general collector", err)
	}
	old()
	later()
	native()
	select {
	case end := <-result:
		if end.err != nil {
			t.Fatal(end.err)
		}
		if end.end == nil {
			t.Fatal("no admitted collector")
		}
		end.end()
	case <-time.After(5 * time.Second):
		t.Fatal("general collector did not progress")
	}
}

func TestNativeEffectCoordinationCancellationAndIndependentArchive(t *testing.T) {
	var p payloadScope
	native, err := p.nativeEffect(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() { _, err := p.collect(ctx); done <- err }()
	waitGeneralCollector(t, &p)
	cancel()
	if err := <-done; !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	second, err := p.nativeEffect(t.Context())
	if err != nil {
		t.Fatal("cancelled waiter blocked later native effect", err)
	}
	second()
	archive, err := p.collectArchive(t.Context())
	if err != nil {
		t.Fatal("independent archive collection blocked", err)
	}
	snapshot := make(chan func(), 1)
	go func() {
		end, err := p.shared(t.Context(), true)
		if err != nil {
			t.Error(err)
		}
		snapshot <- end
	}()
	archive()
	select {
	case end := <-snapshot:
		if end != nil {
			end()
		}
		t.Fatal("backup crossed active native effect")
	default:
	}
	native()
	select {
	case end := <-snapshot:
		if end == nil {
			t.Fatal("backup admission failed")
		}
		if _, err := p.nativeEffect(t.Context()); !errors.Is(err, ErrPayloadScopeBusy) {
			t.Fatal("native effect crossed backup", err)
		}
		end()
	case <-time.After(5 * time.Second):
		t.Fatal("backup did not resume")
	}
}
