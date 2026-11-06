package store

import (
	"context"
	"errors"
	"sync"
)

var errPayloadScopeBusy = errors.New("payload storage scope is busy")

// payloadScope fences filesystem collection from catalog snapshots that may
// still resolve an immutable payload location. It never owns the DB writer.
// Long backup snapshots postpone collection instead of blocking new traffic.
// DirectoryReservation supplies cross-process exclusion; this gate is local.
type payloadScope struct {
	mu                      sync.Mutex
	changed                 chan struct{}
	transactions, snapshots int
	exclusive               bool
}

func (p *payloadScope) signal() {
	if p.changed != nil {
		close(p.changed)
		p.changed = nil
	}
}
func (p *payloadScope) shared(ctx context.Context, snapshot bool) (func(), error) {
	p.mu.Lock()
	for p.exclusive {
		if p.changed == nil {
			p.changed = make(chan struct{})
		}
		ch := p.changed
		p.mu.Unlock()
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-ch:
		}
		p.mu.Lock()
	}
	if err := ctx.Err(); err != nil {
		p.mu.Unlock()
		return nil, err
	}
	if snapshot {
		p.snapshots++
	} else {
		p.transactions++
	}
	p.mu.Unlock()
	var once sync.Once
	return func() {
		once.Do(func() {
			p.mu.Lock()
			if snapshot {
				p.snapshots--
			} else {
				p.transactions--
			}
			p.signal()
			p.mu.Unlock()
		})
	}, nil
}
func (p *payloadScope) collect(ctx context.Context) (func(), error) {
	p.mu.Lock()
	if p.exclusive || p.snapshots > 0 {
		p.mu.Unlock()
		return nil, errPayloadScopeBusy
	}
	if err := ctx.Err(); err != nil {
		p.mu.Unlock()
		return nil, err
	}
	p.exclusive = true
	for p.transactions > 0 {
		if p.changed == nil {
			p.changed = make(chan struct{})
		}
		ch := p.changed
		p.mu.Unlock()
		select {
		case <-ctx.Done():
			p.mu.Lock()
			p.exclusive = false
			p.signal()
			p.mu.Unlock()
			return nil, ctx.Err()
		case <-ch:
		}
		p.mu.Lock()
	}
	p.mu.Unlock()
	var once sync.Once
	return func() { once.Do(func() { p.mu.Lock(); p.exclusive = false; p.signal(); p.mu.Unlock() }) }, nil
}

// withPayloadCollection runs filesystem work only, after existing catalog
// transactions drain and before new ones enter. fn must never call Store
// transaction methods. Authorization and completion use ordinary transactions
// outside this callback; current references and exact versions still govern GC.
func (s *Store) withPayloadCollection(ctx context.Context, fn func() error) error {
	end, err := s.operation()
	if err != nil {
		return err
	}
	defer end()
	release, err := s.payloads.collect(ctx)
	if err != nil {
		return err
	}
	defer release()
	return fn()
}
