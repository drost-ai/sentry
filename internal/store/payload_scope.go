package store

import (
	"context"
	"errors"
	"github.com/drost-ai/sentry/internal/catalog"
	"github.com/drost-ai/sentry/internal/catalog/writerdiag"
	"sync"
	"time"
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

// CollectArchiveEffect drains/pins the same readers and backups as native
// collection, rechecks a dispatched exact-version intent, then performs only
// external I/O outside a retryable transaction. effect must not enter Store.
func (s *Store) CollectArchiveEffect(ctx context.Context, authorize func(*Tx) error, effect func() error) error {
	if authorize == nil || effect == nil {
		return errors.New("archive collection requires authorization and effect")
	}
	return s.withPayloadCollection(ctx, func() error {
		var started time.Time
		guardContext := writerdiag.WithClass(catalog.WithWriteLane(ctx, catalog.LaneRetention), writerdiag.ClassRetentionOther)
		if err := s.db.Update(guardContext, func(raw catalog.Tx) error {
			started = time.Now()
			tx := newTx(s, raw)
			if err := authorize(tx); err != nil {
				return err
			}
			if tx.Writes() != 0 || len(tx.onCommit) != 0 {
				return errors.New("archive collection guard must be read-only")
			}
			return tx.err
		}); err != nil {
			return err
		}
		s.commits.Add(1)
		s.writerNanos.Add(int64(time.Since(started)))
		return effect()
	})
}
