package store

import (
	"context"
	"errors"
	"github.com/drost-ai/sentry/internal/catalog"
	"github.com/drost-ai/sentry/internal/catalog/writerdiag"
	"sync"
	"time"
)

// ErrPayloadScopeBusy means physical collection was not admitted because a
// reader, backup or another collector still owns the scope. No physical effect
// was started; lifecycle workers may continue independent candidates and retry.
var ErrPayloadScopeBusy = errors.New("payload storage scope is busy")

var errPayloadScopeBusy = ErrPayloadScopeBusy

// ViewArchivePayload resolves a remote archive payload in one catalog snapshot
// and pins remote collection until release. Native collection needs only the
// catalog snapshot, not the remote stream. The callback must not open another
// Store transaction. The returned release is idempotent and must be called on
// every path, including stream errors and abandonment. No database transaction
// or writer is retained after this method returns.
func (s *Store) ViewArchivePayload(ctx context.Context, resolve func(*Tx) error) (release func(), err error) {
	if resolve == nil {
		return nil, errors.New("payload read requires a resolver")
	}
	finish, err := s.operation()
	if err != nil {
		return nil, err
	}
	leave, err := s.payloads.archiveReader(ctx)
	if err != nil {
		finish()
		return nil, err
	}
	var once sync.Once
	release = func() { once.Do(func() { leave(); finish() }) }
	keep := false
	defer func() {
		if !keep {
			release()
			release = nil
		}
	}()
	endTx := s.enterTx()
	defer endTx()
	err = s.viewContext(ctx, resolve)
	keep = err == nil
	return release, err
}

// payloadScope fences filesystem collection from catalog snapshots that may
// still resolve an immutable payload location. It never owns the DB writer.
// Long backup snapshots postpone collection instead of blocking new traffic.
// DirectoryReservation supplies cross-process exclusion; this gate is local.
type payloadScope struct {
	mu                            sync.Mutex
	changed                       chan struct{}
	transactions, snapshots       int
	nativeEffects, generalWaiters int
	exclusive                     bool
	archiveCollect                bool
	epoch                         uint64
	readers                       map[uint64]int
}

// A remote stream can outlive its catalog snapshot. It must delay remote
// deletion, but cannot delay native DDL: a caller may legitimately open another
// Store transaction while streaming, and that transaction would otherwise wait
// behind native collection waiting for the same caller's stream. The ordinary
// viewContext scope separately pins the resolving catalog snapshot itself.
func (p *payloadScope) archiveReader(ctx context.Context) (func(), error) {
	p.mu.Lock()
	if err := ctx.Err(); err != nil {
		p.mu.Unlock()
		return nil, err
	}
	if p.readers == nil {
		p.readers = map[uint64]int{}
	}
	epoch := p.epoch
	p.readers[epoch]++
	p.mu.Unlock()
	var once sync.Once
	return func() {
		once.Do(func() {
			p.mu.Lock()
			p.readers[epoch]--
			if p.readers[epoch] == 0 {
				delete(p.readers, epoch)
			}
			p.signal()
			p.mu.Unlock()
		})
	}, nil
}

func (p *payloadScope) signal() {
	if p.changed != nil {
		close(p.changed)
		p.changed = nil
	}
}
func (p *payloadScope) shared(ctx context.Context, snapshot bool) (func(), error) {
	p.mu.Lock()
	for p.exclusive || snapshot && (p.archiveCollect || p.nativeEffects > 0 || p.generalWaiters > 0) {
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
		if p.readers == nil {
			p.readers = map[uint64]int{}
		}
		p.readers[p.epoch]++
	}
	epoch := p.epoch
	p.mu.Unlock()
	var once sync.Once
	return func() {
		once.Do(func() {
			p.mu.Lock()
			if snapshot {
				p.snapshots--
			} else {
				p.transactions--
				p.readers[epoch]--
				if p.readers[epoch] == 0 {
					delete(p.readers, epoch)
				}
			}
			p.signal()
			p.mu.Unlock()
		})
	}, nil
}
func (p *payloadScope) collect(ctx context.Context) (func(), error) {
	p.mu.Lock()
	if p.exclusive || p.archiveCollect || p.snapshots > 0 {
		p.mu.Unlock()
		return nil, errPayloadScopeBusy
	}
	if err := ctx.Err(); err != nil {
		p.mu.Unlock()
		return nil, err
	}
	// Prefer a waiting general collector over NEW native effects, while live
	// transactions continue until the short native effects have finished.
	p.generalWaiters++
	p.signal()
	for p.nativeEffects > 0 {
		ch := p.changed
		if ch == nil {
			ch = make(chan struct{})
			p.changed = ch
		}
		p.mu.Unlock()
		select {
		case <-ctx.Done():
			p.mu.Lock()
			p.generalWaiters--
			p.signal()
			p.mu.Unlock()
			return nil, ctx.Err()
		case <-ch:
		}
		p.mu.Lock()
	}
	p.generalWaiters--
	if p.exclusive || p.archiveCollect || p.snapshots > 0 {
		p.signal()
		p.mu.Unlock()
		return nil, errPayloadScopeBusy
	}
	if err := ctx.Err(); err != nil {
		p.signal()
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

// collectArchive waits only for readers admitted at or before this boundary.
// Its caller must already have committed irreversible logical retirement:
// later readers may enter, but cannot resolve the retired routine payload.
// Native DDL and general file GC retain collect's conservative exclusion.
// Backups neither cross the boundary nor prolong a collector already waiting.
func (p *payloadScope) collectArchive(ctx context.Context) (func(), error) {
	p.mu.Lock()
	if p.exclusive || p.archiveCollect || p.snapshots > 0 || p.generalWaiters > 0 {
		p.mu.Unlock()
		return nil, errPayloadScopeBusy
	}
	if err := ctx.Err(); err != nil {
		p.mu.Unlock()
		return nil, err
	}
	if p.epoch == ^uint64(0) {
		p.mu.Unlock()
		return nil, errors.New("payload reader epoch exhausted")
	}
	boundary := p.epoch
	p.epoch++
	p.archiveCollect = true
	older := func() bool {
		for epoch, n := range p.readers {
			if epoch <= boundary && n > 0 {
				return true
			}
		}
		return false
	}
	for older() {
		if p.changed == nil {
			p.changed = make(chan struct{})
		}
		ch := p.changed
		p.mu.Unlock()
		select {
		case <-ctx.Done():
			p.mu.Lock()
			p.archiveCollect = false
			p.signal()
			p.mu.Unlock()
			return nil, ctx.Err()
		case <-ch:
		}
		p.mu.Lock()
	}
	p.mu.Unlock()
	var once sync.Once
	return func() { once.Do(func() { p.mu.Lock(); p.archiveCollect = false; p.signal(); p.mu.Unlock() }) }, nil
}

// nativeEffect coordinates short DB-only collection effects with general file
// GC and backups. Actual native readers are drained by nativeReaderScope; this
// gate never drains or blocks ordinary transactions. Remote archive collection
// has its own reader lifetime and irreversible retirement and may run alongside
// a DB-only truncate. No callback here may create new payload references.
func (p *payloadScope) nativeEffect(ctx context.Context) (func(), error) {
	p.mu.Lock()
	if p.exclusive || p.snapshots > 0 || p.generalWaiters > 0 {
		p.mu.Unlock()
		return nil, errPayloadScopeBusy
	}
	if err := ctx.Err(); err != nil {
		p.mu.Unlock()
		return nil, err
	}
	p.nativeEffects++
	p.mu.Unlock()
	var once sync.Once
	return func() { once.Do(func() { p.mu.Lock(); p.nativeEffects--; p.signal(); p.mu.Unlock() }) }, nil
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

// CollectArchiveEffect requires an already dispatched irreversible exact-version
// retirement. It drains earlier readers, excludes backups, and rechecks that
// intent before external I/O outside a retryable transaction. Later ordinary
// transactions keep running; current routine retrieval refuses retired records.
// authorize must check the current worker and exact dispatched intent; effect
// must not enter Store. Native physical collection keeps its stricter gate.
func (s *Store) CollectArchiveEffect(ctx context.Context, authorize func(*Tx) error, effect func() error) error {
	if authorize == nil || effect == nil {
		return errors.New("archive collection requires authorization and effect")
	}
	end, err := s.operation()
	if err != nil {
		return err
	}
	defer end()
	wait := time.Now()
	release, err := s.payloads.collectArchive(ctx)
	if err != nil {
		return err
	}
	defer release()
	writerdiag.Record(writerdiag.ClassRetentionOther, "archive_reader_wait", time.Since(wait))
	return func() error {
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
	}()
}
