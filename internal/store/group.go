package store

import (
	"context"
	"errors"
	"runtime/pprof"
	"sync"
	"time"

	"github.com/drost-ai/sentry/internal/catalog"
	"github.com/drost-ai/sentry/internal/catalog/writerdiag"
)

// Group commit (docs/e03-custody-contract.md section 4.4). Concurrent
// UpdateGrouped calls (producer batches of several gateways, blob staging
// rows) are applied by one committer goroutine in a single catalog
// transaction: one sync for the group. Each call runs under its own
// savepoint, so one call's error rolls back only its own writes and is
// returned to that caller alone; a failure of the transaction itself fails
// every call in the group, and nothing of it commits.

const (
	maxGroupCalls = 64
	groupQueue    = 1024
)

type groupCall struct {
	fn       func(*Tx) error
	done     chan error
	queuedAt time.Time
	// class and taken: the call's writer diagnostics class ("" while they
	// are off) and when the committer took it from the queue.
	class         string
	requestedLane catalog.WriteLane
	taken         time.Time
}

// GroupStats are the committer's counters.
type GroupStats struct {
	Groups, Calls uint64
	MaxGroup      int
	MaxQueueWait  time.Duration
}

type grouper struct {
	once   sync.Once
	ch     chan *groupCall
	stop   chan struct{}
	done   chan struct{}
	mu     sync.Mutex
	stats  GroupStats
	sendMu sync.RWMutex // held for reading while sending; Close takes it to stop sends
	closed bool
}

// ErrStoreClosed is returned by a grouped update after Close.
var ErrStoreClosed = errors.New("store is closed")

func (s *Store) startGrouper(g *grouper, lane catalog.WriteLane) {
	g.once.Do(func() {
		g.ch = make(chan *groupCall, groupQueue/s.writerLanes)
		g.stop = make(chan struct{})
		g.done = make(chan struct{})
		go s.runGrouper(g, lane)
	})
}

// UpdateGrouped runs fn in a read-write transaction shared with concurrent
// callers. fn follows the rules of Update and must leave the transaction
// usable after returning an error (its writes are rolled back to its
// savepoint).
func (s *Store) UpdateGrouped(fn func(*Tx) error) error {
	return s.UpdateGroupedLane(catalog.LaneControl, fn)
}
func (s *Store) UpdateGroupedLane(lane catalog.WriteLane, fn func(*Tx) error) error {
	if !lane.Valid() {
		return errors.New("invalid catalog writer lane")
	}
	requestedLane := lane
	if s.writerLanes != 3 {
		lane = catalog.LaneControl
	}
	g := &s.groups[lane]
	finish, opErr := s.operation()
	if opErr != nil {
		return opErr
	}
	defer finish()
	c := &groupCall{fn: fn, done: make(chan error, 1), queuedAt: time.Now(), requestedLane: requestedLane}
	if writerdiag.Enabled() {
		c.class = writerdiag.Caller(1)
	}
	g.sendMu.RLock()
	if g.closed {
		g.sendMu.RUnlock()
		return ErrStoreClosed
	}
	s.startGrouper(g, lane)
	g.ch <- c
	g.sendMu.RUnlock()
	return <-c.done
}

func (s *Store) runGrouper(g *grouper, lane catalog.WriteLane) {
	defer close(g.done)
	for {
		var calls []*groupCall
		select {
		case c := <-g.ch:
			calls = append(calls, c.take())
		case <-g.stop:
			// Drain what was queued before Close.
			for {
				select {
				case c := <-g.ch:
					s.commitGroup(g, lane, []*groupCall{c})
				default:
					return
				}
			}
		}
	drain:
		for len(calls) < maxGroupCalls {
			select {
			case c := <-g.ch:
				calls = append(calls, c.take())
			default:
				break drain
			}
		}
		s.commitGroup(g, lane, calls)
	}
}

// take records how long the call waited for the committer.
func (c *groupCall) take() *groupCall {
	if c.class != "" {
		c.taken = time.Now()
		writerdiag.Record(c.class, writerdiag.PhaseQueueArrival, c.taken.Sub(c.queuedAt))
	}
	return c
}

func (s *Store) commitGroup(g *grouper, lane catalog.WriteLane, calls []*groupCall) {
	defer s.enterTx()()
	results := make([]error, len(calls))
	start := time.Now()
	class := ""
	if writerdiag.Enabled() {
		class = writerdiag.ClassGroup
	}
	admissionLane := lane
	if s.writerLanes == 1 {
		for _, c := range calls {
			if c.requestedLane == catalog.LaneIngest {
				admissionLane = catalog.LaneIngest
				break
			}
		}
	}
	_, err := s.updateLane(admissionLane, class, func(tx *Tx) error {
		for i, c := range calls {
			if c.class == "" {
				sp := tx.Savepoint()
				results[i] = c.fn(tx)
				if tx.err != nil {
					return tx.err // a backend failure fails the whole group
				}
				if results[i] != nil {
					tx.RollbackTo(sp)
				}
				continue
			}
			began, reads, writes := time.Now(), tx.breads, tx.Writes()
			writerdiag.Record(c.class, writerdiag.PhaseQueueWriter, began.Sub(c.taken))
			writerdiag.Count(c.class, writerdiag.CountGroupCalls, 1)
			sp := tx.Savepoint()
			pprof.Do(context.Background(), pprof.Labels("writer_class", c.class), func(context.Context) { results[i] = c.fn(tx) })
			writerdiag.Record(c.class, writerdiag.PhaseCallback, time.Since(began))
			writerdiag.Count(c.class, writerdiag.CountReads, uint64(tx.breads-reads))
			writerdiag.Count(c.class, writerdiag.CountWrites, uint64(max(0, tx.Writes()-writes)))
			if tx.err != nil {
				return tx.err // a backend failure fails the whole group
			}
			if results[i] != nil {
				rolled := time.Now()
				tx.RollbackTo(sp)
				writerdiag.Record(c.class, writerdiag.PhaseRollback, time.Since(rolled))
				writerdiag.Count(c.class, writerdiag.CountRollbacks, 1)
			}
		}
		return nil
	})
	g.mu.Lock()
	g.stats.Groups++
	g.stats.Calls += uint64(len(calls))
	if len(calls) > g.stats.MaxGroup {
		g.stats.MaxGroup = len(calls)
	}
	for _, c := range calls {
		if w := start.Sub(c.queuedAt); w > g.stats.MaxQueueWait {
			g.stats.MaxQueueWait = w
		}
	}
	g.mu.Unlock()
	for i, c := range calls {
		if err != nil {
			c.done <- err
		} else {
			c.done <- results[i]
		}
	}
}

// GroupCommitStats reports the group committer's counters.
func (s *Store) GroupCommitStats() GroupStats {
	var total GroupStats
	for i := range s.groups {
		g := &s.groups[i]
		g.mu.Lock()
		total.Groups += g.stats.Groups
		total.Calls += g.stats.Calls
		total.MaxGroup = max(total.MaxGroup, g.stats.MaxGroup)
		total.MaxQueueWait = max(total.MaxQueueWait, g.stats.MaxQueueWait)
		g.mu.Unlock()
	}
	return total
}

func (s *Store) stopGrouper() {
	for i := range s.groups {
		s.stopGroup(&s.groups[i])
	}
}
func (s *Store) stopGroup(g *grouper) {
	g.sendMu.Lock()
	g.closed = true
	g.sendMu.Unlock()
	if g.ch == nil {
		return
	}
	close(g.stop)
	<-g.done
}
