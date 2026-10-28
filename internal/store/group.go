package store

import (
	"errors"
	"sync"
	"time"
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

func (s *Store) startGrouper() {
	s.group.once.Do(func() {
		s.group.ch = make(chan *groupCall, groupQueue)
		s.group.stop = make(chan struct{})
		s.group.done = make(chan struct{})
		go s.runGrouper()
	})
}

// UpdateGrouped runs fn in a read-write transaction shared with concurrent
// callers. fn follows the rules of Update and must leave the transaction
// usable after returning an error (its writes are rolled back to its
// savepoint).
func (s *Store) UpdateGrouped(fn func(*Tx) error) error {
	c := &groupCall{fn: fn, done: make(chan error, 1), queuedAt: time.Now()}
	s.group.sendMu.RLock()
	if s.group.closed {
		s.group.sendMu.RUnlock()
		return ErrStoreClosed
	}
	s.startGrouper()
	s.group.ch <- c
	s.group.sendMu.RUnlock()
	return <-c.done
}

func (s *Store) runGrouper() {
	defer close(s.group.done)
	for {
		var calls []*groupCall
		select {
		case c := <-s.group.ch:
			calls = append(calls, c)
		case <-s.group.stop:
			// Drain what was queued before Close.
			for {
				select {
				case c := <-s.group.ch:
					s.commitGroup([]*groupCall{c})
				default:
					return
				}
			}
		}
	drain:
		for len(calls) < maxGroupCalls {
			select {
			case c := <-s.group.ch:
				calls = append(calls, c)
			default:
				break drain
			}
		}
		s.commitGroup(calls)
	}
}

func (s *Store) commitGroup(calls []*groupCall) {
	results := make([]error, len(calls))
	start := time.Now()
	err := s.Update(func(tx *Tx) error {
		for i, c := range calls {
			sp := tx.Savepoint()
			results[i] = c.fn(tx)
			if tx.err != nil {
				return tx.err // a backend failure fails the whole group
			}
			if results[i] != nil {
				tx.RollbackTo(sp)
			}
		}
		return nil
	})
	s.group.mu.Lock()
	s.group.stats.Groups++
	s.group.stats.Calls += uint64(len(calls))
	if len(calls) > s.group.stats.MaxGroup {
		s.group.stats.MaxGroup = len(calls)
	}
	for _, c := range calls {
		if w := start.Sub(c.queuedAt); w > s.group.stats.MaxQueueWait {
			s.group.stats.MaxQueueWait = w
		}
	}
	s.group.mu.Unlock()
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
	s.group.mu.Lock()
	defer s.group.mu.Unlock()
	return s.group.stats
}

func (s *Store) stopGrouper() {
	s.group.sendMu.Lock()
	s.group.closed = true
	s.group.sendMu.Unlock()
	if s.group.ch == nil {
		return
	}
	close(s.group.stop)
	<-s.group.done
}
