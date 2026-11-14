package store

import (
	"context"
	"errors"
	"sync"
)

// This primitive is not yet wired into Store or native backends. A backend
// must invoke pin before every physical group read in its snapshot, and callers
// must propagate expiration as an error, never absence. Backups must hold the
// global snapshot pin. Integration requires both-backend lock/transaction tests.
var errNativeSnapshotExpired = errors.New("native group snapshot expired")

// IsReadSnapshotExpired reports that a read transaction was refused a group
// slot because the slot was retired after the transaction's snapshot began
// and before the transaction first read from it. Nothing was read wrongly:
// the refusal is what prevents a reader from taking a collected slot for an
// empty one. A reader whose work can simply be done again does it again in a
// new transaction, whose snapshot no longer includes the slot.
func IsReadSnapshotExpired(err error) bool { return errors.Is(err, errNativeSnapshotExpired) }

type nativeResource struct {
	id         string
	slot       int
	generation uint64
}

type nativeRetirementFence struct {
	resource nativeResource
	epoch    uint64
}

type nativeReaderScope struct {
	mu              sync.Mutex
	changed         chan struct{}
	epoch           uint64
	forgottenBefore uint64
	backups         int
	pins            map[nativeResource]int
	closing         map[nativeResource]bool
	retired         map[nativeResource]uint64
	fences          []nativeRetirementFence
}

const nativeFenceLimit = 4096

type nativeReadTicket struct {
	scope  *nativeReaderScope
	epoch  uint64
	pinned map[nativeResource]bool
	closed bool
}

func (s *nativeReaderScope) signalLocked() {
	if s.changed != nil {
		close(s.changed)
		s.changed = nil
	}
}

func (s *nativeReaderScope) changedLocked() <-chan struct{} {
	if s.changed == nil {
		s.changed = make(chan struct{})
	}
	return s.changed
}

func (s *nativeReaderScope) nextLocked() (uint64, error) {
	if s.epoch == ^uint64(0) {
		return 0, errors.New("native reader epoch exhausted")
	}
	s.epoch++
	return s.epoch, nil
}

// begin precedes creation of the backend snapshot, including its first SQL
// statement. A ticket may conservatively span a backend operation's retries.
// It is released after the operation has committed or rolled back completely.
func (s *nativeReaderScope) begin() (*nativeReadTicket, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	epoch, err := s.nextLocked()
	if err != nil {
		return nil, err
	}
	return &nativeReadTicket{scope: s, epoch: epoch, pinned: map[nativeResource]bool{}}, nil
}

func (t *nativeReadTicket) pin(resource nativeResource) error {
	s := t.scope
	s.mu.Lock()
	defer s.mu.Unlock()
	if t.closed {
		return errNativeSnapshotExpired
	}
	if t.pinned[resource] {
		return nil
	}
	if resource.id == "" || resource.generation == 0 || s.closing[resource] ||
		s.retired[resource] != 0 || t.epoch <= s.forgottenBefore {
		return errNativeSnapshotExpired
	}
	if s.pins == nil {
		s.pins = map[nativeResource]int{}
	}
	s.pins[resource]++
	t.pinned[resource] = true
	return nil
}

func (t *nativeReadTicket) release() {
	s := t.scope
	s.mu.Lock()
	defer s.mu.Unlock()
	if t.closed {
		return
	}
	t.closed = true
	for resource := range t.pinned {
		s.pins[resource]--
		if s.pins[resource] == 0 {
			delete(s.pins, resource)
		}
	}
	s.signalLocked()
}

// snapshot pins every resource before a backup snapshot starts. It waits for
// active effects without holding a database transaction or writer.
func (s *nativeReaderScope) snapshot(ctx context.Context) (func(), error) {
	s.mu.Lock()
	for len(s.closing) > 0 {
		changed := s.changedLocked()
		s.mu.Unlock()
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-changed:
		}
		s.mu.Lock()
	}
	if err := ctx.Err(); err != nil {
		s.mu.Unlock()
		return nil, err
	}
	s.backups++
	s.mu.Unlock()
	var once sync.Once
	return func() {
		once.Do(func() {
			s.mu.Lock()
			s.backups--
			s.signalLocked()
			s.mu.Unlock()
		})
	}, nil
}

// collect is called only after durable logical retirement and authoritative
// resource resolution. finish(true) fences the resource after any physical
// attempt that may have committed, including a lost commit reply. False is
// allowed only for confirmed no-effect paths. A fenced resource can be retried
// after authoritative metadata resolution; fences are not duplicated. Its wait
// owns no database writer. Unrelated resources remain accessible.
func (s *nativeReaderScope) collect(ctx context.Context, resource nativeResource) (finish func(bool), err error) {
	s.mu.Lock()
	if resource.id == "" || resource.generation == 0 {
		s.mu.Unlock()
		return nil, ErrIntegrity
	}
	if s.backups > 0 || s.closing[resource] {
		s.mu.Unlock()
		return nil, ErrPayloadScopeBusy
	}
	if err := ctx.Err(); err != nil {
		s.mu.Unlock()
		return nil, err
	}
	// Reserve the retirement fence's epoch before any physical effect. Exhaustion
	// must not occur after committing an effect that still needs its fence.
	epoch, err := s.nextLocked()
	if err != nil {
		s.mu.Unlock()
		return nil, err
	}
	if s.closing == nil {
		s.closing = map[nativeResource]bool{}
	}
	s.closing[resource] = true
	s.signalLocked()
	for s.pins[resource] > 0 {
		changed := s.changedLocked()
		s.mu.Unlock()
		select {
		case <-ctx.Done():
			s.mu.Lock()
			delete(s.closing, resource)
			s.signalLocked()
			s.mu.Unlock()
			return nil, ctx.Err()
		case <-changed:
		}
		s.mu.Lock()
	}
	if err := ctx.Err(); err != nil {
		delete(s.closing, resource)
		s.signalLocked()
		s.mu.Unlock()
		return nil, err
	}
	s.mu.Unlock()
	var once sync.Once
	return func(committed bool) {
		once.Do(func() {
			s.mu.Lock()
			defer s.mu.Unlock()
			if committed && s.retired[resource] == 0 {
				if s.retired == nil {
					s.retired = map[nativeResource]uint64{}
				}
				s.retired[resource] = epoch
				s.fences = append(s.fences, nativeRetirementFence{resource, epoch})
				if len(s.fences) > nativeFenceLimit {
					old := s.fences[0]
					s.fences = s.fences[1:]
					delete(s.retired, old.resource)
					s.forgottenBefore = max(s.forgottenBefore, old.epoch)
				}
			}
			delete(s.closing, resource)
			s.signalLocked()
		})
	}, nil
}
