package store

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"

	"go.etcd.io/bbolt"

	"github.com/drost-ai/sentry/internal/contract"
)

const metaJournalFloor = "journal_floor"

// AppendEvent assigns the next journal sequence to e and stores it in this
// transaction. The event becomes visible exactly when the transaction (and
// therefore the state change it describes) commits.
func (t *Tx) AppendEvent(e contract.Event) (contract.Event, error) {
	b, err := t.bucket(bucketJournal, true)
	if err != nil {
		return e, err
	}
	seq, err := b.NextSequence()
	if err != nil {
		return e, err
	}
	e.Format = contract.FormatEvent
	e.Sequence = seq
	e.EventID = contract.EventID(seq)
	e.RecordedAt = t.s.clock()
	data, err := json.Marshal(e)
	if err != nil {
		return e, err
	}
	if err := b.Put([]byte(seqKey(seq)), data); err != nil {
		return e, err
	}
	t.appended = true
	if t.s.retention > 0 {
		if err := t.pruneJournal(b, seq); err != nil {
			return e, err
		}
	}
	return e, nil
}

// pruneJournal keeps at most retention events, raising the floor. Pruning is
// bounded per append so a transaction never does unbounded work.
func (t *Tx) pruneJournal(b *bbolt.Bucket, head uint64) error {
	floor := floorOf(t.tx)
	for removed := 0; head-floor > t.s.retention && removed < 64; removed++ {
		floor++
		if err := b.Delete([]byte(seqKey(floor))); err != nil {
			return err
		}
	}
	var v [8]byte
	binary.BigEndian.PutUint64(v[:], floor)
	return t.PutRaw(bucketMeta, metaJournalFloor, v[:])
}

func headOf(tx *bbolt.Tx) uint64 {
	if b := tx.Bucket([]byte(bucketJournal)); b != nil {
		return b.Sequence()
	}
	return 0
}

// floorOf returns the highest pruned sequence (events with seq <= floor are
// gone).
func floorOf(tx *bbolt.Tx) uint64 {
	if b := tx.Bucket([]byte(bucketMeta)); b != nil {
		if v := b.Get([]byte(metaJournalFloor)); len(v) == 8 {
			return binary.BigEndian.Uint64(v)
		}
	}
	return 0
}

// Head returns the last journal sequence and the pruning floor.
func (t *Tx) Head() (head, floor uint64) { return headOf(t.tx), floorOf(t.tx) }

// ErrCursorExpired means the requested position was pruned.
var ErrCursorExpired = errors.New("journal position has been pruned")

// ErrCursorAhead means the cursor names a sequence that does not exist yet.
var ErrCursorAhead = errors.New("journal position is beyond the head")

// ReadEvents returns up to limit events with sequence > after that satisfy
// keep, scanning at most scanLimit events. It returns the sequence of the
// last scanned event so callers can advance past filtered-out events.
func (s *Store) ReadEvents(after uint64, limit, scanLimit int, keep func(*contract.Event) bool) (events []contract.Event, lastScanned, head, floor uint64, err error) {
	err = s.db.View(func(tx *bbolt.Tx) error {
		head, floor = headOf(tx), floorOf(tx)
		lastScanned = after
		if after < floor {
			return ErrCursorExpired
		}
		if after > head {
			return ErrCursorAhead
		}
		b := tx.Bucket([]byte(bucketJournal))
		if b == nil {
			return nil
		}
		c := b.Cursor()
		scanned := 0
		for k, v := c.Seek([]byte(seqKey(after + 1))); k != nil; k, v = c.Next() {
			var e contract.Event
			if err := json.Unmarshal(v, &e); err != nil {
				return err
			}
			scanned++
			lastScanned = e.Sequence
			if keep == nil || keep(&e) {
				events = append(events, e)
				if len(events) == limit {
					break
				}
			}
			if scanned >= scanLimit {
				break
			}
		}
		return nil
	})
	return events, lastScanned, head, floor, err
}

// JournalHead returns the current head sequence.
func (s *Store) JournalHead() uint64 {
	var head uint64
	_ = s.db.View(func(tx *bbolt.Tx) error { head = headOf(tx); return nil })
	return head
}

func (s *Store) notify() {
	s.notifyMu.Lock()
	close(s.notifyCh)
	s.notifyCh = make(chan struct{})
	s.notifyMu.Unlock()
}

// Changed returns a channel closed at the next journal append.
func (s *Store) Changed() <-chan struct{} {
	s.notifyMu.Lock()
	defer s.notifyMu.Unlock()
	return s.notifyCh
}

// WaitForEvents blocks until the journal head exceeds after or ctx ends.
func (s *Store) WaitForEvents(ctx context.Context, after uint64) bool {
	for {
		ch := s.Changed()
		if s.JournalHead() > after {
			return true
		}
		select {
		case <-ctx.Done():
			return false
		case <-ch:
		}
	}
}
