package store

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"time"

	"github.com/drost-ai/sentry/internal/contract"
)

const (
	metaJournalFloor = "journal_floor"
	// metaConsumerGap + consumer name -> ConsumerGap (the last one).
	metaConsumerGap = "consumer_gap/"
)

// AppendEvent assigns the next journal sequence to e and stores it in this
// transaction. The event becomes visible exactly when the transaction (and
// therefore the state change it describes) commits.
func (t *Tx) AppendEvent(e contract.Event) (contract.Event, error) {
	seq, err := t.NextSequence(bucketJournal)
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
	if t.s.groupRetention != nil {
		if err := t.appendGroupedJournal(e, data); err != nil {
			return e, err
		}
	} else {
		if err := t.trackJournalEvent(e, data); err != nil {
			return e, err
		}
		if err := t.PutRaw(bucketJournal, seqKey(seq), data); err != nil {
			return e, err
		}
	}
	t.appended = true
	if t.s.groupRetention == nil && t.s.retention > 0 && !t.s.journal.Enabled() {
		if err := t.pruneJournal(seq); err != nil {
			return e, err
		}
	}
	return e, nil
}

// pruneJournal keeps at most retention events, raising the floor. Pruning is
// bounded per append so a transaction never does unbounded work, and the
// floor never passes a protected consumer's checkpoint.
func (t *Tx) pruneJournal(head uint64) error {
	_, floor := t.Head()
	limit := t.protectedFloor()
	for removed := 0; head-floor > t.s.retention && floor < limit && removed < 64; removed++ {
		floor++
		if err := t.Delete(bucketJournal, seqKey(floor)); err != nil {
			return err
		}
	}
	var v [8]byte
	binary.BigEndian.PutUint64(v[:], floor)
	return t.PutRaw(bucketMeta, metaJournalFloor, v[:])
}

// protectedFloor is the highest floor pruning may reach: the lowest
// checkpoint of the protected consumers (no limit when there are none).
func (t *Tx) protectedFloor() uint64 {
	limit := uint64(math.MaxUint64)
	for _, name := range t.s.protected {
		limit = min(limit, t.Checkpoint(name))
	}
	return limit
}

// ConsumerGap is a range of journal events a consumer never read: pruning
// passed its checkpoint (From) before it read them, and it resumed at the
// floor (To).
type ConsumerGap struct {
	Reason     string    `json:"reason,omitempty"`
	From       uint64    `json:"from_sequence"`
	To         uint64    `json:"to_sequence"`
	RecordedAt time.Time `json:"recorded_at"`
}

// RecordConsumerGap moves a consumer whose checkpoint fell below the floor
// to the floor and records the skipped range durably in this transaction:
// an audit entry and the consumer's last gap, which health reports.
func (t *Tx) RecordConsumerGap(name string, from, to uint64) error {
	if err := t.Audit(contract.AuditEntry{Principal: "platform", Operation: "journal.consumer_gap", Subject: name, Outcome: "failed", Code: "journal_floor_passed",
		Reason: fmt.Sprintf("journal events %d to %d were pruned before %s read them", from+1, to, name)}); err != nil {
		return err
	}
	if err := t.Put(bucketMeta, metaConsumerGap+name, ConsumerGap{From: from, To: to, RecordedAt: t.s.clock()}); err != nil {
		return err
	}
	return t.SetCheckpoint(name, to)
}

// RecordConsumerInputGap records known expired processing input. Checkpoint
// advancement belongs to the detector's surrounding transaction, so a failed
// processing batch never records progress separately from its loss evidence.
func (t *Tx) RecordConsumerInputGap(name string, seq uint64, id, reason string) error {
	if seq == 0 {
		return errors.New("consumer input gap needs a journal sequence")
	}
	if err := t.Audit(contract.AuditEntry{Principal: "platform", Operation: "journal.consumer_input_gap", Subject: id, Outcome: "failed", Code: reason, Reason: fmt.Sprintf("%s could not process journal sequence %d: %s", name, seq, reason)}); err != nil {
		return err
	}
	return t.Put(bucketMeta, metaConsumerGap+name, ConsumerGap{From: seq - 1, To: seq, RecordedAt: t.s.clock(), Reason: reason})
}

// LastConsumerGap returns a consumer's last recorded gap (nil: none).
func (t *Tx) LastConsumerGap(name string) (*ConsumerGap, error) {
	var g ConsumerGap
	found, err := t.Get(bucketMeta, metaConsumerGap+name, &g)
	if err != nil || !found {
		return nil, err
	}
	return &g, nil
}

// JournalState is the journal's extent and its protected consumers'
// positions. HeldBack counts the events past the count horizon not yet
// pruned (held by a protected consumer, or the per-append bound).
type JournalState struct {
	RecentAdmissionRefusal                                                             bool
	RefusedEventBytes                                                                  int
	AccountingEnabled, AccountingComplete                                              bool
	ValueBytes                                                                         uint64
	RetainBytes, RetainSeconds, HardCapBytes, ControlReserveBytes, ProducerBudgetBytes int64
	AdmissionPaused                                                                    bool
	ProtectedOverage                                                                   uint64
	OldestRetainedAt                                                                   *time.Time
	// GroupedAgeDueAt is set when the oldest retained events are in a journal
	// group: such events are retired with their whole group, one age limit
	// after the group was sealed (or, if it has not sealed yet, after its
	// bucket ends). The oldest event of a healthy grouped journal is therefore
	// older than the age limit by up to the group's span.
	GroupedAgeDueAt                  *time.Time
	GroupedAgeLimitSeconds           int64
	LagDegradedAfter, GapAlertFor    time.Duration
	Head, Floor, Retention, HeldBack uint64
	Consumers                        []ConsumerState
}

// ConsumerState is one protected consumer's checkpoint and last gap.
type ConsumerState struct {
	LagAge     time.Duration
	Name       string
	Checkpoint uint64
	LastGap    *ConsumerGap
}

// JournalState reads the journal's extent and its protected consumers.
func (s *Store) JournalState() (JournalState, error) {
	var js JournalState
	err := s.view(func(tx *Tx) error {
		js = JournalState{Retention: s.retention}
		js.Head, js.Floor = tx.Head()
		if js.Head < js.Floor {
			return errors.New("journal floor is ahead of its head")
		}
		if s.retention > 0 && js.Head-js.Floor > s.retention {
			js.HeldBack = js.Head - js.Floor - s.retention
		}
		l := s.journal
		js.RetainBytes, js.RetainSeconds, js.HardCapBytes = l.RetainBytes, l.RetainSeconds, l.HardCapBytes
		js.ControlReserveBytes = l.Reserve()
		js.ProducerBudgetBytes = l.HardCapBytes - js.ControlReserveBytes
		js.LagDegradedAfter = time.Duration(l.ConsumerLagDegradedSeconds) * time.Second
		js.GapAlertFor = 24 * time.Hour
		if l.GapAlertSeconds > 0 {
			js.GapAlertFor = time.Duration(l.GapAlertSeconds) * time.Second
		}
		if l.Enabled() {
			var a journalAccounting
			found, err := tx.Get(bucketMeta, journalAccountingKey, &a)
			if err != nil {
				return err
			}
			if refused := s.recentJournalRefusal(); refused != nil {
				js.RecentAdmissionRefusal = true
				js.RefusedEventBytes = refused.Bytes
			}
			js.AccountingEnabled = true
			js.AccountingComplete = found && a.Enabled && a.Phase == "ready"
			js.ValueBytes = tx.Sequence(journalBytesCounter)
			js.AdmissionPaused = l.HardCapBytes > 0 && (!js.AccountingComplete || js.ValueBytes >= uint64(js.ProducerBudgetBytes))
			if l.HardCapBytes > 0 && js.ValueBytes > uint64(l.HardCapBytes) {
				js.ProtectedOverage = js.ValueBytes - uint64(l.HardCapBytes)
			}
		}
		eventTime := func(seq uint64) (time.Time, error) {
			var e struct {
				RecordedAt time.Time `json:"recorded_at"`
			}
			found, err := tx.Get(bucketJournal, seqKey(seq), &e)
			if err != nil {
				return time.Time{}, err
			}
			if !found || e.RecordedAt.IsZero() {
				return time.Time{}, errors.New("journal event time is unavailable")
			}
			return e.RecordedAt, nil
		}
		if js.Head > js.Floor {
			at, err := eventTime(js.Floor + 1)
			if err != nil {
				return err
			}
			js.OldestRetainedAt = &at
		}
		if due, limit, err := tx.groupedJournalAgeDue(js.Floor); err != nil {
			return err
		} else if due != nil && js.Head > js.Floor {
			js.GroupedAgeDueAt, js.GroupedAgeLimitSeconds = due, limit
		}
		for _, name := range s.protected {
			gap, err := tx.LastConsumerGap(name)
			if err != nil {
				return err
			}
			cp := tx.Checkpoint(name)
			lag := time.Duration(0)
			if max(cp, js.Floor) < js.Head {
				at, err := eventTime(max(cp, js.Floor) + 1)
				if err != nil {
					return err
				}
				lag = max(time.Duration(0), s.clock().Sub(at))
			}
			js.Consumers = append(js.Consumers, ConsumerState{Name: name, Checkpoint: cp, LastGap: gap, LagAge: lag})
		}
		return nil
	})
	return js, err
}

// Head returns the last journal sequence and the pruning floor (events
// with seq <= floor are gone).
func (t *Tx) Head() (head, floor uint64) {
	if v := t.GetRaw(bucketMeta, metaJournalFloor); len(v) == 8 {
		floor = binary.BigEndian.Uint64(v)
	}
	return t.Sequence(bucketJournal), floor
}

// ErrCursorExpired means the requested position was pruned.
var ErrCursorExpired = errors.New("journal position has been pruned")

// ErrCursorAhead means the cursor names a sequence that does not exist yet.
var ErrCursorAhead = errors.New("journal position is beyond the head")

// ReadEvents returns up to limit events with sequence > after that satisfy
// keep, scanning at most scanLimit events. It returns the sequence of the
// last scanned event so callers can advance past filtered-out events.
func (s *Store) ReadEvents(after uint64, limit, scanLimit int, keep func(*contract.Event) bool) (events []contract.Event, lastScanned, head, floor uint64, err error) {
	return s.ReadEventsContext(context.Background(), after, limit, scanLimit, keep)
}

// ReadEventsContext carries the caller's cancellation through database reads
// and checks it between events. It has the same snapshot/floor semantics as
// ReadEvents. Results accompanied by an error must not advance a consumer.
func (s *Store) ReadEventsContext(ctx context.Context, after uint64, limit, scanLimit int, keep func(*contract.Event) bool) ([]contract.Event, uint64, uint64, uint64, error) {
	if keep == nil {
		return s.readEvents(ctx, after, limit, scanLimit, 0, nil)
	}
	return s.readEvents(ctx, after, limit, scanLimit, 0, func(event *contract.Event) (bool, bool) {
		return keep(event), false
	})
}

// ReadEventPrefix has the cursor and scan limits of ReadEvents. It stops
// before the first selected event beyond the preparation budget. Entries
// that do not need preparation still count toward the applicable scan and
// selection limits. The budget starts over on a retried snapshot.
func (s *Store) ReadEventPrefix(after uint64, limit, scanLimit, preparationLimit int, classify func(*contract.Event) (keep, needsPreparation bool)) ([]contract.Event, uint64, uint64, uint64, error) {
	return s.readEvents(context.Background(), after, limit, scanLimit, preparationLimit, classify)
}

func (s *Store) readEvents(ctx context.Context, after uint64, limit, scanLimit, preparationLimit int, classify func(*contract.Event) (keep, needsPreparation bool)) (events []contract.Event, lastScanned, head, floor uint64, err error) {
	err = s.viewContext(ctx, func(tx *Tx) error {
		events = nil
		head, floor = tx.Head()
		lastScanned = after
		if after < floor {
			return ErrCursorExpired
		}
		if after > head {
			return ErrCursorAhead
		}
		scanned, prepared := 0, 0
		return tx.forEachFrom(bucketJournal, "", seqKey(after+1), func(_ string, v []byte) error {
			if err := ctx.Err(); err != nil {
				return err
			}
			var e contract.Event
			if err := json.Unmarshal(v, &e); err != nil {
				return err
			}
			keep, needsPreparation := true, false
			if classify != nil {
				keep, needsPreparation = classify(&e)
			}
			if keep && needsPreparation {
				if prepared == preparationLimit {
					if e.Sequence > lastScanned {
						lastScanned = e.Sequence - 1
					}
					return ErrStop
				}
				prepared++
			}
			scanned++
			lastScanned = e.Sequence
			if keep {
				events = append(events, e)
				if len(events) == limit {
					return ErrStop
				}
			}
			if scanned >= scanLimit {
				return ErrStop
			}
			return nil
		})
	})
	return events, lastScanned, head, floor, err
}

// JournalHead returns the current head sequence.
func (s *Store) JournalHead() uint64 {
	var head uint64
	_ = s.view(func(tx *Tx) error { head, _ = tx.Head(); return nil })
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
