package store

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"
	"math"
	"time"

	"github.com/drost-ai/sentry/internal/contract"
	"github.com/drost-ai/sentry/internal/metadataconfig"
)

// JournalLimits govern replay metadata, never raw evidence. The hard limit
// is a producer-admission ceiling; protected control traffic remains possible
// and its reserve/overage is reported instead of blocking expiry or recovery.
type JournalLimits = metadataconfig.Journal

const (
	journalAccountingKey = "journal_accounting"
	journalBytesCounter  = "journal_value_bytes"
	journalTimeIndex     = "journal_by_recorded_time"
)

// Admission refusals are process-local pressure diagnostics, not durable
// receipts. Recording an attempted refusal never changes catalog accounting.
// Producers retry after restart, re-establishing pressure if it remains.
type journalAdmissionRefusal struct {
	At    time.Time
	Bytes int
}

func (s *Store) recentJournalRefusal() *journalAdmissionRefusal {
	p := s.journalRefusal.Load()
	if p == nil || !s.clock().Before(p.At.Add(time.Minute)) {
		return nil
	}
	return p
}

type journalAccounting struct {
	Enabled bool   `json:"enabled"`
	Phase   string `json:"phase"` // clear, count, ready
	Goal    uint64 `json:"goal"`
	Through uint64 `json:"through"`
	After   string `json:"after,omitempty"`
}

func (t *Tx) initJournalLimits() error {
	var a journalAccounting
	found, err := t.Get(bucketMeta, journalAccountingKey, &a)
	if err != nil {
		return err
	}
	enabled := t.s.journal.Enabled()
	if found && a.Enabled == enabled {
		return nil
	}
	head, floor := t.Head()
	a = journalAccounting{Enabled: enabled, Phase: "clear", Goal: head, Through: floor}
	if enabled {
		if err := t.setCounter(journalBytesCounter, 0); err != nil {
			return err
		}
	}
	return t.Put(bucketMeta, journalAccountingKey, a)
}

func (t *Tx) setCounter(bucket string, value uint64) error {
	if !t.Writable() {
		return errors.New("counter change in read-only transaction")
	}
	old, err := t.counter(bucket)
	if err != nil {
		return err
	}
	prev := *old
	t.ov.undo = append(t.ov.undo, undoRec{bucket: bucket, counter: true, prevCounter: &prev})
	t.ov.counters[bucket] = &counterState{value: value, dirty: true}
	return nil
}
func (t *Tx) journalByteDelta(delta int64) error {
	old := t.Sequence(journalBytesCounter)
	if delta < 0 {
		n := uint64(-delta)
		if n > old {
			return errors.New("journal byte counter underflow")
		}
		return t.setCounter(journalBytesCounter, old-n)
	}
	if uint64(delta) > math.MaxUint64-old {
		return errors.New("journal byte counter overflow")
	}
	return t.setCounter(journalBytesCounter, old+uint64(delta))
}
func journalTimeKey(at time.Time, seq uint64) string { return TimeKey(at) + "\x00" + seqKey(seq) }

// checkJournalAdmission runs after exact-duplicate checks and again for the
// actual serialized event size. No ordinary receipt is returned on refusal.
func (t *Tx) checkJournalAdmission(additional int) error {
	// Native slot admission is checked at actual journal-group allocation.
	// Appending to an existing group consumes bytes, not another physical slot.
	l := t.s.journal
	if l.HardCapBytes == 0 {
		return nil
	}
	var a journalAccounting
	found, err := t.Get(bucketMeta, journalAccountingKey, &a)
	if err != nil {
		return err
	}
	if !found || !a.Enabled || a.Phase != "ready" {
		return contract.Errorf(contract.ErrUnavailable, "journal accounting is still being established; retry evidence delivery").WithDetail("reason", "journal_accounting_pending")
	}
	used := t.Sequence(journalBytesCounter)
	limit := uint64(l.HardCapBytes - l.Reserve())
	if used >= limit || uint64(additional) > limit-used {
		t.s.journalRefusal.Store(&journalAdmissionRefusal{At: t.s.clock(), Bytes: additional})
		return contract.Errorf(contract.ErrUnavailable, "journal producer budget is full; retain the outbox and retry after the protected consumer catches up").WithDetail("reason", "journal_capacity")
	}
	return nil
}

func producerEvent(kind string) bool {
	return kind == contract.EventObservationRecorded || kind == contract.EventCaptureGap || kind == contract.EventSensorRecorded
}

func (t *Tx) trackJournalEvent(e contract.Event, raw []byte) error {
	if !t.s.journal.Enabled() {
		return nil
	}
	if producerEvent(e.Type) {
		if err := t.checkJournalAdmission(len(raw)); err != nil {
			return err
		}
	}
	if err := t.PutRaw(journalTimeIndex, journalTimeKey(e.RecordedAt, e.Sequence), []byte(seqKey(e.Sequence))); err != nil {
		return err
	}
	return t.journalByteDelta(int64(len(raw)))
}

// MaintainJournal indexes/counts an old journal in bounded steps, then
// applies the most advanced requested age/count/byte floor, capped by every
// protected consumer. It is called in the metadata worker's transaction.
func (t *Tx) MaintainJournal(limit int) error {
	if t.s.groupRetention != nil {
		var a journalAccounting
		if _, err := t.Get(bucketMeta, journalAccountingKey, &a); err != nil {
			return err
		}
		if t.s.journal.Enabled() && a.Phase != "ready" {
			return t.maintainIndividualJournal(limit)
		}
		return t.maintainGroupedJournal(limit)
	}
	return t.maintainIndividualJournal(limit)
}
func (t *Tx) maintainIndividualJournal(limit int) error {
	if !t.s.journal.Enabled() {
		return nil
	}
	if limit < 1 || limit > 1024 {
		return errors.New("journal maintenance limit must be within 1–1024")
	}
	var a journalAccounting
	found, err := t.Get(bucketMeta, journalAccountingKey, &a)
	if err != nil {
		return err
	}
	if !found || !a.Enabled {
		return errors.New("journal accounting is not initialized")
	}
	head, floor := t.Head()
	if a.Through > a.Goal || a.Goal > head {
		return errors.New("invalid journal accounting cursor")
	}
	switch a.Phase {
	case "clear":
		n := 0
		last := a.After
		if err := t.ForEach(journalTimeIndex, "", a.After, func(k string, v []byte) error {
			if len(v) != 8 {
				return errors.New("invalid journal time index sequence")
			}
			seq := binary.BigEndian.Uint64(v)
			if seq <= a.Goal {
				if err := t.Delete(journalTimeIndex, k); err != nil {
					return err
				}
			}
			n++
			last = k
			if n == limit {
				return ErrStop
			}
			return nil
		}); err != nil {
			return err
		}
		a.After = last
		if n < limit {
			a.Phase = "count"
			a.After = ""
		}
		return t.Put(bucketMeta, journalAccountingKey, a)
	case "count":
		n := 0
		bytes := 0
		if a.Through < floor {
			return errors.New("journal floor changed during accounting")
		}
		if err := t.ForEach(bucketJournal, "", seqKey(a.Through), func(k string, raw []byte) error {
			if len(k) != 8 {
				return errors.New("invalid journal key")
			}
			seq := binary.BigEndian.Uint64([]byte(k))
			if seq > a.Goal {
				return ErrStop
			}
			if n == limit || (n > 0 && bytes+len(raw) > 8<<20) {
				return ErrStop
			}
			if seq != a.Through+1 {
				return errors.New("journal has a gap during accounting")
			}
			var e struct {
				Sequence   uint64    `json:"sequence"`
				RecordedAt time.Time `json:"recorded_at"`
			}
			if json.Unmarshal(raw, &e) != nil || e.Sequence != seq || e.RecordedAt.IsZero() {
				return errors.New("invalid journal event during accounting")
			}
			// Only an event of the individual journal has a time index row.
			// An event past the group boundary lives in a journal group and
			// is retired with it; indexing it here (as a recount after a
			// restore used to) leaves rows that validation rejects and that
			// nothing ever removes.
			if boundary := t.GetRaw(bucketMeta, journalGroupBoundary); len(boundary) != 8 || seq <= binary.BigEndian.Uint64(boundary) {
				if err := t.PutRaw(journalTimeIndex, journalTimeKey(e.RecordedAt, seq), []byte(k)); err != nil {
					return err
				}
			}
			if err := t.journalByteDelta(int64(len(raw))); err != nil {
				return err
			}
			a.Through = seq
			n++
			bytes += len(raw)
			return nil
		}); err != nil {
			return err
		}
		if a.Through == a.Goal {
			a.Phase = "ready"
		}
		return t.Put(bucketMeta, journalAccountingKey, a)
	case "ready":
	default:
		return errors.New("unknown journal accounting phase")
	}
	if t.s.groupRetention != nil {
		boundary := t.GetRaw(bucketMeta, journalGroupBoundary)
		if len(boundary) != 8 {
			return ErrIntegrity
		}
		head = min(head, binary.BigEndian.Uint64(boundary))
	}
	l := t.s.journal
	wanted := floor
	if t.s.retention > 0 && head > t.s.retention {
		wanted = max(wanted, head-t.s.retention)
	}
	if l.RetainSeconds > 0 {
		cutoff := TimeKey(t.s.clock().Add(-time.Duration(l.RetainSeconds)*time.Second)) + "\xff"
		scanned := 0
		if err := t.ForEach(journalTimeIndex, "", "", func(k string, v []byte) error {
			if k > cutoff || scanned == limit {
				return ErrStop
			}
			scanned++
			if len(v) != 8 {
				return errors.New("invalid journal time index")
			}
			seq := binary.BigEndian.Uint64(v)
			if seq > head {
				return errors.New("journal time index is ahead of the journal")
			}
			if seq <= floor {
				return t.Delete(journalTimeIndex, k)
			}
			wanted = max(wanted, seq)
			return nil
		}); err != nil {
			return err
		}
	}
	bytes := t.Sequence(journalBytesCounter)
	// Make room for the refused event even if the retained prefix is just
	// below the soft byte horizon. Never cross a protected checkpoint. An
	// event larger than the entire budget needs a configuration repair;
	// deleting other history cannot make that event admissible.
	var room *uint64
	if p := t.s.recentJournalRefusal(); p != nil && l.HardCapBytes > 0 {
		budget := uint64(l.HardCapBytes - l.Reserve())
		if uint64(p.Bytes) <= budget {
			n := budget - uint64(max(1, p.Bytes))
			room = &n
		}
	}
	overBytes := func() bool {
		return (l.RetainBytes > 0 && bytes > uint64(l.RetainBytes)) || (room != nil && bytes > *room)
	}
	capFloor := min(head, t.protectedFloor())
	if floor >= capFloor || (floor >= wanted && !overBytes()) {
		return nil
	}
	end := floor + min(uint64(limit), capFloor-floor)
	keys := []string{}
	for seq := floor + 1; ; seq++ {
		keys = append(keys, seqKey(seq))
		if seq == end {
			break
		}
	}
	t.Prefetch(bucketJournal, keys)
	for floor < end && (floor < wanted || overBytes()) {
		seq := floor + 1
		raw := t.GetRaw(bucketJournal, seqKey(seq))
		if raw == nil {
			return errors.New("journal row missing while advancing its floor")
		}
		var e struct {
			Sequence   uint64    `json:"sequence"`
			RecordedAt time.Time `json:"recorded_at"`
		}
		if json.Unmarshal(raw, &e) != nil || e.Sequence != seq || e.RecordedAt.IsZero() {
			return errors.New("invalid journal row while pruning")
		}
		if err := t.Delete(journalTimeIndex, journalTimeKey(e.RecordedAt, seq)); err != nil {
			return err
		}
		if err := t.Delete(bucketJournal, seqKey(seq)); err != nil {
			return err
		}
		if err := t.journalByteDelta(-int64(len(raw))); err != nil {
			return err
		}
		bytes = t.Sequence(journalBytesCounter)
		floor = seq
	}
	var value [8]byte
	binary.BigEndian.PutUint64(value[:], floor)
	return t.PutRaw(bucketMeta, metaJournalFloor, value[:])
}

// Journal accounting failures are retryable for an entire producer batch.
// Turning one into a permanent per-record rejection would lose its outbox.
func retryableJournalError(err error) bool {
	var e *contract.APIError
	return errors.As(err, &e) && e.Code == contract.ErrUnavailable && (e.Details["reason"] == "journal_capacity" || e.Details["reason"] == "journal_accounting_pending" || e.Details["reason"] == "group_capacity")
}

// PendingConsumer keeps a record's processing input while a protected
// consumer still needs its journal event. Legacy terminal rows without a
// sequence are conservatively pinned until consumers catch the current head.
func (t *Tx) PendingConsumer(id string) (bool, error) {
	if len(t.s.protected) == 0 {
		return false, nil
	}
	var r recordEntry
	found, err := t.readRecordEntry(id, &r)
	if err != nil || !found {
		return false, err
	}
	limit := t.protectedFloor()
	if r.JournalSeq > 0 {
		return r.JournalSeq > limit, nil
	}
	if r.completedTombstone() {
		head, _ := t.Head()
		return limit < head, nil
	}
	return false, errors.New("record has no journal reference for its protected consumer")
}

// ValidateJournalAccounting is an explicit snapshot/recovery check. It uses
// bounded-memory streaming checksums of the time-index tuples, avoiding a
// database round trip per event. During migration it checks only the counted
// prefix and concurrently appended suffix.
func (t *Tx) ValidateJournalAccounting() error {
	var a journalAccounting
	found, err := t.Get(bucketMeta, journalAccountingKey, &a)
	if err != nil {
		return err
	}
	if !found || !a.Enabled {
		return nil
	}
	head, floor := t.Head()
	if a.Through > a.Goal || a.Goal > head || (a.Phase != "clear" && a.Phase != "count" && a.Phase != "ready") {
		return errors.New("invalid journal accounting state")
	}
	counted := func(seq uint64) bool { return a.Phase == "ready" || seq <= a.Through || seq > a.Goal }
	var bytes, events, indexes uint64
	var expected, actual [32]byte
	mix := func(dst *[32]byte, k string, v []byte) {
		sum := sha256.Sum256(append(append([]byte(k), 0xff), v...))
		for i, b := range sum {
			dst[i] ^= b
		}
	}
	if err := t.ForEach(bucketJournal, "", "", func(k string, raw []byte) error {
		if len(k) != 8 {
			return errors.New("invalid journal key")
		}
		seq := binary.BigEndian.Uint64([]byte(k))
		if seq <= floor || seq > head {
			return errors.New("journal entry outside retained range")
		}
		if !counted(seq) {
			return nil
		}
		var e struct {
			Sequence   uint64    `json:"sequence"`
			RecordedAt time.Time `json:"recorded_at"`
		}
		if json.Unmarshal(raw, &e) != nil || e.Sequence != seq || e.RecordedAt.IsZero() {
			return errors.New("invalid counted journal event")
		}
		if math.MaxUint64-bytes < uint64(len(raw)) {
			return errors.New("journal size overflow")
		}
		bytes += uint64(len(raw))
		events++
		if boundary := t.GetRaw(bucketMeta, journalGroupBoundary); len(boundary) != 8 || seq <= binary.BigEndian.Uint64(boundary) {
			mix(&expected, journalTimeKey(e.RecordedAt, seq), []byte(k))
		} else {
			events--
		}
		return nil
	}); err != nil {
		return err
	}
	if bytes != t.Sequence(journalBytesCounter) {
		return errors.New("journal byte count differs from its counted events")
	}
	if err := t.ForEach(journalTimeIndex, "", "", func(k string, v []byte) error {
		if len(v) != 8 {
			return errors.New("invalid journal time index value")
		}
		seq := binary.BigEndian.Uint64(v)
		if a.Phase == "clear" && seq <= a.Goal {
			return nil
		}
		if seq <= floor || seq > head || !counted(seq) {
			return errors.New("journal time index outside its counted range")
		}
		indexes++
		mix(&actual, k, v)
		return nil
	}); err != nil {
		return err
	}
	if events != indexes || expected != actual {
		return errors.New("journal time index differs from its counted events")
	}
	return nil
}
