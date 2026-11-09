package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"sync"
	"time"

	"github.com/drost-ai/sentry/internal/catalog"
	"github.com/drost-ai/sentry/internal/contract"
)

// Record layouts (KS-19 Q-01, R1). A committed record's catalog row
// (bucketRecords) holds its identity, times, keyed digest, blob
// references and custody state; its sealed envelope is the bulk of the
// row. Schema 2 kept the envelope inside the row (layoutEmbedded), so
// every operation that needs only the row's facts (retention's
// selection, expiry, eviction, counting) read the envelope too and, on
// PostgreSQL, fetched it from out-of-line storage. Schema 3 keeps the
// sealed bytes, unchanged and bound to the same encryption context, in
// bucketEnvelopes under the evidence ID (layoutSplit): the row and its
// envelope are written in one transaction, and expiry and eviction
// delete the envelope by key without reading it.
//
// A schema-2 catalog opens as schema 3 and keeps its rows; reads accept
// both layouts. MigrateRecordLayout moves embedded envelopes in bounded,
// resumable steps; meta holds its cursor, counts and completion. A binary
// that knows only schema 2 refuses a schema-3 catalog at open
// ("unsupported catalog schema version 3"): there is no in-place
// downgrade.
const (
	bucketEnvelopes = "record_envelopes" // evidence ID -> sealed envelope (layoutSplit)

	layoutEmbedded = 0
	layoutSplit    = 1

	metaLayoutCursor    = "record_layout_cursor"    // last records key the migration passed
	metaLayoutCounts    = "record_layout_counts"    // layoutCounts (JSON)
	metaLayoutCompleted = "record_layout_completed" // RFC 3339 time: every row is split or holds no envelope
)

// ErrUnknownRecordLayout reports a record row of a layout this binary
// does not know (a newer binary's, or a corrupt row).
var ErrUnknownRecordLayout = errors.New("store: unknown record layout")

// ErrInconsistentRecord reports a record row whose stored facts disagree
// with its key, its identity or its state (it also matches ErrIntegrity).
// The migration refuses such a row rather than guess which fact is right.
var ErrInconsistentRecord = errors.New("store: inconsistent record row")

func inconsistent(key, detail string) error {
	return fmt.Errorf("%w (%w): record %q: %s", ErrInconsistentRecord, ErrIntegrity, key, detail)
}

// checkEmbedded checks an embedded (schema-2) row before its envelope
// moves: its key, stored evidence ID and the ID its identity derives agree;
// its target and format are its identity's; it holds an envelope exactly
// when its bytes are local (neither expired nor evicted). A completed
// tombstone may lack identity in older layouts; schema5 terminal rows keep
// it for provenance compaction. Both are validated by their retained facts.
func checkEmbedded(key string, e *recordEntry) error {
	switch {
	case e.EvidenceID != key:
		return inconsistent(key, "the row names evidence "+strconv.Quote(e.EvidenceID))
	case e.Format != "" && e.Format != contract.FormatSensorRecord:
		return inconsistent(key, "unknown record format "+strconv.Quote(e.Format))
	case e.completedTombstone():
		switch {
		case e.Target == "" || e.Kind == "" || e.ObservedAt.IsZero():
			return inconsistent(key, "a completed tombstone without its target, kind or observed time")
		case len(e.Envelope) > 0 || len(e.Blobs) > 0 || e.DigestMAC != "":
			return inconsistent(key, "a completed tombstone still holds a sealed envelope, digest or blobs")
		case e.Identity != (contract.EvidenceIdentity{}) && (e.Identity.EvidenceID() != key || e.Target != e.Identity.Target):
			return inconsistent(key, "a completed tombstone has an inconsistent producer identity")
		}
		return nil
	case e.Identity.EvidenceID() != key:
		return inconsistent(key, "the row's identity derives a different evidence ID")
	case e.Target != e.Identity.Target:
		return inconsistent(key, "the row's target is not its identity's")
	}
	local := e.ExpiredAt == nil && e.EvictedAt == nil
	switch {
	case local && len(e.Envelope) == 0:
		return inconsistent(key, "local bytes without a sealed envelope")
	case !local && len(e.Envelope) > 0:
		return inconsistent(key, "an expired or evicted row still holds a sealed envelope")
	}
	return nil
}

// completedTombstone reports the terminal row ExpireDerived writes once
// both raw and derived expiry completed: the evidence ID, format, target,
// kind, observed time and expiry facts, with no digest, blobs or envelope.
// New rows retain identity; legacy terminal rows may lack it.
func (e *recordEntry) completedTombstone() bool {
	return e.ExpiredAt != nil && e.DerivedExpiredAt != nil
}

// sealedEnvelope returns a record's sealed envelope: from its row
// (layoutEmbedded) or from bucketEnvelopes (layoutSplit). A split row
// whose envelope is missing is an integrity failure.
func (t *Tx) sealedEnvelope(e *recordEntry) ([]byte, error) {
	switch e.Layout {
	case layoutSharedEnvelope:
		return t.sharedRecordEnvelope(e)
	case layoutEmbedded:
		return e.Envelope, nil
	case layoutSplit:
		b := t.GetRaw(bucketEnvelopes, e.EvidenceID)
		if t.err != nil {
			return nil, t.err
		}
		if b == nil {
			return nil, fmt.Errorf("%w: the sealed envelope of %s is missing", ErrIntegrity, e.EvidenceID)
		}
		return b, nil
	default:
		return nil, fmt.Errorf("%w: %d (record %s)", ErrUnknownRecordLayout, e.Layout, e.EvidenceID)
	}
}

// putRecord writes a new record's row and its sealed envelope, split.
func (t *Tx) putRecord(e recordEntry, envelope []byte) error {
	e.Layout, e.Envelope = layoutSplit, nil
	if err := t.Put(bucketRecords, e.EvidenceID, e); err != nil {
		return err
	}
	// The record write above selected this value's physical placement. A
	// legacy record's new envelope belongs beside it; resolving the opaque
	// envelope ID across unrelated native groups cannot change that choice.
	// Do not cache a hint: both writes must roll back together, and an
	// explicit raw-group route continues to govern native sensor admission.
	if t.groupRoutes[bucketEnvelopes] == "" && t.groupLocation(bucketRecords, e.EvidenceID) == "" {
		return t.PutLegacyRaw(bucketEnvelopes, e.EvidenceID, envelope)
	}
	return t.PutRaw(bucketEnvelopes, e.EvidenceID, envelope)
}

// dropEnvelope removes a record's sealed envelope (expiry, eviction):
// from its row, or by key without reading it. The caller writes the row.
func (t *Tx) dropEnvelope(e *recordEntry) error {
	switch e.Layout {
	case layoutSharedEnvelope:
		if e.SharedEnvelope == nil {
			return ErrIntegrity
		}
		if err := t.wakeSharedFile(e.SharedEnvelope.FileID, false); err != nil {
			return err
		}
		e.SharedEnvelope = nil
		e.Layout = layoutSplit
		return nil
	case layoutEmbedded:
		e.Envelope = nil
		return nil
	case layoutSplit:
		return t.Delete(bucketEnvelopes, e.EvidenceID)
	default:
		return fmt.Errorf("%w: %d (record %s)", ErrUnknownRecordLayout, e.Layout, e.EvidenceID)
	}
}

// layoutCounts is the migration's running count.
type layoutCounts struct {
	Moved     uint64    `json:"moved"`      // envelopes moved out of their rows
	Marked    uint64    `json:"marked"`     // rows without an envelope (expired, evicted) left as they are
	Scanned   uint64    `json:"scanned"`    // rows the migration passed
	StartedAt time.Time `json:"started_at"` // first step
}

// LayoutStatus reports the record layout migration.
type LayoutStatus struct {
	Complete    bool       `json:"complete"`
	CompletedAt *time.Time `json:"completed_at,omitempty"`
	Cursor      string     `json:"cursor,omitempty"`
	Moved       uint64     `json:"moved"`
	Scanned     uint64     `json:"scanned"`
	StartedAt   *time.Time `json:"started_at,omitempty"`
}

// LayoutStatus returns the migration's state.
func (s *Store) LayoutStatus() (LayoutStatus, error) {
	var st LayoutStatus
	err := s.View(func(tx *Tx) error {
		var c layoutCounts
		if raw := tx.GetRaw(bucketMeta, metaLayoutCounts); raw != nil {
			if err := json.Unmarshal(raw, &c); err != nil {
				return fmt.Errorf("%w: record layout counts", ErrIntegrity)
			}
			st.StartedAt = &c.StartedAt
		}
		st.Moved, st.Scanned, st.Cursor = c.Moved, c.Scanned, string(tx.GetRaw(bucketMeta, metaLayoutCursor))
		if raw := tx.GetRaw(bucketMeta, metaLayoutCompleted); raw != nil {
			at, err := time.Parse(time.RFC3339Nano, string(raw))
			if err != nil {
				return fmt.Errorf("%w: record layout completion time", ErrIntegrity)
			}
			st.Complete, st.CompletedAt = true, &at
		}
		return tx.err
	})
	return st, err
}

// LayoutBudget bounds one migration step.
type LayoutBudget struct {
	Records int // envelopes moved at most
	Bytes   int // envelope bytes moved at most (see MigrateRecordLayoutStep)
	Scan    int // rows passed at most (rows already split are passed cheaply)
}

// DefaultLayoutBudget keeps a step's writer hold short: a sensor
// record's envelope is about 4 KB, so a full step moves about 1 MB.
var DefaultLayoutBudget = LayoutBudget{Records: 256, Bytes: 1 << 20, Scan: 4096}

func (b LayoutBudget) validate() error {
	if b.Records < 1 || b.Bytes < 1 || b.Scan < 1 {
		return fmt.Errorf("store: a layout budget needs at least one record, byte and row (%+v)", b)
	}
	return nil
}

// LayoutStep is what one committed migration step did.
type LayoutStep struct {
	Moved    int  // envelopes moved
	Bytes    int  // their bytes
	Scanned  int  // rows passed
	Complete bool // the migration is complete (recorded by this or an earlier step)
	// Hold is the step's hold on the catalog's single writer, from its
	// transaction function's start to its commit (Cost.Hold).
	Hold time.Duration
}

// MigrateRecordLayout is MigrateRecordLayoutStep, reduced to how many
// envelopes moved and whether the migration is complete.
func (s *Store) MigrateRecordLayout(b LayoutBudget) (moved int, complete bool, err error) {
	st, err := s.MigrateRecordLayoutStep(b)
	return st.Moved, st.Complete, err
}

// MigrateRecordLayoutStep runs one bounded step of the record layout
// migration in one write transaction: it moves the envelopes of
// embedded rows after its cursor into bucketEnvelopes, re-reading each
// row in the step's own transaction (so a concurrent expiry, eviction or
// restore is seen, never undone), and advances the cursor with them. Once
// the migration is complete it does nothing.
//
// It reports committed progress only: when the step's transaction fails
// (at any point, its commit included) it returns the zero LayoutStep, so
// a caller never takes a failed final step for completion.
//
// Bounds: a step moves at most b.Records envelopes and passes at most
// b.Scan rows. It adds an envelope only while the step's bytes stay
// within b.Bytes, except that a step's first envelope always moves: an
// envelope larger than the byte budget moves alone, in a step of its own
// (MaxEnvelopeBytes bounds it). A row that would overrun the budget is
// left for the next step, which starts with it.
//
// Every embedded row the step passes is checked before anything is
// written (checkEmbedded), and the destination of each envelope it would
// move must be empty: a row of an unknown layout stops the step with
// ErrUnknownRecordLayout, an inconsistent one with ErrInconsistentRecord,
// and the whole step is rolled back (no envelope moved, no cursor
// advanced, no completion recorded).
func (s *Store) MigrateRecordLayoutStep(b LayoutBudget) (LayoutStep, error) {
	if err := b.validate(); err != nil {
		return LayoutStep{}, err
	}
	var st LayoutStep
	cost, err := s.UpdateCostLane(catalog.LaneRetention, func(tx *Tx) error {
		st = LayoutStep{}
		if tx.GetRaw(bucketMeta, metaLayoutCompleted) != nil {
			st.Complete = true
			return tx.err
		}
		var c layoutCounts
		if raw := tx.GetRaw(bucketMeta, metaLayoutCounts); raw != nil {
			if err := json.Unmarshal(raw, &c); err != nil {
				return fmt.Errorf("%w: record layout counts", ErrIntegrity)
			}
		}
		if c.StartedAt.IsZero() {
			c.StartedAt = s.clock()
		}
		cursor := string(tx.GetRaw(bucketMeta, metaLayoutCursor))
		var keys []string
		last := cursor
		reachedEnd := true
		var stop error
		err := tx.ForEach(bucketRecords, "", cursor, func(k string, raw []byte) error {
			if st.Scanned == b.Scan || len(keys) == b.Records {
				reachedEnd = false
				return ErrStop
			}
			var e recordEntry
			if err := tx.decodeRecordEntry(k, raw, &e); err != nil {
				stop = inconsistent(k, "the row does not decode")
				return ErrStop
			}
			switch e.Layout {
			case layoutSplit, layoutSharedEnvelope:
				if e.EvidenceID != k {
					stop = inconsistent(k, "the row names evidence "+strconv.Quote(e.EvidenceID))
					return ErrStop
				}
			case layoutEmbedded:
				if err := checkEmbedded(k, &e); err != nil {
					stop = err
					return ErrStop
				}
				if n := len(e.Envelope); n > 0 {
					if len(keys) > 0 && st.Bytes+n > b.Bytes {
						// Over the byte budget: the next step starts here.
						reachedEnd = false
						return ErrStop
					}
					keys = append(keys, k)
					st.Bytes += n
				} else {
					c.Marked++ // expired or evicted: nothing to move
				}
			default:
				stop = fmt.Errorf("%w: %d (record %s)", ErrUnknownRecordLayout, e.Layout, k)
				return ErrStop
			}
			st.Scanned++
			last = k
			return nil
		})
		if err != nil && !errors.Is(err, ErrStop) {
			return err
		}
		if stop != nil {
			return stop
		}
		// No envelope may already be where one would move.
		tx.Prefetch(bucketEnvelopes, keys)
		for _, k := range keys {
			if tx.GetRaw(bucketEnvelopes, k) != nil {
				return inconsistent(k, "a sealed envelope already exists for an embedded row")
			}
		}
		if tx.err != nil {
			return tx.err
		}
		for _, k := range keys {
			var e recordEntry
			found, err := tx.readRecordEntry(k, &e)
			if err != nil {
				return err
			}
			if !found || e.Layout != layoutEmbedded || len(e.Envelope) == 0 {
				continue
			}
			if err := checkEmbedded(k, &e); err != nil {
				return err
			}
			if err := tx.putRecord(e, e.Envelope); err != nil {
				return err
			}
			st.Moved++
		}
		c.Moved += uint64(st.Moved)
		c.Scanned += uint64(st.Scanned)
		raw, err := json.Marshal(c)
		if err != nil {
			return err
		}
		if err := tx.PutRaw(bucketMeta, metaLayoutCounts, raw); err != nil {
			return err
		}
		if err := tx.PutRaw(bucketMeta, metaLayoutCursor, []byte(last)); err != nil {
			return err
		}
		if reachedEnd {
			st.Complete = true
			return tx.PutRaw(bucketMeta, metaLayoutCompleted, []byte(s.clock().UTC().Format(time.RFC3339Nano)))
		}
		return nil
	})
	if err != nil {
		return LayoutStep{}, err
	}
	st.Hold = cost.Hold
	return st, nil
}

// LayoutWorker runs the record layout migration in the background
// (RunLayoutMigration) and reports its state for health.
type LayoutWorker struct {
	// Hold is the writer hold a step aims to stay under: past it the
	// step's budget halves, well under it the budget grows back to
	// Budget. Gap is the least pause between steps; a step is also
	// followed by at least four times its hold, so the migration holds the
	// writer at most a fifth of the time on average. A failed step is
	// retried after RetryMin, doubling to RetryMax while failures repeat.
	Budget             LayoutBudget
	Hold, Gap          time.Duration
	RetryMin, RetryMax time.Duration

	mu    sync.Mutex
	state LayoutWorkerState
}

// LayoutWorkerState is the worker's last observation.
type LayoutWorkerState struct {
	Running     bool          `json:"running"`
	Done        bool          `json:"done"`
	Budget      LayoutBudget  `json:"budget"`
	LastHold    time.Duration `json:"last_hold"`
	MaxHold     time.Duration `json:"max_hold"`
	Failures    int           `json:"consecutive_failures"`
	LastError   string        `json:"last_error,omitempty"`
	FailingFrom time.Time     `json:"failing_since,omitempty"`
}

// DefaultLayoutWorker returns the platform's pacing: the default budget,
// a 50 ms hold target (retention's writer budget), 250 ms between steps,
// and retries from 5 s to 5 min.
func DefaultLayoutWorker() *LayoutWorker {
	return &LayoutWorker{Budget: DefaultLayoutBudget, Hold: 50 * time.Millisecond, Gap: 250 * time.Millisecond, RetryMin: 5 * time.Second, RetryMax: 5 * time.Minute}
}

// State returns the worker's state.
func (w *LayoutWorker) State() LayoutWorkerState {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.state
}

// Run runs migration steps until the migration completes or ctx ends. A
// failed step is never taken for completion: the worker records the
// failure, waits and retries, without a restart.
func (w *LayoutWorker) Run(ctx context.Context, s *Store, log func(msg string, args ...any)) {
	budget := w.Budget
	w.mu.Lock()
	w.state = LayoutWorkerState{Running: true, Budget: budget}
	w.mu.Unlock()
	defer func() {
		w.mu.Lock()
		w.state.Running = false
		w.mu.Unlock()
	}()
	retry := w.RetryMin
	for {
		st, err := s.MigrateRecordLayoutStep(budget)
		wait := w.Gap
		w.mu.Lock()
		if err != nil {
			if w.state.Failures == 0 {
				w.state.FailingFrom = time.Now()
			}
			w.state.Failures++
			w.state.LastError = err.Error()
			wait, retry = retry, min(2*retry, w.RetryMax)
			w.mu.Unlock()
			if log != nil {
				log("record layout migration step failed; retrying", "err", err, "consecutive", w.State().Failures, "retry_in", wait)
			}
		} else {
			w.state.Failures, w.state.LastError, w.state.FailingFrom, retry = 0, "", time.Time{}, w.RetryMin
			w.state.LastHold = st.Hold
			w.state.MaxHold = max(w.state.MaxHold, st.Hold)
			if st.Complete {
				w.state.Done = true
				w.mu.Unlock()
				return
			}
			// Adapt the step to the writer's latency budget. The scan bound
			// adapts too: a step over rows with nothing to move (split rows,
			// tombstones) costs by the rows it passes.
			switch {
			case st.Hold > w.Hold && (budget.Records > 1 || budget.Scan > 1):
				budget.Records, budget.Bytes, budget.Scan = max(1, budget.Records/2), max(1, budget.Bytes/2), max(1, budget.Scan/2)
			case st.Hold < w.Hold/2 && budget != w.Budget:
				budget.Records, budget.Bytes, budget.Scan = min(w.Budget.Records, 2*budget.Records), min(w.Budget.Bytes, 2*budget.Bytes), min(w.Budget.Scan, 2*budget.Scan)
			}
			w.state.Budget = budget
			wait = max(w.Gap, 4*st.Hold)
			w.mu.Unlock()
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(wait):
		}
	}
}

// validateEnvelopes checks the record layout's invariants (part of
// ValidateIndexes): a split row with local bytes has its envelope; every
// envelope belongs to a split row with local bytes; no row has an unknown
// layout.
func (t *Tx) validateEnvelopes(add func(Problem) error) error {
	if err := t.ForEach(bucketRecords, "", "", func(k string, raw []byte) error {
		var e recordEntry
		if err := t.decodeRecordEntry(k, raw, &e); err != nil {
			return add(Problem{"record", k, err.Error(), "restore the record and its referenced facts from a consistent backup"})
		}
		switch e.Layout {
		case layoutEmbedded:
			if err := checkEmbedded(k, &e); err != nil {
				return add(Problem{"record", k, err.Error(), "restore the record from a backup; the layout migration refuses it until then"})
			}
			if t.GetRaw(bucketEnvelopes, k) != nil {
				return add(Problem{"record_envelope", k, "a sealed envelope exists for an embedded row", "restore the record from a backup; the layout migration refuses it until then"})
			}
		case layoutSharedEnvelope:
			if e.EvidenceID != k || e.Identity.EvidenceID() != k {
				return add(Problem{"record", k, "shared record identity mismatch", "restore matching immutable record facts"})
			}
			if e.ExpiredAt != nil || e.EvictedAt != nil {
				break
			}
			if _, err := t.sharedRecordEnvelope(&e); err != nil {
				return add(Problem{"record", k, err.Error(), "restore the shared envelope and its current metadata"})
			}
		case layoutSplit:
			if e.EvidenceID != k {
				return add(Problem{"record", k, "the row names another evidence ID", "restore the record from a backup"})
			}
			if e.ExpiredAt == nil && e.EvictedAt == nil && t.GetRaw(bucketEnvelopes, k) == nil {
				return add(Problem{"record", k, "split record without its sealed envelope", "restore the record from a backup or its archive"})
			}
		default:
			return add(Problem{"record", k, "unknown record layout " + strconv.Itoa(e.Layout), "open the catalog with the binary that wrote it"})
		}
		return nil
	}); err != nil {
		return err
	}
	return t.ForEach(bucketEnvelopes, "", "", func(k string, _ []byte) error {
		var e recordEntry
		found, err := t.readRecordEntry(k, &e)
		if err != nil {
			return err
		}
		if !found || e.Layout != layoutSplit || e.ExpiredAt != nil || e.EvictedAt != nil {
			return add(Problem{"record_envelope", k, "sealed envelope without a split record holding local bytes", "remove the envelope (its record expired, was evicted or never committed)"})
		}
		return nil
	})
}
