package store

import (
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"time"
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

// sealedEnvelope returns a record's sealed envelope: from its row
// (layoutEmbedded) or from bucketEnvelopes (layoutSplit). A split row
// whose envelope is missing is an integrity failure.
func (t *Tx) sealedEnvelope(e *recordEntry) ([]byte, error) {
	switch e.Layout {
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
	return t.PutRaw(bucketEnvelopes, e.EvidenceID, envelope)
}

// dropEnvelope removes a record's sealed envelope (expiry, eviction):
// from its row, or by key without reading it. The caller writes the row.
func (t *Tx) dropEnvelope(e *recordEntry) error {
	switch e.Layout {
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
	Bytes   int // envelope bytes moved at most
	Scan    int // rows passed at most (rows already split are passed cheaply)
}

// DefaultLayoutBudget keeps a step's writer hold short: a sensor
// record's envelope is about 4 KB, so a full step moves about 1 MB.
var DefaultLayoutBudget = LayoutBudget{Records: 256, Bytes: 1 << 20, Scan: 4096}

// MigrateRecordLayout runs one bounded step of the record layout
// migration in one write transaction: it moves the envelopes of
// embedded rows after its cursor into bucketEnvelopes, re-reading each
// row in the step's own transaction (so a concurrent expiry, eviction or
// restore is seen, never undone), and advances the cursor with them. It
// returns how many envelopes it moved and whether the migration is
// complete; once complete it does nothing. A row of an unknown layout
// stops it with ErrUnknownRecordLayout and no completion is recorded.
func (s *Store) MigrateRecordLayout(b LayoutBudget) (moved int, complete bool, err error) {
	err = s.Update(func(tx *Tx) error {
		moved, complete = 0, false
		if tx.GetRaw(bucketMeta, metaLayoutCompleted) != nil {
			complete = true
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
		scanned, bytes, last := 0, 0, cursor
		reachedEnd := true
		var stop error
		err := tx.ForEach(bucketRecords, "", cursor, func(k string, raw []byte) error {
			if scanned == b.Scan || len(keys) == b.Records || bytes >= b.Bytes {
				reachedEnd = false
				return ErrStop
			}
			scanned++
			last = k
			var e recordEntry
			if err := json.Unmarshal(raw, &e); err != nil {
				stop = fmt.Errorf("%w: record row %s", ErrIntegrity, k)
				return ErrStop
			}
			switch e.Layout {
			case layoutSplit:
			case layoutEmbedded:
				if len(e.Envelope) > 0 {
					keys = append(keys, k)
					bytes += len(e.Envelope)
				} else {
					c.Marked++ // expired or evicted: nothing to move
				}
			default:
				stop = fmt.Errorf("%w: %d (record %s)", ErrUnknownRecordLayout, e.Layout, k)
				return ErrStop
			}
			return nil
		})
		if err != nil && !errors.Is(err, ErrStop) {
			return err
		}
		if stop != nil {
			return stop
		}
		for _, k := range keys {
			var e recordEntry
			found, err := tx.Get(bucketRecords, k, &e)
			if err != nil {
				return err
			}
			if !found || e.Layout != layoutEmbedded || len(e.Envelope) == 0 {
				continue
			}
			if err := tx.putRecord(e, e.Envelope); err != nil {
				return err
			}
			moved++
		}
		c.Moved += uint64(moved)
		c.Scanned += uint64(scanned)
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
			complete = true
			return tx.PutRaw(bucketMeta, metaLayoutCompleted, []byte(s.clock().UTC().Format(time.RFC3339Nano)))
		}
		return nil
	})
	return moved, complete, err
}

// validateEnvelopes checks the record layout's invariants (part of
// ValidateIndexes): a split row with local bytes has its envelope; every
// envelope belongs to a split row with local bytes; no row has an unknown
// layout.
func (t *Tx) validateEnvelopes(add func(Problem) error) error {
	if err := t.ForEach(bucketRecords, "", "", func(k string, raw []byte) error {
		var e recordEntry
		if err := json.Unmarshal(raw, &e); err != nil {
			return nil // reported by the record checks
		}
		switch e.Layout {
		case layoutEmbedded:
		case layoutSplit:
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
		found, err := t.Get(bucketRecords, k, &e)
		if err != nil {
			return err
		}
		if !found || e.Layout != layoutSplit || e.ExpiredAt != nil || e.EvictedAt != nil {
			return add(Problem{"record_envelope", k, "sealed envelope without a split record holding local bytes", "remove the envelope (its record expired, was evicted or never committed)"})
		}
		return nil
	})
}
