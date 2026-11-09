package store

import (
	"bytes"
	"encoding/json"
	"sort"
	"time"
	"unicode/utf8"

	"github.com/drost-ai/sentry/internal/catalog"
)

const maxBufferedGroupSummaries = 64

type bufferedGroupSummary struct {
	value EvidenceGroup
	dirty bool
	raw   []byte
}
type groupSummaryBatch struct {
	rows                        map[string]bufferedGroupSummary
	flushing, disabled, storing bool
}

// WithGroupSummaryBatch defers only serialization of group descriptors inside
// this transaction. Public typed reads see current detached values. Raw reads,
// scans, savepoints and accounting materialize the ordinary overlay first.
// Custody, membership, journal sequences, revision increments and commit scope
// retain their existing semantics. An error fails the containing transaction:
// native effects, unlike overlay writes, cannot be undone by an overlay mark.
func (t *Tx) WithGroupSummaryBatch(fn func() error) error {
	if fn == nil || t.groupSummaries != nil {
		return ErrIntegrity
	}
	if !t.Writable() {
		return catalog.ErrReadOnly
	}
	normalExit := false
	defer func() {
		t.groupSummaries = nil
		if !normalExit {
			t.fail(ErrIntegrity)
		}
	}()
	if t.s.groupRetention == nil {
		sp := t.Savepoint()
		err := fn()
		if err != nil {
			t.RollbackTo(sp)
			t.fail(err)
		}
		normalExit = true
		return err
	}
	sp := t.Savepoint()
	t.groupSummaries = &groupSummaryBatch{rows: map[string]bufferedGroupSummary{}}
	err := fn()
	if err == nil && t.err != nil {
		err = t.err
	}
	if err == nil {
		err = t.materializeGroupSummaries()
	}
	t.groupSummaries = nil
	if err != nil {
		t.RollbackTo(sp)
		t.fail(err)
	}
	normalExit = true
	return err
}
func (t *Tx) materializeGroupSummaries() error {
	b := t.groupSummaries
	if b == nil || b.flushing || b.disabled {
		return nil
	}
	b.flushing = true
	defer func() { b.flushing = false }()
	var ids []string
	for id, row := range b.rows {
		if row.dirty {
			ids = append(ids, id)
		}
	}
	sort.Strings(ids)
	for _, id := range ids {
		row := b.rows[id]
		t.s.groupSummaryEncodes.Add(1)
		raw, err := json.Marshal(row.value)
		if err != nil {
			return err
		}
		if err := t.PutRaw(evidenceGroups, id, raw); err != nil {
			return err
		}
		t.rememberDecodedGroup(&row.value, raw)
		row.dirty = false
		row.raw = bytes.Clone(raw)
		b.rows[id] = row
	}
	return nil
}
func (t *Tx) exposeGroupSummaries() error {
	b := t.groupSummaries
	if b == nil || b.flushing || b.disabled {
		return nil
	}
	if err := t.materializeGroupSummaries(); err != nil {
		t.fail(err)
		return err
	}
	// GetRaw and scan callbacks borrow overlay bytes. Forget typed values before
	// exposing them so in-place mutation cannot become invisible to later reads.
	b.rows = map[string]bufferedGroupSummary{}
	return nil
}
func (t *Tx) disableGroupSummaries() error {
	b := t.groupSummaries
	if b == nil || b.disabled {
		return nil
	}
	if err := t.exposeGroupSummaries(); err != nil {
		return err
	}
	b.disabled = true
	return nil
}
func (t *Tx) bufferGroupSummary(g *EvidenceGroup, dirty bool) error {
	b := t.groupSummaries
	if b == nil || b.disabled || b.flushing {
		return ErrIntegrity
	}
	if _, exists := b.rows[g.ID]; !exists && len(b.rows) >= maxBufferedGroupSummaries {
		if err := t.exposeGroupSummaries(); err != nil {
			return err
		}
	}
	old := b.rows[g.ID]
	row := bufferedGroupSummary{value: cloneEvidenceGroup(*g), dirty: dirty || old.dirty}
	if row.dirty {
		// Replacing the overlay entry detaches previously borrowed raw slices,
		// exactly as an immediate PutRaw does. No encoded nil may reach the backend.
		b.storing = true
		err := t.write(evidenceGroups, g.ID, &entry{summaryPending: true})
		b.storing = false
		if err != nil {
			return err
		}
	} else {
		saved := t.groupSummaries
		t.groupSummaries = nil
		row.raw = bytes.Clone(t.GetRaw(evidenceGroups, g.ID))
		t.groupSummaries = saved
		if t.err != nil {
			return t.err
		}
	}
	b.rows[g.ID] = row
	return nil
}
func (t *Tx) bufferedEvidenceGroup(id string) (*EvidenceGroup, bool, error) {
	b := t.groupSummaries
	if b == nil || b.disabled || b.flushing {
		return nil, false, nil
	}
	if row, ok := b.rows[id]; ok {
		valid := row.dirty
		if !valid {
			saved := t.groupSummaries
			t.groupSummaries = nil
			raw := t.GetRaw(evidenceGroups, id)
			t.groupSummaries = saved
			valid = bytes.Equal(raw, row.raw)
			if t.err != nil {
				return nil, true, t.err
			}
		}
		if valid {
			g := cloneEvidenceGroup(row.value)
			if g.ID != id || !catalog.ValidGroup(id) || g.Target == "" || g.Revision == 0 {
				return nil, true, ErrIntegrity
			}
			return &g, true, nil
		}
		delete(b.rows, id)
	}
	// Loading a different group's ordinary row must not flush already buffered
	// groups; this path has no external callback and preserves all existing checks.
	t.groupSummaries = nil
	g, err := func() (*EvidenceGroup, error) { defer func() { t.groupSummaries = b }(); return t.EvidenceGroup(id) }()
	if err != nil || g == nil {
		return g, true, err
	}
	if !canonicalGroupSummaryDTO(g) {
		if err := t.disableGroupSummaries(); err != nil {
			return nil, true, err
		}
		return g, true, nil
	}
	if err := t.bufferGroupSummary(g, false); err != nil {
		return nil, true, err
	}
	return g, true, nil
}
func canonicalGroupSummaryDTO(g *EvidenceGroup) bool {
	for _, value := range []string{g.ID, g.Target, g.Kind, g.DueKey} {
		if !utf8.ValidString(value) {
			return false
		}
	}
	for _, at := range []time.Time{g.OpenedAt, g.LastPublishedAt} {
		_, offset := at.Zone()
		if offset%60 != 0 {
			return false
		}
	}
	for _, at := range []*time.Time{g.SealedAt, g.RawEvictedAt, g.RawRetiredAt, g.DerivedRetiredAt} {
		if at != nil {
			_, offset := at.Zone()
			if offset%60 != 0 {
				return false
			}
		}
	}
	for key := range g.Segments {
		if !utf8.ValidString(key) {
			return false
		}
	}
	for key, source := range g.Sources {
		for _, value := range []string{key, source.Identity.Installation, source.Identity.Target, source.Identity.Producer, source.Identity.Epoch} {
			if !utf8.ValidString(value) {
				return false
			}
		}
	}
	return true
}

// GroupSummaryEncodes counts attempted encodes, including aborted attempts.
func (s *Store) GroupSummaryEncodes() uint64 { return s.groupSummaryEncodes.Load() }
