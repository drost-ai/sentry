package store

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/drost-ai/sentry/internal/catalog"
	"github.com/drost-ai/sentry/internal/contract"
	"math"
	"time"
)

const journalGroups = "journal_groups"
const journalGroupCurrent = "journal_group_current"
const journalGroupBoundary = "journal_group_boundary"
const journalGroupSealing = "journal_group_sealing"

type JournalGroup struct {
	Closed   bool       `json:"closed"`
	ID       string     `json:"id"`
	First    uint64     `json:"first"`
	Last     uint64     `json:"last"`
	Count    uint64     `json:"count"`
	Bytes    uint64     `json:"value_bytes"`
	OpenedAt time.Time  `json:"opened_at"`
	LastAt   time.Time  `json:"last_at"`
	SealedAt *time.Time `json:"sealed_at,omitempty"`
	Retired  bool       `json:"retired"`
}

func (t *Tx) journalGroup(id string) (*JournalGroup, error) {
	var g JournalGroup
	found, err := t.Get(journalGroups, id, &g)
	if err != nil || !found {
		var syntax *json.SyntaxError
		var shape *json.UnmarshalTypeError
		if errors.As(err, &syntax) || errors.As(err, &shape) {
			return nil, errors.Join(ErrIntegrity, err)
		}
		return nil, err
	}
	if g.ID != id || g.First == 0 || g.Last < g.First || g.Count != g.Last-g.First+1 {
		return nil, ErrIntegrity
	}
	return &g, nil
}
func (t *Tx) sealJournalGroup(force bool) error {
	id := t.GetRaw(bucketMeta, journalGroupCurrent)
	if id == nil {
		return t.err
	}
	g, err := t.journalGroup(string(id))
	if err != nil {
		return err
	}
	if g == nil || g.Closed || g.SealedAt != nil || g.Retired {
		return ErrIntegrity
	}
	if !force && t.s.clock().Before(g.OpenedAt.Add(time.Duration(t.s.groupRetention.BucketSeconds)*time.Second)) {
		return nil
	}
	free, err := t.freeGroupSlots()
	if err != nil {
		return err
	}
	if free < 1 {
		return nil
	}
	g.Closed = true
	if err := t.PutRaw(journalGroupSealing, g.ID, nil); err != nil {
		return err
	}
	if err := t.Put(journalGroups, g.ID, g); err != nil {
		return err
	}
	return t.Delete(bucketMeta, journalGroupCurrent)
}
func (t *Tx) appendGroupedJournal(e contract.Event, raw []byte) error {
	if producerEvent(e.Type) {
		if err := t.checkJournalAdmission(len(raw)); err != nil {
			return err
		}
	}
	var g *JournalGroup
	if id := t.GetRaw(bucketMeta, journalGroupCurrent); id != nil {
		var err error
		g, err = t.journalGroup(string(id))
		if err != nil {
			return err
		}
		if g == nil {
			return ErrIntegrity
		}
		if g.Count >= uint64(t.s.groupRetention.MaxRecords) || !e.RecordedAt.Before(g.OpenedAt.Add(time.Duration(t.s.groupRetention.BucketSeconds)*time.Second)) {
			if producerEvent(e.Type) {
				if err := t.requireGroupSlots(1, groupControlReserve); err != nil {
					return err
				}
			}
			free, err := t.freeGroupSlots()
			if err != nil {
				return err
			}
			if free > 0 {
				if err := t.sealJournalGroup(true); err != nil {
					return err
				}
				g = nil
			}
		}
	}
	if g == nil {
		if producerEvent(e.Type) {
			if err := t.requireGroupSlots(1, groupControlReserve); err != nil {
				return err
			}
		}
		ordinal, err := t.NextSequence(journalGroups)
		if err != nil {
			return err
		}
		g = &JournalGroup{ID: fmt.Sprintf("jg_%016x", ordinal), First: e.Sequence, Last: e.Sequence - 1, OpenedAt: e.RecordedAt, LastAt: e.RecordedAt}
		if err := t.CreateCatalogGroup(g.ID); err != nil {
			return err
		}
		if err := t.PutRaw(bucketMeta, journalGroupCurrent, []byte(g.ID)); err != nil {
			return err
		}
	}
	if g.Last+1 != e.Sequence || g.Retired || g.Closed || g.SealedAt != nil || math.MaxUint64-g.Bytes < uint64(len(raw)) {
		return ErrIntegrity
	}
	g.Last = e.Sequence
	g.Count++
	g.Bytes += uint64(len(raw))
	if e.RecordedAt.After(g.LastAt) {
		g.LastAt = e.RecordedAt
	}
	restore, err := t.RouteGroup(g.ID, bucketJournal)
	if err != nil {
		return err
	}
	defer restore()
	if err := t.PutRaw(bucketJournal, seqKey(e.Sequence), raw); err != nil {
		return err
	}
	if err := t.Put(journalGroups, g.ID, g); err != nil {
		return err
	}
	// The counter tracks all grouped events even when legacy accounting was
	// disabled on this initially empty journal. No per-event age index is added.
	return t.journalByteDelta(int64(len(raw)))
}
func (t *Tx) maintainGroupedJournal(limit int) error {
	if limit < 1 || limit > 1024 {
		return ErrIntegrity
	}
	if err := t.finalizeJournalGroups(min(limit, 64)); err != nil {
		return err
	}
	if err := t.sealJournalGroup(false); err != nil {
		return err
	}
	// Legacy data keeps its existing count/age/byte policy and individual
	// migration path. That path is capped at the activation boundary.
	if t.s.journal.Enabled() {
		if err := t.maintainIndividualJournal(limit); err != nil {
			return err
		}
	}
	head, floor := t.Head()
	boundaryValue := t.GetRaw(bucketMeta, journalGroupBoundary)
	if len(boundaryValue) != 8 {
		return ErrIntegrity
	}
	boundary := binary.BigEndian.Uint64(boundaryValue)
	if floor < boundary {
		return nil
	}
	var groups []JournalGroup
	if err := t.ForEach(journalGroups, "", "", func(id string, raw []byte) error {
		var g JournalGroup
		if err := json.Unmarshal(raw, &g); err != nil {
			return err
		}
		if g.ID != id {
			return ErrIntegrity
		}
		if !g.Retired {
			groups = append(groups, g)
		}
		if len(groups) >= min(limit, 64) {
			return ErrStop
		}
		return nil
	}); err != nil {
		return err
	}
	cfg := t.s.groupRetention
	l := t.s.journal
	for _, g := range groups {
		if g.SealedAt == nil {
			break
		}
		if g.First != floor+1 {
			return errors.New("journal group is not contiguous with retained floor")
		}
		if g.Last > t.protectedFloor() {
			break
		}
		ageSeconds := max(cfg.JournalSeconds, l.RetainSeconds)
		eligible := !t.s.clock().Before(g.SealedAt.Add(time.Duration(ageSeconds) * time.Second))
		if t.s.retention > 0 && head > t.s.retention && g.Last <= head-t.s.retention {
			eligible = true
		}
		bytes := t.Sequence(journalBytesCounter)
		if l.RetainBytes > 0 && bytes > uint64(l.RetainBytes) {
			eligible = true
		}
		if p := t.s.recentJournalRefusal(); p != nil && l.HardCapBytes > 0 {
			budget := uint64(l.HardCapBytes - l.Reserve())
			if uint64(p.Bytes) <= budget && bytes > budget-uint64(max(p.Bytes, 1)) {
				eligible = true
			}
		}
		if !eligible {
			break
		}
		if err := t.RetireCatalogGroup(g.ID); err != nil {
			return err
		}
		if g.Bytes > math.MaxInt64 {
			return ErrIntegrity
		}
		if err := t.journalByteDelta(-int64(g.Bytes)); err != nil {
			return err
		}
		g.Retired = true
		if err := t.Put(journalGroups, g.ID, g); err != nil {
			return err
		}
		floor = g.Last
		var v [8]byte
		binary.BigEndian.PutUint64(v[:], floor)
		if err := t.PutRaw(bucketMeta, metaJournalFloor, v[:]); err != nil {
			return err
		}
	}
	return t.err
}

// groupedJournalAgeDue reports when the journal group holding the oldest
// retained event becomes due for retirement by age, using exactly the rule
// maintainGroupedJournal applies. It is nil when the oldest retained event is
// not in a journal group (ungrouped catalog, or history from before grouping).
func (t *Tx) groupedJournalAgeDue(floor uint64) (*time.Time, int64, error) {
	cfg := t.s.groupRetention
	if cfg == nil {
		return nil, 0, nil
	}
	boundary := t.GetRaw(bucketMeta, journalGroupBoundary)
	if len(boundary) != 8 || floor < binary.BigEndian.Uint64(boundary) {
		return nil, 0, t.err
	}
	var oldest *JournalGroup
	if err := t.ForEach(journalGroups, "", "", func(id string, raw []byte) error {
		var g JournalGroup
		if err := json.Unmarshal(raw, &g); err != nil {
			return err
		}
		if g.ID != id {
			return ErrIntegrity
		}
		if g.Retired {
			return nil
		}
		oldest = &g
		return ErrStop
	}); err != nil {
		return nil, 0, err
	}
	if oldest == nil || oldest.First != floor+1 {
		return nil, 0, nil
	}
	limit := max(cfg.JournalSeconds, t.s.journal.RetainSeconds)
	from := oldest.OpenedAt.Add(time.Duration(cfg.BucketSeconds) * time.Second)
	if oldest.SealedAt != nil {
		from = *oldest.SealedAt
	}
	due := from.Add(time.Duration(limit) * time.Second)
	return &due, limit, nil
}
func (t *Tx) JournalGroupsForCollection(limit int) ([]string, error) {
	if limit < 1 || limit > 256 {
		return nil, ErrIntegrity
	}
	var ids []string
	err := t.ForEach(journalGroups, "", "", func(id string, raw []byte) error {
		var g JournalGroup
		if err := json.Unmarshal(raw, &g); err != nil {
			return err
		}
		if g.Retired {
			ids = append(ids, id)
		}
		if len(ids) >= limit {
			return ErrStop
		}
		return nil
	})
	return ids, err
}
func (s *Store) CollectJournalGroup(ctx context.Context, id string, authorize func(*Tx) error) error {
	return s.PhysicalGroupDrop(ctx, id, func(tx *Tx) error {
		if authorize == nil {
			return ErrIntegrity
		}
		if err := authorize(tx); err != nil {
			return err
		}
		g, err := tx.journalGroup(id)
		if err != nil {
			return err
		}
		if g == nil {
			native, _ := tx.nativeGroups()
			_, found, err := native.GroupState(id)
			if err != nil {
				return err
			}
			if found {
				return ErrIntegrity
			}
			return nil
		}
		_, floor := tx.Head()
		if !g.Retired || floor < g.Last {
			return ErrIntegrity
		}
		return tx.Delete(journalGroups, id)
	})
}

func (t *Tx) finalizeJournalGroups(limit int) error {
	var ids []string
	if err := t.btx.Scan(journalGroupSealing, catalog.ScanOptions{}, func(k, v []byte) error {
		ids = append(ids, string(k))
		if len(ids) >= limit {
			return catalog.ErrStop
		}
		return nil
	}); err != nil {
		return err
	}
	for _, id := range ids {
		g, err := t.journalGroup(id)
		if err != nil {
			return err
		}
		if g == nil || !g.Closed || g.SealedAt != nil || g.Retired {
			return ErrIntegrity
		}
		at := t.s.clock()
		if at.Before(g.LastAt) {
			at = g.LastAt
		}
		g.SealedAt = &at
		if err := t.Put(journalGroups, id, g); err != nil {
			return err
		}
		if err := t.Delete(journalGroupSealing, id); err != nil {
			return err
		}
	}
	return nil
}
