package store

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"math"
	"strconv"
	"time"

	"github.com/drost-ai/sentry/internal/contract"
)

type custodyOverdueSpan struct {
	Mask     custodyBits       `json:"mask"`
	At       time.Time         `json:"at"`
	Segments map[string]string `json:"segments,omitempty"`
}

func (c groupCoverageCell) overdueAt(offset int) (time.Time, string, bool) {
	for _, span := range c.Overdue {
		if span.Mask.has(offset) {
			return span.At, span.Segments[strconv.Itoa(offset)], true
		}
	}
	return time.Time{}, "", false
}

type PreparedCustodyOverdue struct {
	head     GroupCustodySeal
	before   groupCoverageState
	cell     groupCoverageCell
	existed  bool
	history  string
	at       time.Time
	selected custodyBits
	members  []CustodyMember
	mac      string
}

func (s *Store) overdueMAC(p *PreparedCustodyOverdue) string {
	raw, _ := json.Marshal(struct {
		Root, CellMAC, History string
		Cell                   int
		At                     time.Time
		Selected               custodyBits
		Members                []CustodyMember
	}{p.head.MAC, p.cell.MAC, p.history, p.cell.Index, p.at, p.selected, p.members})
	return s.MAC([]byte("custody-overdue-plan/v1"), raw)
}
func (s *Store) PrepareCustodyOverdue(ctx context.Context, group string, index int) (*PreparedCustodyOverdue, error) {
	p := &PreparedCustodyOverdue{}
	err := s.custodyView(ctx, func(t *Tx) error {
		// A read is run again on a fresh snapshot if a group slot it had
		// not read yet was retired under it (Store.View): start over.
		*p = PreparedCustodyOverdue{}
		h, err := t.GroupCustodySeal(group)
		if err != nil {
			return err
		}
		state, err := t.custodyCoverage(h)
		if err != nil {
			return err
		}
		cell, existed, err := t.custodyCoverageCell(h, state, index)
		if err != nil {
			return err
		}
		g, err := t.EvidenceGroup(group)
		if err != nil {
			return err
		}
		if g == nil {
			return ErrIntegrity
		}
		first := uint64(index*custodySealPageSize + 1)
		members, err := t.GroupCustodyMembers(group, first, first+uint64(cell.Count)-1)
		if err != nil {
			return err
		}
		p.head, p.before, p.cell, p.existed, p.history, p.at = *h, state, cell, existed, t.ArchivePlacementHistory(), s.clock().UTC()
		for offset, m := range members {
			if cell.Excluded.has(offset) {
				continue
			}
			if _, _, known := cell.overdueAt(offset); known {
				continue
			}
			pending := cell.Unclaimed.has(offset)
			for _, a := range cell.Assignments {
				if a.Active.has(offset) {
					pending = a.CommittedAt == nil
				}
			}
			if pending && !p.at.Before(m.QueuedAt.Add(g.CustodyOverdueAfter())) {
				p.selected[offset/64] |= 1 << uint(offset%64)
				p.members = append(p.members, m)
			}
		}
		p.mac = s.overdueMAC(p)
		return nil
	})
	if err != nil {
		return nil, err
	}
	if len(p.members) == 0 {
		return nil, nil
	}
	return p, nil
}
func (t *Tx) ApplyCustodyOverdue(p *PreparedCustodyOverdue, authorize func(*Tx) error) (err error) {
	if authorize == nil {
		return ErrIntegrity
	}
	if err := authorize(t); err != nil {
		return err
	}
	if p == nil || len(p.mac) != 64 || subtle.ConstantTimeCompare([]byte(p.mac), []byte(t.s.overdueMAC(p))) != 1 {
		return ErrIntegrity
	}
	if p.history != t.ArchivePlacementHistory() {
		return groupChanged()
	}
	h, err := t.GroupCustodySeal(p.head.Group)
	if err != nil {
		return err
	}
	if h.MAC != p.head.MAC {
		return groupChanged()
	}
	state, err := t.custodyCoverage(h)
	if err != nil {
		return err
	}
	cell, found, err := t.custodyCoverageCell(h, state, p.cell.Index)
	if err != nil {
		return err
	}
	if found != p.existed || cell.MAC != p.cell.MAC || state.Version == math.MaxUint64 || cell.Version == math.MaxUint64 {
		return groupChanged()
	}
	entered, finished := false, false
	defer func() {
		if entered && (!finished || err != nil) {
			if err != nil {
				t.fail(err)
			} else {
				t.fail(ErrIntegrity)
			}
		}
	}()
	entered = true
	span := custodyOverdueSpan{Mask: p.selected, At: p.at, Segments: map[string]string{}}
	var changes []contract.CustodyEventData
	for _, m := range p.members {
		offset := int((m.Ordinal - 1) % custodySealPageSize)
		seg := ""
		for _, a := range cell.Assignments {
			if a.Active.has(offset) {
				if a.CommittedAt != nil {
					return groupChanged()
				}
				seg = a.Segment
			}
		}
		span.Segments[strconv.Itoa(offset)] = seg
		changes = append(changes, contract.CustodyEventData{EvidenceID: m.EvidenceID, CustodyRevision: contract.CustodyRevision{Revision: 2, State: contract.ArchiveOverdue, Transition: contract.CustodyOverdue, At: p.at, SegmentID: seg, Reason: "pending beyond the authenticated archive bound (not a loss claim)"}})
	}
	// Preserve first-occurrence order, but never put different segment
	// assignments into a frame whose batch key names only one assignment.
	var batches [][]contract.CustodyEventData
	active := map[string]int{}
	for _, change := range changes {
		i, ok := active[change.SegmentID]
		if !ok || len(batches[i]) == contract.MaxSensorCustodyChanges {
			i = len(batches)
			active[change.SegmentID] = i
			batches = append(batches, nil)
		}
		batches[i] = append(batches[i], change)
	}
	for _, batch := range batches {
		if err := t.appendNativeCustodyChanges(p.head.Group, batch); err != nil {
			return err
		}
	}
	cell.Overdue = append(cell.Overdue, span)
	cell.Version++
	cell.MAC = t.s.coverageCellMAC(cell)
	if !found {
		state.Allocated[cell.Index/64] |= 1 << uint(cell.Index%64)
	}
	state.Version++
	state.MAC = t.s.coverageStateMAC(state)
	if err := t.putCoverageValue(h.Group, coverageCellKey(h.Group, cell.Index), cell); err != nil {
		return err
	}
	if err := t.putCoverageValue(h.Group, coverageStateKey(h.Group), state); err != nil {
		return err
	}
	finished = true
	return nil
}
func (t *Tx) appendNativeCustodyChanges(group string, changes []contract.CustodyEventData) error {
	if len(changes) == 0 || len(changes) > contract.MaxSensorCustodyChanges {
		return ErrIntegrity
	}
	g, err := t.EvidenceGroup(group)
	if err != nil {
		return err
	}
	if g == nil || !g.SealedCustody() || g.DerivedRetiredAt != nil {
		return ErrIntegrity
	}
	if g.Kind == GroupKindHTTP {
		// As at publication: one custody.changed per HTTP member.
		through := g.JournalThrough
		for _, change := range changes {
			data, err := json.Marshal(change)
			if err != nil {
				return err
			}
			event, err := t.AppendEvent(contract.Event{Type: contract.EventCustodyChanged, Target: g.Target, Subject: contract.Subject{Kind: "observation", ID: change.EvidenceID}, Data: data})
			if err != nil {
				return err
			}
			through = max(through, event.Sequence)
		}
		if through > g.JournalThrough {
			g.JournalThrough = through
			return t.putEvidenceGroup(g)
		}
		return nil
	}
	key := group + "\x00" + g.Target + "\x00" + changes[0].Transition + "\x00" + changes[0].SegmentID + "\x00" + changes[0].State
	raw, err := json.Marshal(contract.SensorCustodyBatchData{Format: contract.FormatSensorCustodyBatch, GroupID: group, BatchKey: key, Changes: changes})
	if err != nil {
		return err
	}
	event, err := t.AppendEvent(contract.Event{Type: contract.EventSensorCustodyBatch, Target: g.Target, Subject: contract.Subject{Kind: "evidence_group", ID: group}, Data: raw})
	if err != nil {
		return err
	}
	if event.Sequence > g.JournalThrough {
		g.JournalThrough = event.Sequence
		return t.putEvidenceGroup(g)
	}
	return nil
}

const nativeCustodyOverdueQueue = "native_custody_overdue_queue"

type NativeOverdueWork struct {
	Group    string
	NextCell int
	Due      time.Time
}

func nativeGroupOverdueDue(g *EvidenceGroup) time.Time {
	at := g.LastPublishedAt
	if at.IsZero() {
		at = g.OpenedAt
	}
	return at.Add(g.CustodyOverdueAfter())
}
func (t *Tx) scheduleNativeOverdue(g *EvidenceGroup) error {
	due := nativeGroupOverdueDue(g)
	return t.Put(nativeCustodyOverdueQueue, TimeKey(due)+"\x00"+g.ID, NativeOverdueWork{Group: g.ID, Due: due})
}
func (t *Tx) clearNativeCustodyWork(g *EvidenceGroup) error {
	if err := t.Delete(nativeCustodySealQueue, g.ID); err != nil {
		return err
	}
	if err := t.Delete(nativeCustodyReadyQueue, g.ID); err != nil {
		return err
	}
	return t.Delete(nativeCustodyOverdueQueue, TimeKey(nativeGroupOverdueDue(g))+"\x00"+g.ID)
}
func (s *Store) DueNativeOverdue(ctx context.Context, limit int) ([]NativeOverdueWork, error) {
	if limit < 1 || limit > 256 {
		return nil, ErrIntegrity
	}
	var out []NativeOverdueWork
	err := s.custodyView(ctx, func(tx *Tx) error {
		// A read is run again on a fresh snapshot if a group slot it had
		// not read yet was retired under it (Store.View): start over.
		out = out[:0]
		return tx.ForEach(nativeCustodyOverdueQueue, "", "", func(_ string, raw []byte) error {
			var w NativeOverdueWork
			if json.Unmarshal(raw, &w) != nil || w.Group == "" || w.NextCell < 0 || w.Due.IsZero() {
				return ErrIntegrity
			}
			if s.clock().Before(w.Due) {
				return ErrStop
			}
			out = append(out, w)
			if len(out) == limit {
				return ErrStop
			}
			return nil
		})
	})
	return out, err
}
func (t *Tx) AdvanceNativeOverdue(w NativeOverdueWork, next int, authorize func(*Tx) error) error {
	if authorize == nil {
		return ErrIntegrity
	}
	if err := authorize(t); err != nil {
		return err
	}
	key := TimeKey(w.Due) + "\x00" + w.Group
	var current NativeOverdueWork
	found, err := t.Get(nativeCustodyOverdueQueue, key, &current)
	if err != nil {
		return err
	}
	if !found {
		return nil
	}
	if current != w {
		return groupChanged()
	}
	h, err := t.GroupCustodySeal(w.Group)
	if err != nil {
		return err
	}
	if next < current.NextCell || next > len(h.PageDigests) {
		return ErrIntegrity
	}
	if next == len(h.PageDigests) {
		return t.Delete(nativeCustodyOverdueQueue, key)
	}
	current.NextCell = next
	return t.Put(nativeCustodyOverdueQueue, key, current)
}
