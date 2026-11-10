package store

import (
	"math"

	"github.com/drost-ai/sentry/internal/catalog"
)

// CancelCustodyClaim returns only native bits this exact uncommitted claim
// still owns. Materialized/reassigned/committed bits cannot be stolen back.
// A cancelled assignment retains its grant identity for replay refusal.
func (t *Tx) CancelCustodyClaim(ref CustodyClaimReference, authorize func(*Tx) error) error {
	if authorize == nil {
		return ErrIntegrity
	}
	if err := authorize(t); err != nil {
		return err
	}
	if ref.History != t.ArchivePlacementHistory() {
		return catalog.ErrGroupChanged
	}
	h, err := t.GroupCustodySeal(ref.Group)
	if err != nil {
		return err
	}
	if h.MAC != ref.Root {
		return catalog.ErrGroupChanged
	}
	state, err := t.custodyCoverage(h)
	if err != nil {
		return err
	}
	cell, found, err := t.custodyCoverageCell(h, state, ref.Cell)
	if err != nil {
		return err
	}
	if !found {
		return catalog.ErrGroupChanged
	}
	a, found := cell.Assignments[ref.Segment]
	if !found || a.ClaimMAC != ref.ClaimMAC || a.History != ref.History {
		return catalog.ErrGroupChanged
	}
	if a.CommittedAt != nil {
		return catalog.ErrGroupChanged
	}
	if a.Cancelled {
		return nil
	}
	if state.Version == math.MaxUint64 || cell.Version == math.MaxUint64 || *state.UnfinishedAssignments == 0 {
		return ErrIntegrity
	}
	for i := range cell.Unclaimed {
		cell.Unclaimed[i] |= a.Active[i]
	}
	a.Active = custodyBits{}
	a.Cancelled = true
	state.setUnfinishedAssignments(*state.UnfinishedAssignments - 1)
	cell.Assignments[ref.Segment] = a
	cell.Version++
	cell.MAC = t.s.coverageCellMAC(cell)
	if cell.Unclaimed.count() > 0 {
		state.NextCell = min(state.NextCell, ref.Cell)
	}
	state.Version++
	state.MAC = t.s.coverageStateMAC(state)
	if err := t.putCoverageValue(ref.Group, coverageCellKey(ref.Group, ref.Cell), cell); err != nil {
		t.fail(err)
		return err
	}
	if err := t.putCoverageValue(ref.Group, coverageStateKey(ref.Group), state); err != nil {
		t.fail(err)
		return err
	}
	if cell.Unclaimed.count() > 0 {
		if err := t.PutRaw(nativeCustodyReadyQueue, ref.Group, []byte("1")); err != nil {
			t.fail(err)
			return err
		}
	}
	return t.ScheduleEvidenceGroup(ref.Group, t.s.clock())
}
