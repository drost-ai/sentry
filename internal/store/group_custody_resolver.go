package store

import (
	"fmt"
	"time"

	"github.com/drost-ai/sentry/internal/contract"
)

// NativeCustody is the ordinary public custody shape derived from authenticated
// membership and coverage. Its absence never selects native semantics: the
// owning record's persisted, authenticated mode does that.
type NativeCustody struct {
	Ordinary    bool                       `json:"-"`
	EvidenceID  string                     `json:"evidence_id"`
	Target      string                     `json:"target"`
	Class       string                     `json:"class"`
	State       string                     `json:"state"`
	SegmentID   string                     `json:"segment_id,omitempty"`
	VersionID   string                     `json:"version_id,omitempty"`
	QueuedAt    time.Time                  `json:"queued_at"`
	CommittedAt *time.Time                 `json:"committed_at,omitempty"`
	Bytes       int64                      `json:"bytes"`
	History     []contract.CustodyRevision `json:"history"`
}

// NativeCustodyAdmission is a scoped constructor check before the record row is
// written. Only the currently authenticated sensor admission may use it.
func (t *Tx) NativeCustodyAdmission(id, target string) (*EvidenceGroup, error) {
	if id != t.groupAdmissionID || t.groupAdmission == "" {
		return nil, nil
	}
	g, err := t.EvidenceGroup(t.groupAdmission)
	if err != nil {
		return nil, err
	}
	if g == nil {
		return nil, ErrIntegrity
	}
	if !g.SealedCustody() {
		return nil, nil
	}
	if g.Target != target {
		return nil, ErrIntegrity
	}
	return g, nil
}

// ResolveNativeCustody reads ordinary overrides only beside an actual detached
// ordinary record. A foreign native/ordinary orphan cannot override a new base.
// Open or staged groups honestly remain pending; a published missing proof is
// an integrity error because coverage and its head were installed atomically.
func (t *Tx) ResolveNativeCustody(id string) (*NativeCustody, bool, error) {
	var row recordEntry
	found, err := t.readRecordEntry(id, &row)
	if err != nil {
		return nil, false, err
	}
	if !found {
		return nil, false, nil
	}
	if row.Group == "" {
		if row.OriginGroup == "" || row.GroupMemberMAC == "" {
			return nil, false, nil
		}
		var c NativeCustody
		found, err := t.Get(sensorCustodyBucket, id, &c)
		if err != nil {
			return nil, true, err
		}
		if !found || c.EvidenceID != id || c.Target != row.Target || len(c.History) == 0 || c.History[len(c.History)-1].State != c.State {
			return nil, true, ErrIntegrity
		}
		c.Ordinary = true
		return &c, true, nil
	}
	g, err := t.EvidenceGroup(row.Group)
	if err != nil {
		return nil, true, err
	}
	if g == nil {
		return nil, true, ErrIntegrity
	}
	if !g.SealedCustody() {
		return nil, false, nil
	}
	if !groupHolds(g, &row) {
		return nil, true, ErrIntegrity
	}
	member := memberFromRecord(&row)
	if err := t.s.validateCustodyMember(g, member); err != nil {
		return nil, true, err
	}
	c := &NativeCustody{EvidenceID: id, Target: g.Target, Class: g.Identity.ArchiveClass, State: contract.ArchivePending, QueuedAt: member.QueuedAt, Bytes: member.EnvelopeBytes, History: []contract.CustodyRevision{{Revision: 1, State: contract.ArchivePending, Transition: contract.CustodyQueued, At: member.QueuedAt}}}
	// Only a detached ordinary record can select a per-record override.
	// Incidental rows elsewhere cannot grant commitment to this native base.
	var stored GroupCustodySeal
	sealed, err := t.sealGet(g.ID, "head/"+g.ID, &stored)
	if err != nil {
		return nil, true, err
	}
	if !sealed {
		var state groupCoverageState
		exists, err := t.coverageGet(g.ID, coverageStateKey(g.ID), &state)
		if err != nil {
			return nil, true, err
		}
		if exists {
			return nil, true, fmt.Errorf("%w: active coverage is missing its membership proof", ErrIntegrity)
		}
		return c, true, nil
	}
	h, err := t.GroupCustodySeal(g.ID)
	if err != nil {
		return nil, true, err
	}
	proof, err := t.GroupCustodyMembers(g.ID, member.Ordinal, member.Ordinal)
	if err != nil {
		return nil, true, err
	}
	if len(proof) != 1 || proof[0].EvidenceID != id || proof[0].DigestMAC != member.DigestMAC || !proof[0].QueuedAt.Equal(member.QueuedAt) || proof[0].Identity != member.Identity || proof[0].EnvelopeBytes != member.EnvelopeBytes {
		return nil, true, ErrIntegrity
	}
	state, err := t.custodyCoverage(h)
	if err != nil {
		return nil, true, err
	}
	index := int((member.Ordinal - 1) / custodySealPageSize)
	if index >= state.CellsCreated && state.Allocated[index/64]&(1<<uint(index%64)) == 0 {
		return c, true, nil
	}
	cell, exists, err := t.custodyCoverageCell(h, state, index)
	if err != nil {
		return nil, true, err
	}
	if !exists {
		return nil, true, ErrIntegrity
	}
	offset := int((member.Ordinal - 1) % custodySealPageSize)
	overdueAt, overdueSegment, overdue := cell.overdueAt(offset)
	if overdue {
		c.State = contract.ArchiveOverdue
		c.History = append(c.History, contract.CustodyRevision{Revision: 2, State: contract.ArchiveOverdue, Transition: contract.CustodyOverdue, At: overdueAt, SegmentID: overdueSegment, Reason: "pending beyond the authenticated archive bound (not a loss claim)"})
	}
	if cell.Unclaimed.has(offset) {
		return c, true, nil
	}
	if cell.Excluded.has(offset) {
		return nil, true, fmt.Errorf("%w: materialized custody override is missing", ErrIntegrity)
	}
	for _, a := range cell.Assignments {
		if a.Active.has(offset) {
			c.SegmentID = a.Segment
			if a.CommittedAt != nil {
				c.State = contract.ArchiveCommitted
				c.VersionID = a.VersionID
				at := *a.CommittedAt
				c.CommittedAt = &at
				transition := contract.CustodyCommitted
				if overdue {
					transition = contract.CustodyRecovered
				}
				c.History = append(c.History, contract.CustodyRevision{Revision: len(c.History) + 1, State: contract.ArchiveCommitted, Transition: transition, At: at, SegmentID: a.Segment})
				if g.Kind == GroupKindHTTP && g.RawRetiredAt != nil {
					// The revision ordinary retention appends when a
					// record's raw period ends, read from the group's own
					// retirement instead of a per-record row.
					c.History = append(c.History, contract.CustodyRevision{Revision: len(c.History) + 1, State: contract.ArchiveCommitted, Transition: contract.CustodyExpired, At: *g.RawRetiredAt, SegmentID: a.Segment, Reason: HTTPRawExpiryReason})
				}
			}
			return c, true, nil
		}
	}
	return nil, true, ErrIntegrity
}

// NativeSensorAdmissionBatch skips only obsolete common-custody prefetches.
// The global record identity/duplicate/source/epoch checks still run normally.
func (t *Tx) NativeSensorAdmissionBatch() bool { return t.nativeSensorAdmissionBatch }

// ForEachNativeCustody is a potentially large read/export operation, never
// used by ordinary archive claim/publication/retirement writer transactions.
// Exact paginated APIs may stop the callback with ErrStop.
func (t *Tx) ForEachNativeCustody(fn func(string, *NativeCustody) error) error {
	if fn == nil {
		return ErrIntegrity
	}
	return t.ForEach(bucketRecords, "", "", func(id string, _ []byte) error {
		c, handled, err := t.ResolveNativeCustody(id)
		if err != nil {
			return err
		}
		if !handled || c == nil || c.Ordinary {
			return nil
		}
		return fn(id, c)
	})
}
