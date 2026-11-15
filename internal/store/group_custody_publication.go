package store

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"fmt"
	"math"
	"time"
	"unicode/utf8"

	"github.com/drost-ai/sentry/internal/contract"
)

// CustodyClaimReference identifies a durable claim, never a reusable slot.
// Its root and current history are authenticated during preparation below.
type CustodyClaimReference struct {
	Group    string `json:"group"`
	Cell     int    `json:"cell"`
	Segment  string `json:"segment"`
	Root     string `json:"admission_root"`
	ClaimMAC string `json:"claim_mac"`
	History  string `json:"claim_history"`
}

func (p *PreparedCustodyClaim) Reference() CustodyClaimReference {
	if p == nil {
		return CustodyClaimReference{}
	}
	return CustodyClaimReference{Group: p.head.Group, Cell: p.cell.Index, Segment: p.segment, Root: p.head.MAC, ClaimMAC: p.mac, History: p.history}
}

// CustodyObjectProof names the exact verified object and manifest. The caller's
// publication authorization must recheck these facts against its durable
// segment/work and verified IO, in the SAME transaction as coverage and frames.
// Store alone cannot assert that an object exists in an external object store.
type CustodyObjectProof struct {
	Segment         string `json:"segment"`
	ObjectVersion   string `json:"object_version"`
	ObjectSHA256    string `json:"object_sha256"`
	ManifestVersion string `json:"manifest_version"`
	ManifestSHA256  string `json:"manifest_sha256"`
}
type preparedCustodyCellPublication struct {
	Root, CellMAC, ClaimMAC string
	Ref                     CustodyClaimReference
	Active                  custodyBits
	CommittedAt             *time.Time
}
type CustodyPublicationMember struct {
	Group          string
	Member         CustodyMember
	OverdueAt      *time.Time
	OverdueSegment string
}
type PreparedCustodyPublication struct {
	proof    CustodyObjectProof
	history  string
	cells    []preparedCustodyCellPublication
	members  []CustodyPublicationMember
	mac      string
	deadline time.Time
}

func (p *PreparedCustodyPublication) Members() []CustodyPublicationMember {
	if p == nil {
		return nil
	}
	out := append([]CustodyPublicationMember(nil), p.members...)
	for i := range out {
		if out[i].OverdueAt != nil {
			at := *out[i].OverdueAt
			out[i].OverdueAt = &at
		}
	}
	return out
}
func (p *PreparedCustodyPublication) Proof() CustodyObjectProof {
	if p == nil {
		return CustodyObjectProof{}
	}
	return p.proof
}
func (s *Store) publicationMAC(p *PreparedCustodyPublication) string {
	raw, _ := json.Marshal(struct {
		Proof    CustodyObjectProof
		History  string
		Cells    []preparedCustodyCellPublication
		Members  []CustodyPublicationMember
		Deadline time.Time
	}{p.proof, p.history, p.cells, p.members, p.deadline})
	return s.MAC([]byte("custody-prepared-publication/v1"), raw)
}
func validCustodyObjectProof(p CustodyObjectProof) bool {
	return utf8.ValidString(p.ObjectVersion) && utf8.ValidString(p.ManifestVersion) && contract.ValidID("sg", p.Segment) && len(p.ObjectVersion) > 0 && len(p.ObjectVersion) <= 4096 && len(p.ManifestVersion) > 0 && len(p.ManifestVersion) <= 4096 && shaRE.MatchString(p.ObjectSHA256) && shaRE.MatchString(p.ManifestSHA256)
}
func (s *Store) PrepareCustodyPublication(ctx context.Context, proof CustodyObjectProof, refs []CustodyClaimReference) (*PreparedCustodyPublication, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if !validCustodyObjectProof(proof) || len(refs) == 0 || len(refs) > 256 {
		return nil, ErrIntegrity
	}
	p := &PreparedCustodyPublication{proof: proof}
	err := s.custodyView(ctx, func(t *Tx) error {
		// A read is run again on a fresh snapshot if a group slot it had
		// not read yet was retired under it (Store.View): start over.
		*p = PreparedCustodyPublication{proof: proof}
		p.history = t.ArchivePlacementHistory()
		seenCells := map[CustodyClaimReference]bool{}
		seenMembers := map[string]bool{}
		for _, ref := range refs {
			if err := ctx.Err(); err != nil {
				return err
			}
			if ref.Segment != proof.Segment || seenCells[ref] {
				return ErrIntegrity
			}
			seenCells[ref] = true
			h, err := t.GroupCustodySeal(ref.Group)
			if err != nil {
				return err
			}
			if ref.Root != h.MAC || len(ref.ClaimMAC) != 64 || ref.History == "" {
				return groupChanged()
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
				return groupChanged()
			}
			assignment, found := cell.Assignments[ref.Segment]
			if !found || assignment.Cancelled || ref.ClaimMAC != assignment.ClaimMAC || ref.History != assignment.History {
				return groupChanged()
			}
			if assignment.CommittedAt == nil && assignment.History != p.history {
				return groupChanged()
			}
			if assignment.CommittedAt != nil && (assignment.VersionID != proof.ObjectVersion || assignment.ManifestVersion != proof.ManifestVersion || assignment.ObjectSHA256 != proof.ObjectSHA256 || assignment.ManifestSHA256 != proof.ManifestSHA256) {
				return groupChanged()
			}
			p.cells = append(p.cells, preparedCustodyCellPublication{h.MAC, cell.MAC, assignment.ClaimMAC, ref, assignment.Active, assignment.CommittedAt})
			first := uint64(cell.Index*custodySealPageSize + 1)
			members, err := t.GroupCustodyMembers(ref.Group, first, first+uint64(cell.Count)-1)
			if err != nil {
				return err
			}
			group, err := t.EvidenceGroup(ref.Group)
			if err != nil {
				return err
			}
			if group == nil {
				return ErrIntegrity
			}
			if assignment.CommittedAt == nil && (group.RawRetiredAt != nil || group.DerivedRetiredAt != nil) {
				return groupChanged()
			}
			for i, m := range members {
				if assignment.Active.has(i) {
					overdueAt, overdueSegment, notified := cell.overdueAt(i)
					due := m.QueuedAt.Add(group.CustodyOverdueAfter())
					if assignment.CommittedAt == nil && !notified {
						if p.deadline.IsZero() || due.Before(p.deadline) {
							p.deadline = due
						}
						if !s.clock().Before(due) {
							return fmt.Errorf("%w: native overdue transition must be committed first", ErrIntegrity)
						}
					}
					if seenMembers[m.EvidenceID] {
						return ErrIntegrity
					}
					seenMembers[m.EvidenceID] = true
					item := CustodyPublicationMember{Group: ref.Group, Member: m, OverdueSegment: overdueSegment}
					if notified {
						at := overdueAt
						item.OverdueAt = &at
					}
					p.members = append(p.members, item)
				}
			}
		}
		if len(p.members) == 0 {
			// Every authenticated original grant member can legitimately have
			// materialized. The old grant needs exact cancellation, not a
			// fabricated empty commitment or an endless integrity retry.
			return groupChanged()
		}
		if len(p.members) > 256 {
			return ErrIntegrity
		}
		p.mac = s.publicationMAC(p)
		return nil
	})
	if err != nil {
		return nil, err
	}
	return p, ctx.Err()
}

type checkedCustodyPublication struct {
	head       *GroupCustodySeal
	cell       groupCoverageCell
	assignment coverageAssignment
}

func (t *Tx) checkCustodyPublication(p *PreparedCustodyPublication) ([]checkedCustodyPublication, bool, error) {
	if p == nil || !validCustodyObjectProof(p.proof) || len(p.cells) == 0 || len(p.cells) > 256 || len(p.members) == 0 || len(p.members) > 256 || len(p.mac) != 64 || subtle.ConstantTimeCompare([]byte(p.mac), []byte(t.s.publicationMAC(p))) != 1 {
		return nil, false, ErrIntegrity
	}
	if p.history != t.ArchivePlacementHistory() {
		return nil, false, groupChanged()
	}
	var out []checkedCustodyPublication
	complete := 0
	for _, c := range p.cells {
		h, err := t.GroupCustodySeal(c.Ref.Group)
		if err != nil {
			return nil, false, err
		}
		if h.MAC != c.Root {
			return nil, false, groupChanged()
		}
		state, err := t.custodyCoverage(h)
		if err != nil {
			return nil, false, err
		}
		cell, found, err := t.custodyCoverageCell(h, state, c.Ref.Cell)
		if err != nil {
			return nil, false, err
		}
		if !found {
			return nil, false, groupChanged()
		}
		assignment, found := cell.Assignments[p.proof.Segment]
		if !found || assignment.Cancelled || assignment.ClaimMAC != c.ClaimMAC || assignment.Active != c.Active {
			return nil, false, groupChanged()
		}
		if assignment.CommittedAt != nil {
			if assignment.VersionID != p.proof.ObjectVersion || assignment.ManifestVersion != p.proof.ManifestVersion || assignment.ObjectSHA256 != p.proof.ObjectSHA256 || assignment.ManifestSHA256 != p.proof.ManifestSHA256 {
				return nil, false, groupChanged()
			}
			complete++
		} else if cell.MAC != c.CellMAC {
			return nil, false, groupChanged()
		}
		out = append(out, checkedCustodyPublication{h, cell, assignment})
	}
	if complete != 0 && complete != len(out) {
		return nil, false, ErrIntegrity
	}
	if complete != len(out) && !p.deadline.IsZero() && !t.s.clock().Before(p.deadline) {
		return nil, false, fmt.Errorf("%w: native overdue transition is not yet installed", ErrIntegrity)
	}
	return out, complete == len(out), nil
}

// ApplyCustodyPublication preserves an old-state view while the callback emits
// all frames and completes its ordinary members/segment/work. It revalidates
// coverage AFTER that callback, then installs native commitment atomically.
// Once the publication callback starts, any failure aborts the containing
// transaction. Initial authorization must not emit this publication's lifecycle
// writes; pre-callback validation conflicts may be handled without mutation.
// There are no base-member reads or per-member custody/pending writes here.
func (t *Tx) applyCustodyPublication(p *PreparedCustodyPublication, authorize func(*Tx, CustodyObjectProof) error, publish func(*Tx, time.Time) error) (err error) {
	if t.custodyPublicationActive {
		t.fail(ErrIntegrity)
		return ErrIntegrity
	}
	entered, finished := false, false
	defer func() {
		if entered {
			t.custodyPublicationActive = false
			if !finished || err != nil {
				if err != nil {
					t.fail(err)
				} else {
					t.fail(ErrIntegrity)
				}
			}
		}
	}()
	if authorize == nil || publish == nil || p == nil {
		return ErrIntegrity
	}
	if err := authorize(t, p.proof); err != nil {
		return err
	}
	_, complete, err := t.checkCustodyPublication(p)
	if err != nil || complete {
		return err
	}
	entered = true
	t.custodyPublicationActive = true
	at := t.s.clock().UTC()
	if err := publish(t, at); err != nil {
		return err
	}
	if err := authorize(t, p.proof); err != nil {
		return err
	}
	checked, complete, err := t.checkCustodyPublication(p)
	if err != nil {
		return err
	}
	if complete {
		return groupChanged()
	}
	// The callback may update unrelated cells and counters. Read current group
	// aggregates rather than using a pre-preparation total or replacing it.
	for _, c := range checked {
		state, err := t.custodyCoverage(c.head)
		if err != nil {
			return err
		}
		count := c.assignment.Active.count()
		if state.Version == math.MaxUint64 || c.cell.Version == math.MaxUint64 || count > c.head.Count-state.Committed-state.Excluded || *state.UnfinishedAssignments == 0 {
			return ErrIntegrity
		}
		assignment := c.assignment
		assignment.CommittedAt = &at
		assignment.VersionID = p.proof.ObjectVersion
		assignment.ManifestVersion = p.proof.ManifestVersion
		assignment.ObjectSHA256 = p.proof.ObjectSHA256
		assignment.ManifestSHA256 = p.proof.ManifestSHA256
		c.cell.Assignments[p.proof.Segment] = assignment
		c.cell.Version++
		c.cell.MAC = t.s.coverageCellMAC(c.cell)
		state.Committed += count
		state.setUnfinishedAssignments(*state.UnfinishedAssignments - 1)
		state.Version++
		state.MAC = t.s.coverageStateMAC(state)
		if err := t.putCoverageValue(c.head.Group, coverageCellKey(c.head.Group, c.cell.Index), c.cell); err != nil {
			return err
		}
		if err := t.putCoverageValue(c.head.Group, coverageStateKey(c.head.Group), state); err != nil {
			return err
		}
		if state.Committed+state.Excluded == c.head.Count {
			if err := t.ScheduleEvidenceGroup(c.head.Group, t.s.clock()); err != nil {
				return err
			}
		}
	}
	finished = true
	return nil
}
