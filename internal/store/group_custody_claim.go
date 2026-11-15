package store

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"fmt"
	"math"
	"math/bits"
	"time"

	"github.com/drost-ai/sentry/internal/contract"
)

const custodyCoverageState = "group_custody_coverage"

// One cell covers exactly one immutable membership page. Bit positions are
// ordinals within that page, never producer sequence or opaque-ID intervals.
type custodyBits [4]uint64

func fullCustodyBits(n int) (out custodyBits) {
	for i := 0; i < n; i++ {
		out[i/64] |= 1 << uint(i%64)
	}
	return
}
func (b custodyBits) count() (n uint64) {
	for _, word := range b {
		n += uint64(bits.OnesCount64(word))
	}
	return
}
func (b custodyBits) has(i int) bool { return i >= 0 && i < 256 && b[i/64]&(1<<uint(i%64)) != 0 }
func (b custodyBits) first(n int) (out custodyBits) {
	for i := 0; i < 256 && n > 0; i++ {
		if b.has(i) {
			out[i/64] |= 1 << uint(i%64)
			n--
		}
	}
	return
}
func (b custodyBits) without(other custodyBits) (out custodyBits) {
	for i := range b {
		out[i] = b[i] &^ other[i]
	}
	return
}

type groupCoverageState struct {
	UnfinishedAssignments *uint64 `json:"unfinished_assignments,omitempty"`
	legacyAssignments     bool
	Allocated             [7]uint64 `json:"allocated_cells"`
	Root                  string    `json:"root"`
	Version               uint64    `json:"version"`
	CellsCreated          int       `json:"cells_created"`
	NextCell              int       `json:"next_cell"`
	Committed             uint64    `json:"committed"`
	Excluded              uint64    `json:"excluded"`
	MAC                   string    `json:"mac"`
}
type coverageAssignment struct {
	Cancelled       bool        `json:"cancelled,omitempty"`
	Segment         string      `json:"segment"`
	Grant           custodyBits `json:"original_grant"`
	Active          custodyBits `json:"active"`
	ClaimMAC        string      `json:"claim_mac"`
	History         string      `json:"claim_history"`
	VersionID       string      `json:"version_id,omitempty"`
	ManifestVersion string      `json:"manifest_version,omitempty"`
	ObjectSHA256    string      `json:"object_sha256,omitempty"`
	ManifestSHA256  string      `json:"manifest_sha256,omitempty"`
	CommittedAt     *time.Time  `json:"committed_at,omitempty"`
}
type groupCoverageCell struct {
	Overdue     []custodyOverdueSpan          `json:"overdue,omitempty"`
	Root        string                        `json:"root"`
	Index       int                           `json:"index"`
	Count       int                           `json:"count"`
	Version     uint64                        `json:"version"`
	Unclaimed   custodyBits                   `json:"unclaimed"`
	Excluded    custodyBits                   `json:"excluded"`
	Assignments map[string]coverageAssignment `json:"assignments"`
	MAC         string                        `json:"mac"`
}

func (s *Store) coverageStateMAC(v groupCoverageState) string {
	v.MAC = ""
	raw, _ := json.Marshal(v)
	return s.MAC([]byte("custody-group-coverage/v1"), raw)
}
func (s *Store) coverageCellMAC(v groupCoverageCell) string {
	v.MAC = ""
	raw, _ := json.Marshal(v)
	return s.MAC([]byte("custody-cell-coverage/v1"), raw)
}
func coverageStateKey(group string) string { return "state/" + group }
func coverageCellKey(group string, index int) string {
	return fmt.Sprintf("cell/%s/%08x", group, index)
}
func (t *Tx) coverageGet(group, key string, out any) (bool, error) {
	t.rememberGroup(custodyCoverageState, key, group+"_d")
	return t.Get(custodyCoverageState, key, out)
}
func (t *Tx) putCoverageValue(group, key string, value any) error {
	restore, err := t.RouteGroup(group+"_d", custodyCoverageState)
	if err != nil {
		return err
	}
	defer restore()
	return t.Put(custodyCoverageState, key, value)
}
func (t *Tx) initializeCustodyCoverage(h GroupCustodySeal) error {
	v := groupCoverageState{Root: h.MAC, Version: 1}
	v.setUnfinishedAssignments(0)
	v.MAC = t.s.coverageStateMAC(v)
	if err := t.putCoverageValue(h.Group, coverageStateKey(h.Group), v); err != nil {
		return err
	}
	if v.NextCell == len(h.PageDigests) {
		return t.Delete(nativeCustodyReadyQueue, h.Group)
	}
	return nil
}
func (t *Tx) custodyCoverage(h *GroupCustodySeal) (groupCoverageState, error) {
	var v groupCoverageState
	found, err := t.coverageGet(h.Group, coverageStateKey(h.Group), &v)
	if err != nil {
		return v, err
	}
	if !found || v.Root != h.MAC || v.Version == 0 || v.CellsCreated < 0 || v.CellsCreated > len(h.PageDigests) || v.NextCell < 0 || v.NextCell > v.CellsCreated || v.Committed > h.Count || v.Excluded > h.Count-v.Committed || len(v.MAC) != 64 || subtle.ConstantTimeCompare([]byte(v.MAC), []byte(t.s.coverageStateMAC(v))) != 1 {
		return v, ErrIntegrity
	}
	for index := 0; index < 7*64; index++ {
		allocated := v.Allocated[index/64]&(1<<uint(index%64)) != 0
		if index >= len(h.PageDigests) && allocated || index < v.CellsCreated && !allocated {
			return v, ErrIntegrity
		}
	}
	if v.UnfinishedAssignments == nil {
		// Old signed states genuinely omitted this field. Missing current
		// state is never permission: reconstruct from authenticated cells.
		n, err := t.countUnfinishedAssignments(h, v)
		if err != nil {
			return v, err
		}
		v.setUnfinishedAssignments(n)
		v.legacyAssignments = true
		// Keep the original stored MAC as the snapshot/CAS identity. Only a
		// later actual state mutation signs and persists the new field.
	}
	return v, nil
}

// Offline validation and authentic legacy conversion use exact assignments;
// normal current-format retirement reads only the authenticated aggregate.
func (t *Tx) countUnfinishedAssignments(h *GroupCustodySeal, v groupCoverageState) (uint64, error) {
	if len(h.PageDigests) > len(v.Allocated)*64 {
		return 0, ErrIntegrity
	}
	var n uint64
	for index := 0; index < len(h.PageDigests); index++ {
		if v.Allocated[index/64]&(1<<uint(index%64)) == 0 {
			continue
		}
		cell, found, err := t.custodyCoverageCell(h, v, index)
		if err != nil {
			return 0, err
		}
		if !found {
			return 0, ErrIntegrity
		}
		for _, assignment := range cell.Assignments {
			if !assignment.Cancelled && assignment.CommittedAt == nil {
				if n == math.MaxUint64 {
					return 0, ErrIntegrity
				}
				n++
			}
		}
	}
	return n, nil
}

func (v *groupCoverageState) setUnfinishedAssignments(n uint64) {
	// Never mutate a pointer shared with a prepared/captured state copy.
	v.UnfinishedAssignments = &n
}
func (t *Tx) custodyCoverageCell(h *GroupCustodySeal, v groupCoverageState, index int) (groupCoverageCell, bool, error) {
	var cell groupCoverageCell
	found, err := t.coverageGet(h.Group, coverageCellKey(h.Group, index), &cell)
	if err != nil {
		return cell, false, err
	}
	if index < 0 || index >= len(h.PageDigests) {
		return cell, found, ErrIntegrity
	}
	count := int(min(uint64(custodySealPageSize), h.Count-uint64(index*custodySealPageSize)))
	if !found {
		if v.Allocated[index/64]&(1<<uint(index%64)) != 0 || index < v.CellsCreated {
			return cell, false, fmt.Errorf("%w: allocated custody cell missing", ErrIntegrity)
		}
		return groupCoverageCell{Root: h.MAC, Index: index, Count: count, Version: 1, Unclaimed: fullCustodyBits(count), Assignments: map[string]coverageAssignment{}}, false, nil
	}
	if v.Allocated[index/64]&(1<<uint(index%64)) == 0 {
		return cell, true, ErrIntegrity
	}
	if cell.Root != h.MAC || cell.Index != index || cell.Count != count || cell.Version == 0 || len(cell.MAC) != 64 || subtle.ConstantTimeCompare([]byte(cell.MAC), []byte(t.s.coverageCellMAC(cell))) != 1 {
		return cell, true, ErrIntegrity
	}
	var notified custodyBits
	if len(cell.Overdue) > cell.Count {
		return cell, true, ErrIntegrity
	}
	for _, span := range cell.Overdue {
		if span.At.IsZero() || span.Mask.count() == 0 || span.Mask.without(fullCustodyBits(count)).count() != 0 {
			return cell, true, ErrIntegrity
		}
		for i := range notified {
			if notified[i]&span.Mask[i] != 0 {
				return cell, true, ErrIntegrity
			}
			notified[i] |= span.Mask[i]
		}
	}
	seen := cell.Unclaimed
	add := func(mask custodyBits) bool {
		for i := range seen {
			if seen[i]&mask[i] != 0 {
				return false
			}
			seen[i] |= mask[i]
		}
		return true
	}
	if !add(cell.Excluded) {
		return cell, true, ErrIntegrity
	}
	for key, a := range cell.Assignments {
		if a.Cancelled && (a.Active.count() != 0 || a.CommittedAt != nil) {
			return cell, true, ErrIntegrity
		}
		if key != a.Segment || !contract.ValidID("sg", key) || !shaRE.MatchString(a.ClaimMAC) || !shaRE.MatchString(a.History) || a.Grant.count() == 0 || a.Grant.without(fullCustodyBits(count)).count() != 0 || a.Active.without(a.Grant).count() != 0 || !add(a.Active) || (a.CommittedAt == nil && (a.VersionID != "" || a.ManifestVersion != "")) || (a.CommittedAt != nil && !validCustodyObjectProof(CustodyObjectProof{Segment: key, ObjectVersion: a.VersionID, ObjectSHA256: a.ObjectSHA256, ManifestVersion: a.ManifestVersion, ManifestSHA256: a.ManifestSHA256})) {
			return cell, true, ErrIntegrity
		}
	}
	if seen != fullCustodyBits(count) {
		return cell, true, fmt.Errorf("%w: custody coverage hole or overlap", ErrIntegrity)
	}
	return cell, true, nil
}

// PreparedCustodyClaim conveys only immutable authenticated facts. The writer
// rechecks current history, certificate, cell ownership and lease before use.
// Members returns detached facts and does not transfer publication authority.
type PreparedCustodyClaim struct {
	head     GroupCustodySeal
	before   groupCoverageState
	cell     groupCoverageCell
	existed  bool
	segment  string
	selected custodyBits
	history  string
	members  []CustodyMember
	mac      string
}

func (p *PreparedCustodyClaim) Members() []CustodyMember {
	if p == nil {
		return nil
	}
	return append([]CustodyMember(nil), p.members...)
}
func (p *PreparedCustodyClaim) Group() string {
	if p == nil {
		return ""
	}
	return p.head.Group
}
func (s *Store) preparedClaimMAC(p *PreparedCustodyClaim) string {
	raw, _ := json.Marshal(struct {
		Root, CellMAC, Segment, History string
		Cell                            int
		Created, Next                   int
		Selected                        custodyBits
		Members                         []CustodyMember
	}{p.head.MAC, p.cell.MAC, p.segment, p.history, p.cell.Index, p.before.CellsCreated, p.before.NextCell, p.selected, p.members})
	return s.MAC([]byte("custody-prepared-claim/v1"), raw)
}

// PrepareCustodyClaim chooses at most256 exact ordinal members off the writer.
// This first path advances through fresh cells. Sparse retry/exception cells
// are a separate work source and cannot be silently skipped by this cursor.
func (s *Store) PrepareCustodyClaim(ctx context.Context, group, segment string, limit int) (*PreparedCustodyClaim, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if !contract.ValidID("sg", segment) || limit < 1 || limit > 256 {
		return nil, ErrIntegrity
	}
	p := &PreparedCustodyClaim{segment: segment}
	err := s.custodyView(ctx, func(t *Tx) error {
		// A read is run again on a fresh snapshot if a group slot it had
		// not read yet was retired under it (Store.View): start over.
		*p = PreparedCustodyClaim{segment: segment}
		h, err := t.GroupCustodySeal(group)
		if err != nil {
			return err
		}
		g, err := t.EvidenceGroup(group)
		if err != nil {
			return err
		}
		if g == nil || g.RawRetiredAt != nil || g.DerivedRetiredAt != nil {
			return groupChanged()
		}
		v, err := t.custodyCoverage(h)
		if err != nil {
			return err
		}
		if v.NextCell >= len(h.PageDigests) {
			return nil
		}
		cell, found, err := t.custodyCoverageCell(h, v, v.NextCell)
		if err != nil {
			return err
		}
		if cell.Unclaimed.count() == 0 {
			return ErrIntegrity
		}
		p.head, p.before, p.cell, p.existed, p.history = *h, v, cell, found, t.ArchivePlacementHistory()
		p.selected = cell.Unclaimed.first(limit)
		first := uint64(cell.Index*custodySealPageSize + 1)
		members, err := t.GroupCustodyMembers(group, first, first+uint64(cell.Count)-1)
		if err != nil {
			return err
		}
		for i, m := range members {
			if p.selected.has(i) {
				p.members = append(p.members, m)
			}
		}
		if uint64(len(p.members)) != p.selected.count() {
			return ErrIntegrity
		}
		p.mac = s.preparedClaimMAC(p)
		return nil
	})
	if err != nil {
		return nil, err
	}
	if len(p.members) == 0 {
		return nil, nil
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return p, nil
}

// ApplyCustodyClaim reserves exactly the prepared native bits. The caller must
// create its segment/work in this same transaction. No base-record read/write
// occurs here; authorization may not be nil and always runs before mutation.
func (t *Tx) ApplyCustodyClaim(p *PreparedCustodyClaim, authorize func(*Tx) error) error {
	if authorize == nil {
		return ErrIntegrity
	}
	if err := authorize(t); err != nil {
		return err
	}
	if p == nil || len(p.mac) != 64 || subtle.ConstantTimeCompare([]byte(p.mac), []byte(t.s.preparedClaimMAC(p))) != 1 {
		return ErrIntegrity
	}
	if p.history != t.ArchivePlacementHistory() {
		return groupChanged()
	}
	h, err := t.GroupCustodySeal(p.head.Group)
	if err != nil {
		return err
	}
	g, err := t.EvidenceGroup(p.head.Group)
	if err != nil {
		return err
	}
	if g == nil || g.RawRetiredAt != nil || g.DerivedRetiredAt != nil {
		return groupChanged()
	}
	if h.MAC != p.head.MAC {
		return groupChanged()
	}
	v, err := t.custodyCoverage(h)
	if err != nil {
		return err
	}
	cell, existed, err := t.custodyCoverageCell(h, v, p.cell.Index)
	if err != nil {
		return err
	}
	if a, found := cell.Assignments[p.segment]; found {
		if !a.Cancelled && a.ClaimMAC == p.mac && a.Grant == p.selected {
			return nil
		}
		return groupChanged()
	}
	if v.CellsCreated != p.before.CellsCreated || v.NextCell != p.before.NextCell || existed != p.existed || cell.MAC != p.cell.MAC || p.selected.count() == 0 || p.selected.without(cell.Unclaimed).count() != 0 {
		return groupChanged()
	}
	if v.Version == math.MaxUint64 || cell.Version == math.MaxUint64 || *v.UnfinishedAssignments == math.MaxUint64 {
		return ErrIntegrity
	}
	cell.Unclaimed = cell.Unclaimed.without(p.selected)
	cell.Assignments[p.segment] = coverageAssignment{Segment: p.segment, Grant: p.selected, Active: p.selected, ClaimMAC: p.mac, History: p.history}
	v.setUnfinishedAssignments(*v.UnfinishedAssignments + 1)
	cell.Version++
	cell.MAC = t.s.coverageCellMAC(cell)
	if !existed {
		v.Allocated[cell.Index/64] |= 1 << uint(cell.Index%64)
	}
	v.CellsCreated = max(v.CellsCreated, cell.Index+1)
	if cell.Unclaimed.count() == 0 {
		v.NextCell++
	}
	for v.NextCell < len(h.PageDigests) && v.NextCell != cell.Index && v.Allocated[v.NextCell/64]&(1<<uint(v.NextCell%64)) != 0 {
		next, _, err := t.custodyCoverageCell(h, v, v.NextCell)
		if err != nil {
			return err
		}
		if next.Unclaimed.count() != 0 {
			break
		}
		v.NextCell++
	}
	v.CellsCreated = max(v.CellsCreated, v.NextCell)
	v.Version++
	v.MAC = t.s.coverageStateMAC(v)
	if err := t.putCoverageValue(h.Group, coverageCellKey(h.Group, cell.Index), cell); err != nil {
		return err
	}
	if err := t.putCoverageValue(h.Group, coverageStateKey(h.Group), v); err != nil {
		return err
	}
	if v.NextCell == len(h.PageDigests) {
		return t.Delete(nativeCustodyReadyQueue, h.Group)
	}
	return nil
}
