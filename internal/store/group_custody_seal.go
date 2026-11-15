package store

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/drost-ai/sentry/internal/catalog"
	"github.com/drost-ai/sentry/internal/contract"
)

const custodyMemberPages = "group_custody_members"
const custodySealState = "group_custody_seals"
const custodySealPageSize = 256
const custodySealStagePages = 8

// CustodyMember is an authenticated immutable admission header. Archive bodies
// remain in the existing encrypted envelope store; this is not another body copy.
type CustodyMember struct {
	Ordinal       uint64                    `json:"ordinal"`
	EvidenceID    string                    `json:"evidence_id"`
	Identity      contract.EvidenceIdentity `json:"identity"`
	Kind          string                    `json:"kind"`
	DigestMAC     string                    `json:"digest_mac"`
	QueuedAt      time.Time                 `json:"queued_at"`
	EnvelopeBytes int64                     `json:"envelope_bytes"`
	AdmissionMAC  string                    `json:"admission_mac,omitempty"`
}

func memberFromRecord(e *recordEntry) CustodyMember {
	return CustodyMember{e.GroupOrdinal, e.EvidenceID, e.Identity, e.Kind, e.DigestMAC, e.LocalDurableAt.UTC(), e.ArchiveEnvelopeBytes, e.GroupMemberMAC}
}
func (s *Store) memberMAC(g *EvidenceGroup, m CustodyMember) string {
	m.AdmissionMAC = ""
	raw, _ := json.Marshal(struct {
		Group  string
		Member CustodyMember
	}{g.Identity.MAC, m})
	return s.MAC([]byte("custody-member-admission/v1"), raw)
}
func (t *Tx) memberAdmissionMAC(g *EvidenceGroup, e *recordEntry) string {
	return t.s.memberMAC(g, memberFromRecord(e))
}

// SealedCustodyMember returns a record's authenticated admission header when
// the record is a member of a sealed-custody group, verified against that
// group, and nil otherwise.
func (t *Tx) SealedCustodyMember(evidenceID string) (*CustodyMember, error) {
	var row recordEntry
	found, err := t.readRecordEntry(evidenceID, &row)
	if err != nil || !found || row.Group == "" {
		return nil, err
	}
	g, err := t.EvidenceGroup(row.Group)
	if err != nil || g == nil || !g.SealedCustody() {
		return nil, err
	}
	m := memberFromRecord(&row)
	if subtle.ConstantTimeCompare([]byte(t.s.memberMAC(g, m)), []byte(m.AdmissionMAC)) != 1 {
		return nil, fmt.Errorf("%w: custody member admission does not authenticate", ErrIntegrity)
	}
	if err := t.s.validateCustodyMember(g, m); err != nil {
		return nil, err
	}
	return &m, nil
}

func (s *Store) validateCustodyMember(g *EvidenceGroup, m CustodyMember) error {
	if !g.SealedCustody() || m.Ordinal == 0 || m.Ordinal > g.Count || m.Identity.EvidenceID() != m.EvidenceID || m.Identity.Installation != s.inst || m.Identity.Target != g.Target || !groupAdmitsKind(g, m.Kind) || m.QueuedAt.IsZero() || m.EnvelopeBytes <= 0 || !shaRE.MatchString(m.DigestMAC) || len(m.AdmissionMAC) != 64 || subtle.ConstantTimeCompare([]byte(m.AdmissionMAC), []byte(s.memberMAC(g, m))) != 1 {
		return fmt.Errorf("%w: invalid custody admission member", ErrIntegrity)
	}
	return nil
}

// custodyNativeBinding is part of the versioned MAC format. Never embed the
// backend DTO: unrelated future fields must not change old proof signatures.
type custodyNativeBinding struct {
	ID            string `json:"id"`
	Slot          int    `json:"slot"`
	Generation    uint64 `json:"generation"`
	ValueRevision uint64 `json:"value_revision"`
}
type GroupCustodySeal struct {
	Version      int                  `json:"version"`
	Group        string               `json:"group"`
	AdmissionMAC string               `json:"admission_mac"`
	History      string               `json:"history"`
	Native       custodyNativeBinding `json:"native"`
	Count        uint64               `json:"count"`
	PageDigests  []string             `json:"page_digests"`
	MAC          string               `json:"mac"`
}

func (h GroupCustodySeal) signing() []byte { h.MAC = ""; raw, _ := json.Marshal(h); return raw }
func (s *Store) sealMAC(h GroupCustodySeal) string {
	return s.MAC([]byte("custody-complete-membership/v1"), h.signing())
}

type preparedGroupCustodySeal struct {
	head  GroupCustodySeal
	pages [][]byte
}
type custodySealProgress struct {
	Root  string
	Pages int
	MAC   string
}

func (s *Store) progressMAC(p custodySealProgress) string {
	p.MAC = ""
	raw, _ := json.Marshal(p)
	return s.MAC([]byte("custody-seal-stage/v1"), raw)
}
func pageKey(root string, index int) string { return fmt.Sprintf("%s/%08x", root, index) }
func pageDigest(raw []byte) string          { sum := sha256.Sum256(raw); return hex.EncodeToString(sum[:]) }

// prepareGroupCustodySeal scans closed, already committed headers off the writer.
// Each header was authenticated at admission. Ordinal density is checked exactly,
// independently of producer sequence bounds and opaque evidence-ID ordering.
func (s *Store) prepareGroupCustodySeal(id string) (*preparedGroupCustodySeal, error) {
	return s.prepareGroupCustodySealContext(context.Background(), id)
}
func (s *Store) custodyView(ctx context.Context, fn func(*Tx) error) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	done, err := s.operation()
	if err != nil {
		return err
	}
	defer done()
	defer s.enterTx()()
	return s.viewContext(ctx, fn)
}
func (s *Store) prepareGroupCustodySealContext(ctx context.Context, id string) (*preparedGroupCustodySeal, error) {
	p := &preparedGroupCustodySeal{}
	err := s.custodyView(ctx, func(t *Tx) error {
		// A read is run again on a fresh snapshot if a group slot it had
		// not read yet was retired under it (Store.View): start over.
		*p = preparedGroupCustodySeal{}
		g, err := t.EvidenceGroup(id)
		if err != nil {
			return err
		}
		if g == nil || !g.SealedCustody() || !g.Closed || g.SealedAt == nil || g.RawRetiredAt != nil || g.DerivedRetiredAt != nil || g.Count == 0 || g.Count > 100000 {
			return ErrIntegrity
		}
		native, err := t.nativeGroups()
		if err != nil {
			return err
		}
		state, found, err := native.GroupState(g.DerivedID())
		if err != nil {
			return err
		}
		if !found || state.Retired {
			return ErrIntegrity
		}
		p.head = GroupCustodySeal{Version: 1, Group: g.ID, AdmissionMAC: g.Identity.MAC, History: t.ArchivePlacementHistory(), Native: custodyNativeBinding{ID: state.ID, Slot: state.Slot, Generation: state.Generation, ValueRevision: state.ValueRevision}, Count: g.Count}
		members := make([]CustodyMember, g.Count)
		seen := make([]bool, g.Count)
		if err := native.ScanGroup(g.DerivedID(), bucketRecords, catalog.ScanOptions{}, func(k, v []byte) error {
			if err := ctx.Err(); err != nil {
				return err
			}
			var row recordEntry
			if json.Unmarshal(v, &row) != nil || row.Group != g.ID || row.EvidenceID != string(k) || !groupHolds(g, &row) || row.ExpiredAt != nil || row.EvictedAt != nil {
				return ErrIntegrity
			}
			m := memberFromRecord(&row)
			if err := s.validateCustodyMember(g, m); err != nil {
				return err
			}
			if seen[m.Ordinal-1] {
				return fmt.Errorf("%w: repeated custody ordinal", ErrIntegrity)
			}
			seen[m.Ordinal-1] = true
			// The signed page digest now authenticates these validated facts.
			// Keep the admission MAC in its original row, not a second copy.
			m.AdmissionMAC = ""
			members[m.Ordinal-1] = m
			return nil
		}); err != nil {
			return err
		}
		for _, ok := range seen {
			if !ok {
				return fmt.Errorf("%w: custody ordinal hole", ErrIntegrity)
			}
		}
		for start := 0; start < len(members); start += custodySealPageSize {
			end := min(start+custodySealPageSize, len(members))
			raw, err := json.Marshal(members[start:end])
			if err != nil {
				return err
			}
			p.pages = append(p.pages, raw)
			p.head.PageDigests = append(p.head.PageDigests, pageDigest(raw))
		}
		p.head.MAC = s.sealMAC(p.head)
		return nil
	})
	return p, err
}
func (t *Tx) checkPreparedCustodySeal(p *preparedGroupCustodySeal) error {
	if p == nil || p.head.Version != 1 || len(p.head.MAC) != 64 || subtle.ConstantTimeCompare([]byte(p.head.MAC), []byte(t.s.sealMAC(p.head))) != 1 {
		return ErrIntegrity
	}
	g, err := t.EvidenceGroup(p.head.Group)
	if err != nil {
		return err
	}
	if g == nil || !g.SealedCustody() || !g.Closed || g.SealedAt == nil || g.RawRetiredAt != nil || g.DerivedRetiredAt != nil || g.Count != p.head.Count || g.Identity.MAC != p.head.AdmissionMAC || t.ArchivePlacementHistory() != p.head.History {
		return groupChanged()
	}
	// Overlay writes have not advanced the backend fence yet. Never certify a
	// preimage while this callback has an unflushed base-record mutation.
	if len(t.ov.writes[bucketRecords]) != 0 {
		return groupChanged()
	}
	native, err := t.nativeGroups()
	if err != nil {
		return err
	}
	state, found, err := native.GroupState(g.DerivedID())
	if err != nil {
		return err
	}
	want := p.head.Native
	if !found || state.Retired || state.ID != want.ID || state.Slot != want.Slot || state.Generation != want.Generation || state.ValueRevision != want.ValueRevision {
		return groupChanged()
	}
	return nil
}
func (t *Tx) sealGet(group, key string, out any) (bool, error) {
	t.rememberGroup(custodySealState, key, group+"_d")
	return t.Get(custodySealState, key, out)
}
func (t *Tx) stageCustodySeal(p *preparedGroupCustodySeal) (bool, error) {
	done, _, err := t.stageCustodySealBudget(p, custodySealStagePages)
	return done, err
}
func (t *Tx) stageCustodySealBudget(p *preparedGroupCustodySeal, budget int) (bool, int, error) {
	if budget < 1 || budget > custodySealStagePages {
		return false, 0, ErrIntegrity
	}
	if err := t.checkPreparedCustodySeal(p); err != nil {
		return false, 0, err
	}
	root := p.head.MAC
	key := "progress/" + root
	var progress custodySealProgress
	found, err := t.sealGet(p.head.Group, key, &progress)
	if err != nil {
		return false, 0, err
	}
	if found {
		if progress.Root != root || progress.Pages < 0 || progress.Pages > len(p.pages) || subtle.ConstantTimeCompare([]byte(progress.MAC), []byte(t.s.progressMAC(progress))) != 1 {
			return false, 0, ErrIntegrity
		}
	} else {
		progress.Root = root
	}
	restore, err := t.RouteGroup(p.head.Group+"_d", custodyMemberPages, custodySealState)
	if err != nil {
		return false, 0, err
	}
	defer restore()
	start := progress.Pages
	end := min(progress.Pages+budget, len(p.pages))
	for i := progress.Pages; i < end; i++ {
		if pageDigest(p.pages[i]) != p.head.PageDigests[i] {
			return false, 0, ErrIntegrity
		}
		if err := t.PutRaw(custodyMemberPages, pageKey(root, i), p.pages[i]); err != nil {
			return false, 0, err
		}
	}
	progress.Pages = end
	progress.MAC = t.s.progressMAC(progress)
	if err := t.Put(custodySealState, key, progress); err != nil {
		return false, 0, err
	}
	return end == len(p.pages), end - start, nil
}
func (t *Tx) activateCustodySeal(p *preparedGroupCustodySeal) error {
	if err := t.checkPreparedCustodySeal(p); err != nil {
		return err
	}
	var progress custodySealProgress
	found, err := t.sealGet(p.head.Group, "progress/"+p.head.MAC, &progress)
	if err != nil {
		return err
	}
	if !found || progress.Root != p.head.MAC || progress.Pages != len(p.pages) || subtle.ConstantTimeCompare([]byte(progress.MAC), []byte(t.s.progressMAC(progress))) != 1 {
		return ErrIntegrity
	}
	var existing GroupCustodySeal
	found, err = t.sealGet(p.head.Group, "head/"+p.head.Group, &existing)
	if err != nil {
		return err
	}
	if found {
		if _, err := t.GroupCustodySeal(p.head.Group); err != nil {
			return err
		}
		if existing.MAC != p.head.MAC {
			return groupChanged()
		}
		return nil
	}
	restore, err := t.RouteGroup(p.head.Group+"_d", custodySealState)
	if err != nil {
		return err
	}
	defer restore()
	if err := t.Put(custodySealState, "head/"+p.head.Group, p.head); err != nil {
		return err
	}
	if err := t.installCustodyBinding(&p.head, p.head.Native); err != nil {
		return err
	}
	if err := t.initializeCustodyCoverage(p.head); err != nil {
		return err
	}
	if err := t.Delete(nativeCustodySealQueue, p.head.Group); err != nil {
		return err
	}
	if err := t.PutRaw(nativeCustodyReadyQueue, p.head.Group, []byte("1")); err != nil {
		return err
	}
	group, err := t.EvidenceGroup(p.head.Group)
	if err != nil {
		return err
	}
	if group == nil {
		return ErrIntegrity
	}
	return t.scheduleNativeOverdue(group)
}

// SealGroupCustody stages bounded pages, then atomically publishes a small root.
// A crash leaves only inaccessible staged pages; a retry reuses their progress.
func (s *Store) SealGroupCustody(ctx context.Context, id string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	// Existing authenticated roots retain their admission/history origin.
	// Idempotence checks the certificate and live value fence, not a new seal
	// under current history. Page bytes remain verified when actually read.
	active := false
	err := s.custodyView(ctx, func(t *Tx) error {
		g, err := t.EvidenceGroup(id)
		if err != nil {
			return err
		}
		if g == nil || !g.SealedCustody() {
			return ErrIntegrity
		}
		var head GroupCustodySeal
		found, err := t.sealGet(id, "head/"+id, &head)
		if err != nil || !found {
			return err
		}
		if _, err := t.GroupCustodySeal(id); err != nil {
			return err
		}
		active = true
		return nil
	})
	if err != nil || active {
		return err
	}
	p, err := s.prepareGroupCustodySealContext(ctx, id)
	if err != nil {
		return err
	}
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		done := false
		err := s.Update(func(t *Tx) error { var err error; done, err = t.stageCustodySeal(p); return err })
		if err != nil {
			return err
		}
		if done {
			break
		}
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	return s.Update(func(t *Tx) error { return t.activateCustodySeal(p) })
}

// GroupCustodySeal reads the complete certificate; absence in sealed mode is an
// integrity error, never an invented pending status. Imported physical bindings
// must be explicitly revalidated/rebound by restore before this can succeed.
func (t *Tx) GroupCustodySeal(id string) (*GroupCustodySeal, error) {
	// The certificate is checked against the backend's value fence, which an
	// unflushed write to this group has not advanced yet: never read it over
	// such a write. A record written elsewhere (another group, or the
	// ordinary relation) cannot change this group's values. That distinction
	// matters because a grouped write transaction is shared: a reader of a
	// closed group's custody state runs beside ingest commits that are
	// writing records of their own.
	for _, e := range t.ov.writes[bucketRecords] {
		if strings.HasPrefix(e.group, id+"_") {
			return nil, groupChanged()
		}
	}
	g, err := t.EvidenceGroup(id)
	if err != nil {
		return nil, err
	}
	if g == nil || !g.SealedCustody() || !g.Closed || g.SealedAt == nil {
		return nil, ErrIntegrity
	}
	var h GroupCustodySeal
	found, err := t.sealGet(id, "head/"+id, &h)
	if err != nil {
		return nil, err
	}
	if !found || h.Version != 1 || h.Group != id || h.AdmissionMAC != g.Identity.MAC || h.Count != g.Count || h.Count == 0 || len(h.PageDigests) != int((h.Count+custodySealPageSize-1)/custodySealPageSize) || len(h.MAC) != 64 || subtle.ConstantTimeCompare([]byte(h.MAC), []byte(t.s.sealMAC(h))) != 1 {
		return nil, ErrIntegrity
	}
	native, err := t.nativeGroups()
	if err != nil {
		return nil, err
	}
	now, found, err := native.GroupState(g.DerivedID())
	if err != nil {
		return nil, err
	}
	binding, err := t.currentCustodyBinding(&h)
	if err != nil {
		return nil, err
	}
	if !found || now.Retired || now.ID != binding.ID || now.Slot != binding.Slot || now.Generation != binding.Generation || now.ValueRevision != binding.ValueRevision {
		return nil, fmt.Errorf("%w: sealed admission values changed", ErrIntegrity)
	}
	return &h, nil
}
func (t *Tx) GroupCustodyMembers(id string, first, last uint64) ([]CustodyMember, error) {
	h, err := t.GroupCustodySeal(id)
	if err != nil {
		return nil, err
	}
	if first == 0 || last < first || last > h.Count || last-first >= custodySealPageSize {
		return nil, ErrIntegrity
	}
	native, err := t.nativeGroups()
	if err != nil {
		return nil, err
	}
	var out []CustodyMember
	for page := int((first - 1) / custodySealPageSize); page <= int((last-1)/custodySealPageSize); page++ {
		raw, err := native.GetGroup(id+"_d", custodyMemberPages, []byte(pageKey(h.MAC, page)))
		if err != nil {
			return nil, err
		}
		if pageDigest(raw) != h.PageDigests[page] {
			return nil, ErrIntegrity
		}
		var members []CustodyMember
		if json.Unmarshal(raw, &members) != nil || len(members) != int(min(uint64(custodySealPageSize), h.Count-uint64(page*custodySealPageSize))) {
			return nil, ErrIntegrity
		}
		for i, m := range members {
			if m.Ordinal != uint64(page*custodySealPageSize+i+1) {
				return nil, ErrIntegrity
			}
			if m.Ordinal >= first && m.Ordinal <= last {
				out = append(out, m)
			}
		}
	}
	return out, nil
}
