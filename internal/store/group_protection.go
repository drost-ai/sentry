package store

import (
	"encoding/json"
	"errors"
	"github.com/drost-ai/sentry/internal/contract"
	"strings"
	"time"
)

const groupExceptions = "evidence_group_exceptions"
const groupProtectedByID = "evidence_group_protected_ids"
const groupProtectedUsage = "evidence_group_protected_usage"

// GroupException records each owner separately. Its presence is bounded by
// configured admission budgets; ordinary members have no exception row.
type GroupException struct {
	EvidenceID    string          `json:"evidence_id"`
	Group         string          `json:"group"`
	Owners        map[string]bool `json:"owners"` // true requires raw, false derived only
	ReservedBytes int64           `json:"reserved_bytes"`
	// GrownBytes is how much of ReservedBytes was added after admission
	// because the protected copy outgrew its first reservation.
	GrownBytes int64 `json:"grown_bytes,omitempty"`
}

// ReasonProtectionCapacity classifies a refused new protection claim. The
// refusal changes nothing: existing claims and the budget stay as they were.
const ReasonProtectionCapacity = "protected_evidence_capacity"

// IsProtectionCapacity reports whether err is that refusal.
func IsProtectionCapacity(err error) bool {
	var api *contract.APIError
	return errors.As(err, &api) && api.Code == contract.ErrUnavailable && api.Details["reason"] == ReasonProtectionCapacity
}

// GroupProtectionStatus is the protected-evidence budget and its use.
type GroupProtectionStatus struct {
	Records       int   `json:"records"`
	MaxRecords    int   `json:"max_records"`
	ReservedBytes int64 `json:"reserved_bytes"`
	MaxBytes      int64 `json:"max_bytes"`
	// GrownBytes is reserved beyond what protection admitted, because
	// protected copies outgrew their reservations; ReservedBytes includes it
	// and may then exceed MaxBytes.
	GrownBytes int64 `json:"grown_bytes,omitempty"`
}

// GroupProtectionUsage reads the budget; ok is false without group retention.
func (t *Tx) GroupProtectionUsage() (GroupProtectionStatus, bool, error) {
	c := t.s.groupRetention
	if c == nil {
		return GroupProtectionStatus{}, false, nil
	}
	var used groupProtectionUsage
	if _, err := t.Get(groupProtectedUsage, "current", &used); err != nil {
		return GroupProtectionStatus{}, false, err
	}
	return GroupProtectionStatus{Records: used.Records, MaxRecords: c.MaxProtectedRecords, ReservedBytes: used.Bytes, MaxBytes: c.MaxProtectedBytes, GrownBytes: used.GrownBytes}, true, nil
}

type groupProtectionUsage struct {
	Records int   `json:"records"`
	Bytes   int64 `json:"reserved_bytes"`
	// GrownBytes is the part of Bytes taken after admission because a
	// protected copy outgrew its reservation (growProtection). It is
	// returned with the reservations it belongs to.
	GrownBytes int64 `json:"grown_bytes,omitempty"`
}

// protectionHeadroom is reserved beyond a protected record's rows when it is
// first protected, so ordinary custody growth does not charge the budget on
// every revision.
const protectionHeadroom = 64 << 10

// protectedFootprint is what a protected record keeps in the catalog: its
// record, envelope, projection and custody rows and its index keys (for a
// grouped exchange, also its HTTP rows).
func (t *Tx) protectedFootprint(id string, row *recordEntry, g *EvidenceGroup) int64 {
	size := int64(len(t.GetRaw(bucketRecords, id)) + len(t.GetRaw(bucketEnvelopes, id)) + len(t.GetRaw(bucketSensorObs, id)) + len(t.GetRaw("custody", id)))
	for _, k := range row.GroupIndexKeys {
		size += int64(len(k))
	}
	if g != nil && g.Kind == GroupKindHTTP && row.Group != "" {
		size += t.httpExceptionBytes(row)
	}
	return size
}

// ChargeProtectedGrowth keeps the protection budget truthful when a
// protected record's rows grow after it was protected: its custody history
// gains a revision on every archive requeue, overdue, loss or recovery, none
// of which can be refused. A record whose rows outgrow its reservation has
// the difference charged to the budget at once, even past the budget's
// limit (the guarantee was admitted and is not revoked; new protection is
// refused while the budget is over). The archive calls it after writing a
// custody row. Only a record that was in an evidence group can hold group
// protection; any other costs one cached record read.
func (t *Tx) ChargeProtectedGrowth(id string) error {
	if t.s.groupRetention == nil {
		return nil
	}
	var row recordEntry
	found, err := t.readRecordEntry(id, &row)
	if err != nil || !found {
		return err
	}
	group := row.Group
	if group == "" {
		group = row.OriginGroup
	}
	if group == "" {
		return nil
	}
	// The group's descriptor (cached for the transaction) counts its
	// protected records: a group with none needs no lookup per record, so a
	// batch of custody writes costs one descriptor read, not one per record.
	g, err := t.EvidenceGroup(group)
	if err != nil {
		return err
	}
	if g != nil && g.Exceptions == 0 {
		return nil
	}
	if t.GetRaw(groupProtectedByID, id) == nil {
		return t.err
	}
	var x GroupException
	found, err = t.Get(groupExceptions, group+"\x00"+id, &x)
	if err != nil || !found {
		return err
	}
	return t.growProtection(x, t.protectedFootprint(id, &row, g))
}

// growProtection raises x's reservation to size if the copy outgrew it,
// charging the difference to the budget even beyond its limit (new
// protection is refused while the budget is over it).
func (t *Tx) growProtection(x GroupException, size int64) error {
	if size <= x.ReservedBytes {
		return nil
	}
	key := x.Group + "\x00" + x.EvidenceID
	var current GroupException
	found, err := t.Get(groupExceptions, key, &current)
	if err != nil {
		return err
	}
	if !found || current.EvidenceID != x.EvidenceID || current.ReservedBytes != x.ReservedBytes {
		return ErrIntegrity
	}
	var used groupProtectionUsage
	if _, err := t.Get(groupProtectedUsage, "current", &used); err != nil {
		return err
	}
	delta := size - current.ReservedBytes
	used.Bytes += delta
	used.GrownBytes += delta
	current.ReservedBytes = size
	current.GrownBytes += delta
	if err := t.Put(groupProtectedUsage, "current", used); err != nil {
		return err
	}
	return t.Put(groupExceptions, key, current)
}

// ProtectGroupEvidence races with retirement on the current descriptor. A
// successful raw reference cannot be created after raw retirement. A derived
// reference does not implicitly retain raw bytes.
func (t *Tx) ProtectGroupEvidence(id, kind, owner string, raw bool) error {
	if t.s.groupRetention == nil {
		return nil
	}
	if id == "" || kind == "" || owner == "" || strings.ContainsRune(kind, 0) || strings.ContainsRune(owner, 0) {
		return ErrIntegrity
	}
	var row recordEntry
	found, err := t.readRecordEntry(id, &row)
	if err != nil {
		return err
	}
	if !found {
		return ErrExpired
	}
	if raw && row.ExpiredAt != nil || row.DerivedExpiredAt != nil {
		return ErrExpired
	}
	group := row.Group
	if group == "" {
		group = row.OriginGroup
	}
	if group == "" {
		return nil
	}
	g, err := t.EvidenceGroup(group)
	if err != nil {
		return err
	}
	if row.Group != "" {
		if g == nil {
			return ErrIntegrity
		}
		if g.DerivedRetiredAt != nil || raw && g.RawRetiredAt != nil {
			return ErrExpired
		}
	}
	if row.Group != "" && g.Kind == GroupKindHTTP && !raw && httpProvenanceOnly(kind) {
		// An ordinary HTTP record cited by an incident, an action or an
		// assessment is not protected from retention: it expires as usual
		// and only its provenance (the terminal record row) is kept while
		// the reference lasts. A grouped exchange gets the same: no
		// exception, no budget, and a provenance row written when its
		// group's derived data is retired.
		return t.PutRaw(groupProvenance, group+"\x00"+id, nil)
	}
	key := group + "\x00" + id
	var x GroupException
	exists, err := t.Get(groupExceptions, key, &x)
	if err != nil {
		return err
	}
	ownerKey := kind + "\x00" + owner
	if exists {
		if x.Group != group || x.EvidenceID != id || x.Owners == nil {
			return ErrIntegrity
		}
		if current, ok := x.Owners[ownerKey]; ok && (current || !raw) {
			return nil
		}
	} else {
		// Reserve the evidence's current rows plus metadata headroom. If its
		// rows later outgrow the reservation (custody history keeps growing),
		// the difference is charged when it happens (ChargeProtectedGrowth).
		size := t.protectedFootprint(id, &row, g) + protectionHeadroom
		var used groupProtectionUsage
		if _, err := t.Get(groupProtectedUsage, "current", &used); err != nil {
			return err
		}
		c := t.s.groupRetention
		if used.Records >= c.MaxProtectedRecords || size > c.MaxProtectedBytes-used.Bytes {
			return contract.Errorf(contract.ErrUnavailable, "protected-evidence budget is exhausted; existing protection remains intact").WithDetail("reason", ReasonProtectionCapacity)
		}
		used.Records++
		used.Bytes += size
		if err := t.Put(groupProtectedUsage, "current", used); err != nil {
			return err
		}
		x = GroupException{EvidenceID: id, Group: group, Owners: map[string]bool{}, ReservedBytes: size}
		if g != nil {
			g.Exceptions++
		}
		if err := t.PutRaw(groupProtectedByID, id, []byte(group)); err != nil {
			return err
		}
	}
	if _, known := x.Owners[ownerKey]; !known && len(x.Owners) >= 256 {
		return errors.New("too many owners of protected evidence")
	}
	x.Owners[ownerKey] = x.Owners[ownerKey] || raw
	if err := t.Put(groupExceptions, key, x); err != nil {
		return err
	}
	if g != nil {
		return t.putEvidenceGroup(g)
	}
	return nil
}
func (t *Tx) ReleaseGroupEvidence(id, kind, owner string) error {
	group := t.GetRaw(groupProtectedByID, id)
	if group == nil {
		return t.err
	}
	key := string(group) + "\x00" + id
	var x GroupException
	found, err := t.Get(groupExceptions, key, &x)
	if err != nil {
		return err
	}
	if !found || x.Group != string(group) || x.EvidenceID != id || len(x.Owners) == 0 {
		return ErrIntegrity
	}
	delete(x.Owners, kind+"\x00"+owner)
	if len(x.Owners) > 0 {
		return t.Put(groupExceptions, key, x)
	}
	g, err := t.EvidenceGroup(string(group))
	if err != nil {
		return err
	}
	if g != nil {
		if g.Exceptions == 0 {
			return ErrIntegrity
		}
		g.Exceptions--
		if err := t.putEvidenceGroup(g); err != nil {
			return err
		}
	}
	var used groupProtectionUsage
	if _, err := t.Get(groupProtectedUsage, "current", &used); err != nil {
		return err
	}
	if used.Records < 1 || used.Bytes < x.ReservedBytes {
		return ErrIntegrity
	}
	used.Records--
	used.Bytes -= x.ReservedBytes
	if used.GrownBytes < x.GrownBytes {
		return ErrIntegrity
	}
	used.GrownBytes -= x.GrownBytes
	if err := t.Put(groupProtectedUsage, "current", used); err != nil {
		return err
	}
	if err := t.Delete(groupProtectedByID, id); err != nil {
		return err
	}
	return t.Delete(groupExceptions, key)
}

// AddProtectionReleased registers what must follow, in the same transaction,
// when an owner's claim on a record ends through ReleaseProtectedEvidence:
// retention uses it to hand a record already copied out of its group back to
// ordinary planning.
func (s *Store) AddProtectionReleased(fn func(*Tx, string) error) {
	s.protectionReleased = append(s.protectionReleased, fn)
}

// ReleaseProtectedEvidence ends one owner's claim and runs the registered
// follow-up. Other owners' claims and their share of the budget are untouched;
// the reservation returns only with the last owner. Releasing an absent claim
// changes nothing.
func (t *Tx) ReleaseProtectedEvidence(id, kind, owner string) error {
	if err := t.ReleaseGroupEvidence(id, kind, owner); err != nil {
		return err
	}
	for _, fn := range t.s.protectionReleased {
		if err := fn(t, id); err != nil {
			return err
		}
	}
	return nil
}
func (t *Tx) groupExceptionsFor(g *EvidenceGroup) ([]GroupException, error) {
	var out []GroupException
	err := t.ForEach(groupExceptions, g.ID+"\x00", "", func(key string, raw []byte) error {
		var x GroupException
		if err := json.Unmarshal(raw, &x); err != nil {
			return err
		}
		if x.Group != g.ID || !contract.ValidEvidenceID(x.EvidenceID) || key != g.ID+"\x00"+x.EvidenceID || len(x.Owners) == 0 {
			return ErrIntegrity
		}
		out = append(out, x)
		return nil
	})
	if uint64(len(out)) != g.Exceptions && err == nil {
		err = ErrIntegrity
	}
	return out, err
}

func (t *Tx) PrefetchGroupProtection(ids []string) {
	if t.s.groupRetention == nil {
		return
	}
	t.Prefetch(groupProtectedByID, ids)
	var keys []string
	for _, id := range ids {
		if group := t.GetRaw(groupProtectedByID, id); group != nil {
			keys = append(keys, string(group)+"\x00"+id)
		}
	}
	t.Prefetch(groupExceptions, keys)
}
func (t *Tx) GroupNeedsRaw(id string) (bool, error) {
	if t.s.groupRetention == nil {
		return false, nil
	}
	group := t.GetRaw(groupProtectedByID, id)
	if group == nil {
		return false, t.err
	}
	var x GroupException
	found, err := t.Get(groupExceptions, string(group)+"\x00"+id, &x)
	if err != nil {
		return false, err
	}
	if !found || x.Group != string(group) || x.EvidenceID != id || len(x.Owners) == 0 {
		return false, ErrIntegrity
	}
	for _, raw := range x.Owners {
		if raw {
			return true, nil
		}
	}
	return false, nil
}

// GroupNeedsMetadata remains authoritative after a sparse exception becomes an
// ordinary record. A metadata-only citation must protect derived data without
// implicitly retaining its raw bytes; releasing one owner cannot release others.
func (t *Tx) GroupNeedsMetadata(id string) (bool, error) {
	if t.s.groupRetention == nil {
		return false, nil
	}
	group := t.GetRaw(groupProtectedByID, id)
	if group == nil {
		return false, t.err
	}
	var x GroupException
	found, err := t.Get(groupExceptions, string(group)+"\x00"+id, &x)
	if err != nil {
		return false, err
	}
	if !found || x.Group != string(group) || x.EvidenceID != id || len(x.Owners) == 0 {
		return false, ErrIntegrity
	}
	return true, nil
}

// groupProvenance lists members of HTTP evidence groups that an incident, an
// action or an assessment refers to: group \x00 evidence ID -> nil.
const groupProvenance = "evidence_group_provenance"

// httpProvenanceOnly reports the owner kinds that, for ordinary HTTP
// evidence, keep provenance only and never the evidence itself.
func httpProvenanceOnly(kind string) bool {
	return kind == "incident" || kind == "action" || kind == "assessment"
}

// writeHTTPProvenance leaves, for every referenced member still in a
// retiring HTTP group, the terminal record row ordinary derived expiry
// leaves: identity, target, kind and the two expiry instants, nothing else.
// The metadata lifecycle then keeps or removes it exactly as it does for an
// ordinary expired record that something still refers to. It runs in the
// transaction that retires the group's derived data, and clears the list.
func (t *Tx) writeHTTPProvenance(g *EvidenceGroup, derivedAt time.Time) error {
	if g.Kind != GroupKindHTTP || g.RawRetiredAt == nil {
		return ErrIntegrity
	}
	var ids []string
	if err := t.ForEach(groupProvenance, g.ID+"\x00", "", func(key string, _ []byte) error {
		ids = append(ids, key[len(g.ID)+1:])
		return nil
	}); err != nil {
		return err
	}
	for _, id := range ids {
		var row recordEntry
		found, err := t.readRecordEntry(id, &row)
		if err != nil {
			return err
		}
		if err := t.Delete(groupProvenance, g.ID+"\x00"+id); err != nil {
			return err
		}
		if !found || row.Group != g.ID {
			// Copied out as a protected exception meanwhile: it is an
			// ordinary record with its own lifecycle.
			continue
		}
		tomb := recordEntry{EvidenceID: row.EvidenceID, Format: row.Format, Identity: row.Identity, JournalSeq: row.JournalSeq, Target: row.Target, Kind: row.Kind, ObservedAt: row.ObservedAt,
			ExpiredAt: g.RawRetiredAt, DerivedExpiredAt: &derivedAt, ExpiryReason: HTTPRawExpiryReason}
		if err := t.PutLegacy(bucketRecords, id, tomb); err != nil {
			return err
		}
	}
	return nil
}
