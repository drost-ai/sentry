package store

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/drost-ai/sentry/internal/contract"
)

const SealedGroupCustodyV1 = "sealed-v1"
const groupIdentityBoundaryKey = "group_identity_boundary_v1"

type GroupIdentity struct {
	OverdueNanos int64  `json:"overdue_ns,omitempty"`
	Version      int    `json:"version"`
	Catalog      string `json:"catalog"`
	Admission    string `json:"admission"`
	CustodyMode  string `json:"custody_mode"`
	ArchiveClass string `json:"archive_class"`
	MAC          string `json:"mac"`
}
type groupIdentityBoundary struct {
	Catalog       string `json:"catalog"`
	LegacyThrough uint64 `json:"legacy_through"`
	MAC           string `json:"mac"`
}
type groupIdentityPayload struct {
	Version                                           int
	Catalog, Admission, Mode, Class, ID, Target, Kind string
	OpenedAt                                          time.Time
	OverdueNanos                                      int64 `json:"OverdueNanos,omitempty"`
}

func (t *Tx) identityBoundary() (groupIdentityBoundary, error) {
	var b groupIdentityBoundary
	found, err := t.Get(bucketMeta, groupIdentityBoundaryKey, &b)
	if err != nil {
		return b, err
	}
	if !found {
		return b, fmt.Errorf("%w: missing group identity boundary", ErrIntegrity)
	}
	raw, _ := json.Marshal(struct {
		Catalog       string
		LegacyThrough uint64
	}{b.Catalog, b.LegacyThrough})
	want := t.s.MAC([]byte("group-identity-boundary/v1"), raw)
	if b.Catalog != string(t.GetRaw(bucketMeta, "catalog_id")) || len(b.MAC) != 64 || subtle.ConstantTimeCompare([]byte(b.MAC), []byte(want)) != 1 {
		return b, fmt.Errorf("%w: invalid group identity boundary", ErrIntegrity)
	}
	return b, nil
}
func (t *Tx) initGroupIdentityBoundary(current bool) error {
	raw := t.GetRaw(bucketMeta, groupIdentityBoundaryKey)
	if current {
		_, err := t.identityBoundary()
		return err
	}
	catalogID := string(t.GetRaw(bucketMeta, "catalog_id"))
	b := groupIdentityBoundary{Catalog: catalogID, LegacyThrough: t.Sequence(evidenceGroups)}
	if raw != nil {
		if json.Unmarshal(raw, &b) != nil {
			return ErrIntegrity
		}
		payload, _ := json.Marshal(struct {
			Catalog       string
			LegacyThrough uint64
		}{b.Catalog, b.LegacyThrough})
		want := t.s.MAC([]byte("group-identity-boundary/v1"), payload)
		if !contract.ValidID("ct", b.Catalog) || len(b.MAC) != 64 || subtle.ConstantTimeCompare([]byte(b.MAC), []byte(want)) != 1 {
			return fmt.Errorf("%w: invalid existing group identity boundary", ErrIntegrity)
		}
		// Preserve its authenticated cutoff; never reinterpret newer groups
		// as legacy. Schema1 conversion can assign a new catalog identity.
		if b.Catalog == catalogID {
			return nil
		}
		b.Catalog = catalogID
	}
	payload, _ := json.Marshal(struct {
		Catalog       string
		LegacyThrough uint64
	}{b.Catalog, b.LegacyThrough})
	b.MAC = t.s.MAC([]byte("group-identity-boundary/v1"), payload)
	return t.Put(bucketMeta, groupIdentityBoundaryKey, b)
}

func groupSequence(id string) (uint64, bool) {
	if len(id) != 19 || !strings.HasPrefix(id, "eg_") {
		return 0, false
	}
	n, err := strconv.ParseUint(id[3:], 16, 64)
	return n, err == nil
}
func identityPayload(g *EvidenceGroup) groupIdentityPayload {
	i := g.Identity
	return groupIdentityPayload{i.Version, i.Catalog, i.Admission, i.CustodyMode, i.ArchiveClass, g.ID, g.Target, g.Kind, g.OpenedAt.UTC(), i.OverdueNanos}
}
func (t *Tx) identityMAC(g *EvidenceGroup) string {
	raw, _ := json.Marshal(identityPayload(g))
	return t.s.MAC([]byte("evidence-group-identity/v1"), raw)
}
func (t *Tx) newGroupIdentity(g *EvidenceGroup) error {
	b, err := t.identityBoundary()
	if err != nil {
		return err
	}
	seq, ok := groupSequence(g.ID)
	if !ok || seq <= b.LegacyThrough {
		return fmt.Errorf("%w: group sequence crossed identity boundary", ErrIntegrity)
	}
	nonce := make([]byte, 16)
	if _, err := rand.Read(nonce); err != nil {
		return err
	}
	c := t.s.groupRetention
	g.Identity = &GroupIdentity{Version: 1, Catalog: b.Catalog, Admission: hex.EncodeToString(nonce), CustodyMode: c.CustodyMode, ArchiveClass: c.ArchiveClass, OverdueNanos: int64(c.CustodyOverdueAfter())}
	g.Identity.MAC = t.identityMAC(g)
	return nil
}
func (t *Tx) validateGroupIdentity(g *EvidenceGroup) error {
	if g == nil {
		return nil
	}
	if g.Identity == nil {
		b, err := t.identityBoundary()
		if err != nil {
			return err
		}
		if seq, canonical := groupSequence(g.ID); canonical && seq > b.LegacyThrough {
			return fmt.Errorf("%w: new group identity was removed", ErrIntegrity)
		}
		return nil
	}
	i := g.Identity
	if i.OverdueNanos < 0 || i.OverdueNanos > int64(365*24*time.Hour) {
		return ErrIntegrity
	}
	if i.Version != 1 || i.Catalog != string(t.GetRaw(bucketMeta, "catalog_id")) || len(i.Admission) != 32 || len(i.MAC) != 64 {
		return fmt.Errorf("%w: invalid group identity", ErrIntegrity)
	}
	nonce, err := hex.DecodeString(i.Admission)
	if err != nil || len(nonce) != 16 {
		return ErrIntegrity
	}
	if i.CustodyMode != "" && i.CustodyMode != SealedGroupCustodyV1 {
		return fmt.Errorf("%w: unknown group custody mode", ErrIntegrity)
	}
	if i.CustodyMode == "" && i.ArchiveClass != "" || i.CustodyMode != "" && !contract.ValidName(i.ArchiveClass) {
		return fmt.Errorf("%w: invalid group archive class", ErrIntegrity)
	}
	payload := identityPayload(g)
	if t.groupIdentities[payload] == i.MAC {
		return nil
	}
	if subtle.ConstantTimeCompare([]byte(i.MAC), []byte(t.identityMAC(g))) != 1 {
		return fmt.Errorf("%w: group immutable identity changed", ErrIntegrity)
	}
	if len(t.groupIdentities) >= maxCachedReads {
		t.groupIdentities = nil
	}
	if t.groupIdentities == nil {
		t.groupIdentities = map[groupIdentityPayload]string{}
	}
	t.groupIdentities[payload] = i.MAC
	return nil
}
func (g EvidenceGroup) SealedCustody() bool {
	return g.Identity != nil && g.Identity.CustodyMode == SealedGroupCustodyV1
}

// Old prototype v1 groups without an explicit bound retain the original10min
// policy. New groups authenticate the resolved bound; configuration changes
// cannot reinterpret their queued/overdue history.
func (g EvidenceGroup) CustodyOverdueAfter() time.Duration {
	if !g.SealedCustody() {
		return 0
	}
	if g.Identity.OverdueNanos > 0 {
		return time.Duration(g.Identity.OverdueNanos)
	}
	return 10 * time.Minute
}
