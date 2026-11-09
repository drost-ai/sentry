package store

import (
	"context"
	"crypto/subtle"
)

const nativeCustodySealQueue = "native_custody_seal_queue"
const nativeCustodyReadyQueue = "native_custody_ready_queue"

func (s *Store) NativeCustodyQueueGroups(ctx context.Context, sealing bool, limit int) ([]EvidenceGroup, error) {
	if limit < 1 || limit > 256 {
		return nil, ErrIntegrity
	}
	bucket := nativeCustodyReadyQueue
	if sealing {
		bucket = nativeCustodySealQueue
	}
	var groups []EvidenceGroup
	err := s.custodyView(ctx, func(tx *Tx) error {
		return tx.ForEach(bucket, "", "", func(id string, value []byte) error {
			if err := ctx.Err(); err != nil {
				return err
			}
			if string(value) != "1" {
				return ErrIntegrity
			}
			g, err := tx.EvidenceGroup(id)
			if err != nil {
				return err
			}
			if g == nil || !g.SealedCustody() || !g.Closed || g.SealedAt == nil || g.RawRetiredAt != nil || g.DerivedRetiredAt != nil {
				return ErrIntegrity
			}
			groups = append(groups, *g)
			if len(groups) == limit {
				return ErrStop
			}
			return nil
		})
	})
	return groups, err
}

// ClipCustodyClaim pays no further catalog reads. It narrows only a verified
// prepared grant; the later writer still checks the original current cell CAS.
func (s *Store) ClipCustodyClaim(original *PreparedCustodyClaim, n int) (*PreparedCustodyClaim, error) {
	if original == nil || n < 1 || n > len(original.members) || len(original.mac) != 64 || subtle.ConstantTimeCompare([]byte(original.mac), []byte(s.preparedClaimMAC(original))) != 1 {
		return nil, ErrIntegrity
	}
	p := *original
	p.selected = original.selected.first(n)
	p.members = append([]CustodyMember(nil), original.members[:n]...)
	p.mac = s.preparedClaimMAC(&p)
	return &p, nil
}

// RegisterNativeArchiveReference records one segment/group edge, not one row
// per member. Its lifecycle remains protected until the group's horizons end.
func (t *Tx) RegisterNativeArchiveReference(group, segment string, count uint64) error {
	g, err := t.EvidenceGroup(group)
	if err != nil {
		return err
	}
	if g == nil || !g.SealedCustody() || count == 0 || count > g.Count || g.RawRetiredAt != nil || g.DerivedRetiredAt != nil {
		return ErrIntegrity
	}
	if g.Segments == nil {
		g.Segments = map[string]uint64{}
	}
	if g.Segments[segment] != 0 {
		return ErrIntegrity
	}
	g.Segments[segment] = count
	key := segment + "\x00" + group
	var existing GroupSegmentReference
	found, err := t.Get(groupArchiveSegments, key, &existing)
	if err != nil {
		return err
	}
	if found {
		return ErrIntegrity
	}
	if err := t.Put(groupArchiveSegments, key, GroupSegmentReference{Group: group, Segment: segment, Count: count}); err != nil {
		return err
	}
	return t.putEvidenceGroup(g)
}
