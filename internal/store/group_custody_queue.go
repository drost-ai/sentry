package store

import (
	"context"
	"crypto/subtle"
	"time"
)

const nativeCustodySealQueue = "native_custody_seal_queue"
const nativeCustodyReadyQueue = "native_custody_ready_queue"

func (s *Store) NativeCustodyQueueGroups(ctx context.Context, sealing bool, limit int) ([]EvidenceGroup, error) {
	return s.NativeCustodyQueueGroupsAfter(ctx, sealing, "", limit)
}

// After is a bounded discovery cursor only. Claim/retirement authority never
// derives from queue position or from absence in this page.
func (s *Store) NativeCustodyQueueGroupsAfter(ctx context.Context, sealing bool, after string, limit int) ([]EvidenceGroup, error) {
	if limit < 1 || limit > 256 {
		return nil, ErrIntegrity
	}
	bucket := nativeCustodyReadyQueue
	if sealing {
		bucket = nativeCustodySealQueue
	}
	var groups []EvidenceGroup
	err := s.custodyView(ctx, func(tx *Tx) error {
		// A read is run again on a fresh snapshot if a group slot it had
		// not read yet was retired under it (Store.View): start over.
		groups = groups[:0]
		var ids []string
		err := tx.ForEach(bucket, "", after, func(id string, value []byte) error {
			if err := ctx.Err(); err != nil {
				return err
			}
			if string(value) != "1" {
				return ErrIntegrity
			}
			ids = append(ids, id)
			if len(ids) == limit {
				return ErrStop
			}
			return nil
		})
		if err != nil {
			return err
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		// Every descriptor is still validated in queue order in this exact
		// read transaction. Fetch the bounded metadata page in one backend
		// request rather than one round trip for each unrelated ready group.
		tx.Prefetch(evidenceGroups, ids)
		for _, id := range ids {
			if err := ctx.Err(); err != nil {
				return err
			}
			g, err := tx.EvidenceGroup(id)
			if err != nil {
				return err
			}
			if g == nil || !g.SealedCustody() || !g.Closed || g.SealedAt == nil || g.RawRetiredAt != nil || g.DerivedRetiredAt != nil {
				return ErrIntegrity
			}
			groups = append(groups, *g)
		}
		return nil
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

func (t *Tx) NativeGroupPending(g *EvidenceGroup) (uint64, error) {
	if g == nil || !g.SealedCustody() {
		return 0, ErrIntegrity
	}
	if g.DerivedRetiredAt != nil {
		return 0, nil
	}
	var head GroupCustodySeal
	found, err := t.sealGet(g.ID, "head/"+g.ID, &head)
	if err != nil {
		return 0, err
	}
	if !found {
		return g.Count, nil
	}
	h, err := t.GroupCustodySeal(g.ID)
	if err != nil {
		return 0, err
	}
	state, err := t.custodyCoverage(h)
	if err != nil {
		return 0, err
	}
	return h.Count - state.Committed - state.Excluded, nil
}

// NativeCustodyOverview counts only native base members. Detached exceptions
// are counted by the ordinary pending index. The opening observation is a
// conservative age bound; exact per-member queued clocks remain on reads.
func (t *Tx) NativeCustodyOverview(now time.Time) (pending uint64, oldest time.Duration, err error) {
	err = t.ForEach(evidenceGroups, "", "", func(id string, _ []byte) error {
		g, err := t.EvidenceGroup(id)
		if err != nil {
			return err
		}
		if g == nil || !g.SealedCustody() || g.DerivedRetiredAt != nil {
			return nil
		}
		n, err := t.NativeGroupPending(g)
		if err != nil {
			return err
		}
		pending += n
		if n > 0 {
			oldest = max(oldest, max(time.Duration(0), now.Sub(g.OpenedAt)))
		}
		return nil
	})
	return
}
