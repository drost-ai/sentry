package store

import "github.com/drost-ai/sentry/internal/catalog"

// OrdinaryCustodyPendingHead answers only when the backend proves that the
// read snapshot has no possible native pending contribution. A false result
// leaves the caller to use the ordinary namespace merge.
func (t *Tx) OrdinaryCustodyPendingHead(limit int) (count int, first string, handled bool, err error) {
	const bucket = "custody_pending"
	reader, ok := t.btx.(interface {
		OrdinaryCustodyPendingHead(int) (int, []byte, error)
	})
	if !ok || t.Writable() || t.legacyOnly || len(t.ov.writes[bucket]) != 0 {
		return 0, "", false, nil
	}
	if t.err != nil {
		return 0, "", false, t.err
	}
	// When the certified scan is selected, use its real plan so the same
	// metadata reads and errors apply here. Any candidate, including a
	// conservative historical positive, keeps the original merge path.
	var plan []pendingScanCandidate
	var bounded bool
	if t.s.hasGroups {
		plan, bounded, err = t.pendingScanPlan(bucket)
		if err != nil || t.err != nil {
			if err == nil {
				err = t.err
			}
			return 0, "", false, err
		}
	}
	if bounded {
		if len(plan) != 0 {
			return 0, "", false, nil
		}
	} else {
		native, ok := t.btx.(catalog.GroupNamespaceMembershipTx)
		if !ok {
			return 0, "", false, nil
		}
		t.s.backendReads.Add(1)
		t.breads++
		groups, err := native.MembershipGroupsForBucket(bucket)
		if err != nil || len(groups) != 0 {
			return 0, "", false, err
		}
	}
	t.s.backendReads.Add(1)
	t.breads++
	count, key, err := reader.OrdinaryCustodyPendingHead(limit)
	return count, string(key), true, err
}
