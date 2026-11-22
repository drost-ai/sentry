package store

import "github.com/drost-ai/sentry/internal/catalog"

// OrdinaryCustodyPendingHead answers when this read snapshot has no possible
// native pending contribution. A false result leaves the original merge in use.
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
	// The same durable layout selection as scanCommitted already limits
	// a never-grouped store's logical namespace to the ordinary table.
	if t.s.hasGroups && t.s.groupedDomain(bucket) {
		possible, err := t.pendingMayHaveNativeRows(bucket)
		t.fail(err)
		if err != nil || possible {
			return 0, "", false, err
		}
	}
	t.s.backendReads.Add(1)
	t.breads++
	count, key, err := reader.OrdinaryCustodyPendingHead(limit)
	t.fail(err)
	return count, string(key), true, err
}

// A candidate from the certified plan or registry can include a conservative
// historical positive. Let the ordinary merge process every such candidate.
func (t *Tx) pendingMayHaveNativeRows(bucket string) (bool, error) {
	plan, bounded, err := t.pendingScanPlan(bucket)
	if err != nil {
		return true, err
	}
	if t.err != nil {
		return true, t.err
	}
	if bounded {
		return len(plan) != 0, nil
	}
	native, ok := t.btx.(catalog.GroupNamespaceMembershipTx)
	if !ok {
		return true, nil
	}
	t.s.backendReads.Add(1)
	t.breads++
	groups, err := native.MembershipGroupsForBucket(bucket)
	return len(groups) != 0, err
}
