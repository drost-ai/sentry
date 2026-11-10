package store

import (
	"encoding/hex"
	"slices"
	"time"

	"github.com/drost-ai/sentry/internal/catalog"
)

type pendingScanCandidate struct {
	group string
	head  *groupKeyHead // nil means unknown: always probe
}

// One plan lives only for this scan's native snapshot. Native DML inside a
// scan callback is forbidden; Store overlay writes are merged separately.
func (t *Tx) pendingScanPlan(bucket string) ([]pendingScanCandidate, bool, error) {
	runtime := t.s.keyFilters.Load()
	member, supported := t.btx.(catalog.GroupMembershipTx)
	_, scanner := t.btx.(catalog.GroupSubsetScanner)
	if bucket != "custody_pending" || runtime == nil || !supported || !scanner {
		return nil, false, nil
	}
	t.s.backendReads.Add(1)
	t.breads++
	started := time.Now()
	var groups []catalog.GroupState
	var err error
	if scoped, ok := t.btx.(catalog.GroupNamespaceMembershipTx); ok {
		groups, err = scoped.MembershipGroupsForBucket(bucket)
	} else {
		groups, err = member.MembershipGroups()
	}
	counters := t.pendingScanCounters()
	if counters != nil {
		counters.plans.Add(1)
		counters.registryNS.Add(uint64(time.Since(started)))
	}
	if err != nil {
		return nil, false, err
	}
	history := t.ArchivePlacementHistory()
	plan := make([]pendingScanCandidate, 0, len(groups))
	for _, group := range groups {
		if group.NamespaceComplete && !slices.Contains(group.Buckets, bucket) {
			continue
		}
		if counters != nil {
			counters.considered.Add(1)
		}
		candidate := pendingScanCandidate{group: group.ID}
		if head, valid := runtime.head(group.KeyFilterHead, t.s); valid && head.matches(t.s.catalogID, history, group) {
			candidate.head = &head
			if counters != nil {
				counters.certified.Add(1)
			}
		} else if counters != nil {
			counters.fallback.Add(1)
		}
		plan = append(plan, candidate)
	}
	return plan, true, nil
}

func (h groupKeyHead) pendingIntersects(o catalog.ScanOptions) bool {
	if h.PendingKeys == 0 {
		return false
	}
	if len(o.Prefix) > 0 {
		if h.PendingMax < hex.EncodeToString(o.Prefix) {
			return false
		}
		if end := catalog.PrefixEnd(o.Prefix); end != nil && h.PendingMin >= hex.EncodeToString(end) {
			return false
		}
	}
	if o.Start != nil {
		start := hex.EncodeToString(o.Start)
		if !o.Reverse && (h.PendingMax < start || o.Exclusive && h.PendingMax == start) {
			return false
		}
		if o.Reverse && (h.PendingMin > start || o.Exclusive && h.PendingMin == start) {
			return false
		}
	}
	return true
}

func pendingScanIDs(plan []pendingScanCandidate, o catalog.ScanOptions) []string {
	ids := make([]string, 0, len(plan))
	for _, candidate := range plan {
		if candidate.head == nil || candidate.head.pendingIntersects(o) {
			ids = append(ids, candidate.group)
		}
	}
	return ids
}
