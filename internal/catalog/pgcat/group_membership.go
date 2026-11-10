package pgcat

import (
	"errors"
	"github.com/drost-ai/sentry/internal/catalog/writerdiag"
	"slices"

	"github.com/drost-ai/sentry/internal/catalog"
)

func (t *ptx) ScanGroupJournalKeys(id string, fn func([]byte) error) error {
	state, err := t.liveGroup(id)
	if err != nil {
		return err
	}
	t.groupWork.Reads++
	rows, err := t.tx.Query(t.ctx, "SELECT key FROM "+t.b.quoted+".catalog_group_entries WHERE slot=$1 AND bucket='journal'"+knownGroupSlotClause(state.Slot)+" ORDER BY key", state.Slot)
	if err != nil {
		return t.failed("group journal keys", err)
	}
	defer rows.Close()
	for rows.Next() {
		var key []byte
		if err := rows.Scan(&key); err != nil {
			return t.failed("group journal keys", err)
		}
		if err := fn(key); err != nil {
			if errors.Is(err, catalog.ErrStop) {
				return nil
			}
			return err
		}
	}
	return t.groupError("group journal keys", rows.Err())
}

func (t *ptx) InstallGroupRangeHead(expected catalog.GroupState, head []byte) error {
	if !t.writable {
		return catalog.ErrReadOnly
	}
	if len(head) == 0 || len(head) > 4096 {
		return errors.New("invalid bounded native range head")
	}
	tag, err := t.tx.Exec(t.ctx, "UPDATE "+t.b.quoted+".catalog_groups SET key_filter_head=$5 WHERE group_id=$1 AND slot=$2 AND generation=$3 AND key_revision=$4 AND NOT retired", expected.ID, expected.Slot, int64(expected.Generation), int64(expected.KeyRevision), head)
	if err != nil {
		return t.failed("group range head", err)
	}
	if tag.RowsAffected() != 1 {
		return catalog.ErrGroupChanged
	}
	t.groupSnapshotLoaded = false
	t.groupWork.Writes++
	return nil
}

func (t *ptx) MembershipGroups() ([]catalog.GroupState, error) {
	// Refresh even after direct SQL mutation in this transaction. A cached
	// certificate may never override a trigger's invalidation.
	t.groupSnapshotLoaded = false
	groups, err := t.Groups(false)
	if err == nil && writerdiag.Enabled() {
		var size uint64
		for _, g := range groups {
			size += uint64(len(g.ID) + len(g.KeyFilterHead))
			for _, b := range g.Buckets {
				size += uint64(len(b))
			}
		}
		writerdiag.Count(writerdiag.ClassOf(t.ctx), "full_membership_registry_queries", 1)
		writerdiag.Count(writerdiag.ClassOf(t.ctx), "full_membership_registry_rows", uint64(len(groups)))
		writerdiag.Count(writerdiag.ClassOf(t.ctx), "full_membership_registry_text_bytes", size)
	}
	return groups, err
}

// MembershipGroupsForBucket refreshes authoritative current transactional
// namespace metadata, including direct native DML/savepoint changes. SQL applies
// the same conservative namespace predicate the Store previously applied after
// transferring every live group's key-filter head. A malformed NULL array
// element remains a decoding error, never an exclusion. No partial result is cached.
func (t *ptx) MembershipGroupsForBucket(bucket string) ([]catalog.GroupState, error) {
	t.groupSnapshotLoaded = false
	return t.namespaceMembershipGroups(bucket)
}

func (t *ptx) namespaceMembershipGroups(bucket string) ([]catalog.GroupState, error) {
	t.groupWork.Reads++
	writerdiag.Count(writerdiag.ClassOf(t.ctx), "namespace_registry_queries", 1)
	if bucket == "records" || bucket == "custody" || bucket == "journal" {
		writerdiag.Count(writerdiag.ClassOf(t.ctx), bucket+"_namespace_registry_queries", 1)
	}
	if bucket == "custody_pending" {
		writerdiag.Count(writerdiag.ClassOf(t.ctx), "pending_namespace_registry_queries", 1)
	}
	rows, err := t.tx.Query(t.ctx, "SELECT group_id,slot,generation,retired,buckets,key_revision,key_filter_head,value_revision FROM "+t.b.quoted+".catalog_groups WHERE NOT retired AND ($1=ANY(buckets) OR array_position(buckets,NULL::text) IS NOT NULL) ORDER BY group_id", bucket)
	if err != nil {
		return nil, t.failed("group namespace membership", err)
	}
	defer rows.Close()
	var groups []catalog.GroupState
	var textBytes int64
	for rows.Next() {
		var g catalog.GroupState
		var generation, revision, values int64
		if err := rows.Scan(&g.ID, &g.Slot, &generation, &g.Retired, &g.Buckets, &revision, &g.KeyFilterHead, &values); err != nil {
			return nil, t.failed("group namespace membership", err)
		}
		g.NamespaceComplete = true
		g.Generation = uint64(generation)
		g.KeyRevision = uint64(revision)
		g.ValueRevision = uint64(values)
		textBytes += int64(len(g.ID) + len(g.KeyFilterHead))
		for _, name := range g.Buckets {
			textBytes += int64(len(name))
		}
		groups = append(groups, g)
	}
	if err := rows.Err(); err != nil {
		return nil, t.failed("group namespace membership", err)
	}
	writerdiag.Count(writerdiag.ClassOf(t.ctx), "namespace_registry_rows", uint64(len(groups)))
	writerdiag.Count(writerdiag.ClassOf(t.ctx), "namespace_registry_text_bytes", uint64(textBytes))
	if bucket == "records" || bucket == "custody" || bucket == "journal" {
		writerdiag.Count(writerdiag.ClassOf(t.ctx), bucket+"_namespace_registry_rows", uint64(len(groups)))
		writerdiag.Count(writerdiag.ClassOf(t.ctx), bucket+"_namespace_registry_text_bytes", uint64(textBytes))
	}
	if bucket == "custody_pending" {
		writerdiag.Count(writerdiag.ClassOf(t.ctx), "pending_namespace_registry_rows", uint64(len(groups)))
		writerdiag.Count(writerdiag.ClassOf(t.ctx), "pending_namespace_registry_text_bytes", uint64(textBytes))
	}
	return groups, nil
}

func (t *ptx) ScanGroupRecordKeys(id string, fn func([]byte) error) error {
	s, err := t.liveGroup(id)
	if err != nil {
		return err
	}
	t.groupWork.Reads++
	rows, err := t.tx.Query(t.ctx, "SELECT key FROM "+t.b.quoted+".catalog_group_entries WHERE slot=$1 AND bucket='records'"+knownGroupSlotClause(s.Slot)+" ORDER BY key", s.Slot)
	if err != nil {
		return t.failed("group record keys", err)
	}
	defer rows.Close()
	for rows.Next() {
		var key []byte
		if err := rows.Scan(&key); err != nil {
			return t.failed("group record keys", err)
		}
		if err := fn(key); err != nil {
			if errors.Is(err, catalog.ErrStop) {
				return nil
			}
			return err
		}
	}
	return t.groupError("group record keys", rows.Err())
}

func (t *ptx) InstallGroupKeyFilter(expected catalog.GroupState, head, bitmap []byte) error {
	if !t.writable {
		return catalog.ErrReadOnly
	}
	if len(head) == 0 || len(head) > 4096 || len(bitmap) == 0 || len(bitmap) > 1<<20 {
		return errors.New("invalid bounded group filter")
	}
	current, found, err := t.GroupState(expected.ID)
	if err != nil {
		return err
	}
	if !found || current.Retired || current.Slot != expected.Slot || current.Generation != expected.Generation || current.KeyRevision != expected.KeyRevision {
		return catalog.ErrGroupChanged
	}
	if err := t.PutGroup(expected.ID, catalog.RecordKeyFilterBucket, []byte("bitmap"), bitmap); err != nil {
		return err
	}
	tag, err := t.tx.Exec(t.ctx, "UPDATE "+t.b.quoted+".catalog_groups SET key_filter_head=$5 WHERE group_id=$1 AND slot=$2 AND generation=$3 AND key_revision=$4 AND NOT retired", expected.ID, expected.Slot, int64(expected.Generation), int64(expected.KeyRevision), head)
	if err != nil {
		return t.failed("group filter publish", err)
	}
	if tag.RowsAffected() != 1 {
		return catalog.ErrGroupChanged
	}
	t.groupWork.Writes++
	t.groupSnapshotLoaded = false
	return nil
}

func (t *ptx) GetGroupedSubset(bucket string, keys [][]byte, ids []string) (map[string]catalog.GroupValue, error) {
	if t.writable {
		defer writerdiag.BeginBucketRead(writerdiag.ClassOf(t.ctx), bucket, "native_global", len(keys))()
	}

	out := map[string]catalog.GroupValue{}
	if len(keys) == 0 || len(ids) == 0 {
		return out, nil
	}
	groups, err := t.Groups(false)
	if err != nil {
		return nil, err
	}
	want := map[string]bool{}
	for _, id := range ids {
		want[id] = true
	}
	var slots []int32
	for _, group := range groups {
		if want[group.ID] && slices.Contains(group.Buckets, bucket) {
			if err := t.checkGroupRead(group); err != nil {
				return nil, err
			}
			slots = append(slots, int32(group.Slot))
		}
	}
	if len(slots) == 0 {
		return out, nil
	}
	t.groupWork.Reads++
	rows, err := t.tx.Query(t.ctx, t.groupedLookupSQL(slots), bucket, keys, slots)
	if err != nil {
		return nil, t.failed("group candidate lookup", err)
	}
	defer rows.Close()
	for rows.Next() {
		var group string
		var key, value []byte
		if err := rows.Scan(&group, &key, &value); err != nil {
			return nil, t.failed("group candidate lookup", err)
		}
		if _, duplicate := out[string(key)]; duplicate {
			return nil, catalog.ErrDuplicateGroupedKey
		}
		if value == nil {
			value = []byte{}
		}
		out[string(key)] = catalog.GroupValue{Group: group, Value: value}
	}
	return out, t.groupError("group candidate lookup", rows.Err())
}

func (t *ptx) ScanGroupIdentityKeys(id string, fn func([]byte) error) error {
	state, err := t.liveGroup(id)
	if err != nil {
		return err
	}
	t.groupWork.Reads++
	rows, err := t.tx.Query(t.ctx, "SELECT key FROM "+t.b.quoted+".catalog_group_entries WHERE slot=$1 AND bucket IN ('records','custody')"+knownGroupSlotClause(state.Slot)+" ORDER BY bucket,key", state.Slot)
	if err != nil {
		return t.failed("group identity keys", err)
	}
	defer rows.Close()
	for rows.Next() {
		var key []byte
		if err := rows.Scan(&key); err != nil {
			return t.failed("group identity keys", err)
		}
		if err := fn(key); err != nil {
			if errors.Is(err, catalog.ErrStop) {
				return nil
			}
			return err
		}
	}
	return t.groupError("group identity keys", rows.Err())
}

func (t *ptx) ScanGroupPendingKeys(id string, fn func([]byte) error) error {
	state, err := t.liveGroup(id)
	if err != nil {
		return err
	}
	t.groupWork.Reads++
	rows, err := t.tx.Query(t.ctx, "SELECT key FROM "+t.b.quoted+".catalog_group_entries WHERE slot=$1 AND bucket='custody_pending'"+knownGroupSlotClause(state.Slot)+" ORDER BY key", state.Slot)
	if err != nil {
		return t.failed("group pending keys", err)
	}
	defer rows.Close()
	for rows.Next() {
		var key []byte
		if err := rows.Scan(&key); err != nil {
			return t.failed("group pending keys", err)
		}
		if err := fn(key); err != nil {
			if errors.Is(err, catalog.ErrStop) {
				return nil
			}
			return err
		}
	}
	return t.groupError("group pending keys", rows.Err())
}

func (t *ptx) ScanGroupedSubset(bucket string, opts catalog.ScanOptions, ids []string, fn func(string, []byte, []byte) error) error {
	if t.writable {
		defer writerdiag.BeginBucketRead(writerdiag.ClassOf(t.ctx), bucket, "native_scan", 0)()
	}
	want := make(map[string]bool, len(ids))
	for _, id := range ids {
		want[id] = true
	}
	return t.scanGroups(bucket, nil, opts, fn, want)
}
