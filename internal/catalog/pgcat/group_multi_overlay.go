package pgcat

import (
	"sort"

	"github.com/drost-ai/sentry/internal/catalog"
	"github.com/drost-ai/sentry/internal/catalog/writerdiag"
)

func (t *ptx) GetGroupsOverlayMany(bucket string, requests map[string][][]byte) (catalog.GroupOverlayBatch, error) {
	out := catalog.GroupOverlayBatch{Values: map[string]catalog.GroupValue{}, Unavailable: map[string]error{}}
	var ids []string
	keyGroup := map[string]string{}
	var allKeys [][]byte
	for id, keys := range requests {
		if !catalog.ValidGroup(id) {
			return out, catalog.ErrGroupMissing
		}
		if len(keys) > 0 {
			ids = append(ids, id)
		}
		for _, key := range keys {
			if prior, found := keyGroup[string(key)]; found {
				if prior != id {
					return out, catalog.ErrDuplicateGroupedKey
				}
				continue
			}
			keyGroup[string(key)] = id
			allKeys = append(allKeys, key)
		}
	}
	if len(allKeys) == 0 {
		return out, nil
	}
	if t.writable {
		defer writerdiag.BeginBucketRead(writerdiag.ClassOf(t.ctx), bucket, "native_multi_overlay", len(allKeys))()
	}
	sort.Strings(ids)
	t.groupWork.Reads++
	rows, err := t.tx.Query(t.ctx, "SELECT group_id,slot,generation,retired,buckets,key_revision,key_filter_head FROM "+t.b.quoted+".catalog_groups WHERE group_id=ANY($1::text[])", ids)
	if err != nil {
		return out, t.failed("group batch state", err)
	}
	states := map[string]catalog.GroupState{}
	for rows.Next() {
		var s catalog.GroupState
		var generation, revision int64
		if err := rows.Scan(&s.ID, &s.Slot, &generation, &s.Retired, &s.Buckets, &revision, &s.KeyFilterHead); err != nil {
			rows.Close()
			return out, t.failed("group batch state", err)
		}
		s.Generation, s.KeyRevision, s.NamespaceComplete = uint64(generation), uint64(revision), true
		states[s.ID] = s
	}
	err = rows.Err()
	rows.Close()
	if err != nil {
		return out, t.failed("group batch state", err)
	}
	var slots, placedSlots []int32
	var placedKeys [][]byte
	var placedGroups []string
	for _, id := range ids {
		s, found := states[id]
		if !found {
			out.Unavailable[id] = catalog.ErrGroupMissing
			continue
		}
		if s.Retired {
			out.Unavailable[id] = catalog.ErrGroupRetired
			continue
		}
		// Pin every exact current resource before any data read. A refusal is
		// sticky in the backend transaction, including when a caller ignores it.
		if err := t.checkGroupRead(s); err != nil {
			return out, err
		}
		slots = append(slots, int32(s.Slot))
		seen := map[string]bool{}
		for _, key := range requests[id] {
			if seen[string(key)] {
				continue
			}
			seen[string(key)] = true
			placedSlots = append(placedSlots, int32(s.Slot))
			placedKeys = append(placedKeys, key)
			placedGroups = append(placedGroups, id)
		}
	}
	query := "SELECT DISTINCT ON (key) key,value,group_id FROM (" +
		"SELECT key,value,''::text AS group_id,0 AS precedence FROM " + t.b.quoted + ".catalog_entries WHERE bucket=$1 AND key=ANY($2::bytea[]) UNION ALL " +
		"SELECT e.key,e.value,r.group_id,1 AS precedence FROM unnest($3::integer[],$4::bytea[],$5::text[]) AS r(slot,key,group_id) JOIN " + t.b.quoted + ".catalog_group_entries e ON e.slot=r.slot AND e.bucket=$1 AND e.key=r.key WHERE true" +
		groupSlotPruning(slots) + ") values_by_location ORDER BY key,precedence"
	t.groupWork.Reads++
	values, err := t.tx.Query(t.ctx, query, bucket, allKeys, placedSlots, placedKeys, placedGroups)
	if err != nil {
		return out, t.failed("group multi overlay", err)
	}
	defer values.Close()
	for values.Next() {
		var key, value []byte
		var group string
		if err := values.Scan(&key, &value, &group); err != nil {
			return out, t.failed("group multi overlay", err)
		}
		if value == nil {
			value = []byte{}
		}
		out.Values[string(key)] = catalog.GroupValue{Group: group, Value: value}
	}
	return out, t.groupError("group multi overlay", values.Err())
}
