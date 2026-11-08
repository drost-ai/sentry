package pgcat

import (
	"fmt"
	"sort"
	"strings"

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
	}
	query, args := t.multiGroupOverlayQuery(bucket, requests, ids, states, out.Unavailable)
	t.groupWork.Reads++
	values, err := t.tx.Query(t.ctx, query, args...)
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

// Each arm preserves the existing single-group slot-literal + key-ANY index
// operation. Request keys are disjoint across groups, so combining these
// ordinary-first results requires no outer sort/dedup or cross-product join.
func (t *ptx) multiGroupOverlayQuery(bucket string, requests map[string][][]byte, ids []string, states map[string]catalog.GroupState, unavailable map[string]error) (string, []any) {
	args := []any{bucket}
	var arms []string
	var ordinaryOnly [][]byte
	for _, id := range ids {
		if unavailable[id] != nil {
			ordinaryOnly = append(ordinaryOnly, requests[id]...)
			continue
		}
		s := states[id]
		keyArg, slotArg, groupArg := len(args)+1, len(args)+2, len(args)+3
		args = append(args, requests[id], s.Slot, id)
		arm := fmt.Sprintf("SELECT key,value,group_id FROM (SELECT DISTINCT ON (key) key,value,group_id FROM (SELECT key,value,''::text AS group_id,0 AS precedence FROM %s.catalog_entries WHERE bucket=$1 AND key=ANY($%d::bytea[]) UNION ALL SELECT key,value,$%d::text AS group_id,1 AS precedence FROM %s.catalog_group_entries WHERE slot=$%d AND bucket=$1 AND key=ANY($%d::bytea[]) AND slot=%d) values_by_location ORDER BY key,precedence) resolved", t.b.quoted, keyArg, groupArg, t.b.quoted, slotArg, keyArg, s.Slot)
		arms = append(arms, arm)
	}
	if len(ordinaryOnly) > 0 {
		keyArg := len(args) + 1
		args = append(args, ordinaryOnly)
		arms = append(arms, fmt.Sprintf("SELECT key,value,''::text AS group_id FROM %s.catalog_entries WHERE bucket=$1 AND key=ANY($%d::bytea[])", t.b.quoted, keyArg))
	}
	return "/* sentry:group_multi_overlay */ " + strings.Join(arms, " UNION ALL "), args
}
