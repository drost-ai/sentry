package pgcat

import (
	"errors"
	"fmt"
	"sort"

	"github.com/jackc/pgx/v5"

	"github.com/drost-ai/sentry/internal/catalog"
	"github.com/drost-ai/sentry/internal/catalog/writerdiag"
)

func (t *ptx) GetGroupsOverlayMany(bucket string, requests map[string][][]byte) (catalog.GroupOverlayBatch, error) {
	return t.getGroupsMany(bucket, requests, false)
}

func (t *ptx) GetGroupsMany(bucket string, requests map[string][][]byte) (catalog.GroupOverlayBatch, error) {
	return t.getGroupsMany(bucket, requests, true)
}

func (t *ptx) getGroupsMany(bucket string, requests map[string][][]byte, nativeOnly bool) (catalog.GroupOverlayBatch, error) {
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
		operation := "native_multi_overlay"
		if nativeOnly {
			operation = "native_multi"
		}
		defer writerdiag.BeginBucketRead(writerdiag.ClassOf(t.ctx), bucket, operation, len(allKeys))()
	}
	sort.Strings(ids)
	t.groupWork.Reads++
	rows, err := t.tx.Query(t.ctx, "SELECT group_id,slot,generation,retired,buckets,key_revision,key_filter_head,value_revision FROM "+t.b.quoted+".catalog_groups WHERE group_id=ANY($1::text[])", ids)
	if err != nil {
		return out, t.failed("group batch state", err)
	}
	states := map[string]catalog.GroupState{}
	for rows.Next() {
		var s catalog.GroupState
		var generation, revision, values int64
		if err := rows.Scan(&s.ID, &s.Slot, &generation, &s.Retired, &s.Buckets, &revision, &s.KeyFilterHead, &values); err != nil {
			rows.Close()
			return out, t.failed("group batch state", err)
		}
		s.Generation, s.KeyRevision, s.ValueRevision, s.NamespaceComplete = uint64(generation), uint64(revision), uint64(values), true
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
	queries := t.multiGroupReadQueries(bucket, requests, ids, states, out.Unavailable, nativeOnly)
	values, err := t.readMultiGroupOverlay(queries)
	if err != nil {
		return out, err
	}
	out.Values = values
	return out, nil
}

type groupOverlayRead struct {
	query       string
	args        []any
	nativeGroup string
}

// Pipeline the existing indexed single-group operations. This keeps G SQL
// statements and their current bindings, rather than building one larger plan.
// All exact resources were admitted before SendBatch; no fallback query or
// connection reuse is allowed until every result has been closed.
func (t *ptx) readMultiGroupOverlay(queries []groupOverlayRead) (values map[string]catalog.GroupValue, resultErr error) {
	values = map[string]catalog.GroupValue{}
	if len(queries) == 0 {
		return values, nil
	}
	batch := &pgx.Batch{}
	for _, read := range queries {
		batch.Queue(read.query, read.args...)
	}
	t.groupWork.Reads += uint64(len(queries))
	results := t.tx.SendBatch(t.ctx, batch)
	defer func() {
		if err := results.Close(); err != nil {
			resultErr = errors.Join(resultErr, t.failed("group multi overlay batch close", err))
		}
	}()
	for _, read := range queries {
		rows, err := results.Query()
		if err != nil {
			return values, t.failed("group multi overlay batch", err)
		}
		for rows.Next() {
			var key, value []byte
			var group string
			var scanErr error
			if read.nativeGroup != "" {
				group = read.nativeGroup
				scanErr = rows.Scan(&key, &value)
			} else {
				scanErr = rows.Scan(&key, &value, &group)
			}
			if scanErr != nil {
				rows.Close()
				return values, t.failed("group multi overlay batch", scanErr)
			}
			if value == nil {
				value = []byte{}
			}
			values[string(key)] = catalog.GroupValue{Group: group, Value: value}
		}
		err = rows.Err()
		rows.Close()
		if err != nil {
			return values, t.failed("group multi overlay batch", err)
		}
	}
	return values, nil
}

// Every read retains its own exact key set, validated literal slot and
// ordinary-first resolution. Unavailable origins contribute ordinary reads only.
func (t *ptx) multiGroupOverlayQueries(bucket string, requests map[string][][]byte, ids []string, states map[string]catalog.GroupState, unavailable map[string]error) []groupOverlayRead {
	return t.multiGroupReadQueries(bucket, requests, ids, states, unavailable, false)
}

func (t *ptx) multiGroupReadQueries(bucket string, requests map[string][][]byte, ids []string, states map[string]catalog.GroupState, unavailable map[string]error, nativeOnly bool) []groupOverlayRead {
	var reads []groupOverlayRead
	var ordinaryOnly [][]byte
	for _, id := range ids {
		if unavailable[id] != nil {
			if !nativeOnly {
				ordinaryOnly = append(ordinaryOnly, requests[id]...)
			}
			continue
		}
		s := states[id]
		if nativeOnly {
			query := "/* sentry:group_multi_native */ SELECT key,value FROM " + t.b.quoted + ".catalog_group_entries WHERE slot=$1 AND bucket=$2 AND key=ANY($3::bytea[])" + knownGroupSlotClause(s.Slot)
			reads = append(reads, groupOverlayRead{query: query, args: []any{s.Slot, bucket, requests[id]}, nativeGroup: id})
			continue
		}
		query := "/* sentry:group_multi_overlay */ SELECT DISTINCT ON (key) key,value,group_id FROM (SELECT key,value,''::text AS group_id,0 AS precedence FROM " + t.b.quoted + ".catalog_entries WHERE bucket=$1 AND key=ANY($2::bytea[]) UNION ALL SELECT key,value,$4::text AS group_id,1 AS precedence FROM " + t.b.quoted + ".catalog_group_entries WHERE slot=$3 AND bucket=$1 AND key=ANY($2::bytea[])" + knownGroupSlotClause(s.Slot) + ") values_by_location ORDER BY key,precedence"
		reads = append(reads, groupOverlayRead{query: query, args: []any{bucket, requests[id], s.Slot, id}})
	}
	if len(ordinaryOnly) > 0 {
		query := fmt.Sprintf("/* sentry:group_multi_overlay */ SELECT key,value,''::text AS group_id FROM %s.catalog_entries WHERE bucket=$1 AND key=ANY($2::bytea[])", t.b.quoted)
		reads = append(reads, groupOverlayRead{query: query, args: []any{bucket, ordinaryOnly}})
	}
	return reads
}
