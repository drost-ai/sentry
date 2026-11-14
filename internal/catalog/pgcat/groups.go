package pgcat

import (
	"errors"
	"fmt"
	"github.com/drost-ai/sentry/internal/catalog/writerdiag"
	"slices"
	"strings"

	"github.com/drost-ai/sentry/internal/catalog"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

func (t *ptx) PrepareGroupSlots(n int) error {
	if !t.writable {
		return catalog.ErrReadOnly
	}
	if n < 1 || n > 4096 {
		return errors.New("invalid group capacity")
	}
	_, err := t.tx.Exec(t.ctx, "SELECT "+t.b.quoted+".group_slots_prepare($1)", n)
	return t.groupError("group provision", err)
}
func (t *ptx) CreateGroup(id string) error {
	if !catalog.ValidGroup(id) {
		return errors.New("invalid group name")
	}
	if !t.writable {
		return catalog.ErrReadOnly
	}
	state, found, err := t.GroupState(id)
	if err != nil {
		return err
	}
	if found {
		if state.Retired {
			return catalog.ErrGroupRetired
		}
		return nil
	}
	var slot int
	var gen int64
	err = t.tx.QueryRow(t.ctx, "SELECT slot,generation FROM "+t.b.quoted+".catalog_group_slots WHERE group_id IS NULL ORDER BY slot LIMIT 1 FOR UPDATE SKIP LOCKED").Scan(&slot, &gen)
	t.groupWork.Reads++
	if errors.Is(err, pgx.ErrNoRows) {
		return catalog.ErrGroupCapacity
	}
	if err != nil {
		return t.failed("group slot", err)
	}
	if _, err = t.tx.Exec(t.ctx, "UPDATE "+t.b.quoted+".catalog_group_slots SET group_id=$1,generation=generation+1 WHERE slot=$2", id, slot); err != nil {
		return t.failed("group claim", err)
	}
	_, err = t.tx.Exec(t.ctx, "INSERT INTO "+t.b.quoted+".catalog_groups(group_id,slot,generation,retired) VALUES($1,$2,$3,false)", id, slot, gen+1)
	t.groupWork.Writes += 3
	if err == nil {
		t.groupSnapshotLoaded = false
	}
	return t.groupError("group create", err)
}
func (t *ptx) GroupState(id string) (catalog.GroupState, bool, error) {
	var s catalog.GroupState
	var gen, revision, values int64
	t.groupWork.Reads++
	err := t.tx.QueryRow(t.ctx, "SELECT group_id,slot,generation,retired,buckets,key_revision,key_filter_head,value_revision FROM "+t.b.quoted+".catalog_groups WHERE group_id=$1", id).Scan(&s.ID, &s.Slot, &gen, &s.Retired, &s.Buckets, &revision, &s.KeyFilterHead, &values)
	if errors.Is(err, pgx.ErrNoRows) {
		return s, false, nil
	}
	s.NamespaceComplete = true
	s.Generation = uint64(gen)
	s.KeyRevision = uint64(revision)
	s.ValueRevision = uint64(values)
	return s, err == nil, t.groupError("group state", err)
}

// LiveGroupsWithBucket lists the live groups whose namespace index names
// bucket, from the transaction's registry snapshot (loaded once and reused
// until a native mutation invalidates it). Loading it here also serves the
// exact lookups that follow in the same transaction, which otherwise query
// the registry once per namespace.
func (t *ptx) LiveGroupsWithBucket(bucket string) ([]string, error) {
	if !t.groupSnapshotLoaded {
		if _, err := t.Groups(true); err != nil {
			return nil, err
		}
	}
	var ids []string
	for _, g := range t.groupSnapshot {
		if !g.Retired && slices.Contains(g.Buckets, bucket) {
			ids = append(ids, g.ID)
		}
	}
	return ids, nil
}

// Groups is a transaction-local registry snapshot. Native mutations invalidate
// it, so it cannot hide a group created or retired by the same transaction.
func (t *ptx) Groups(retired bool) ([]catalog.GroupState, error) {
	if !t.groupSnapshotLoaded {
		t.groupWork.Reads++
		rows, err := t.tx.Query(t.ctx, "SELECT group_id,slot,generation,retired,buckets,key_revision,key_filter_head,value_revision FROM "+t.b.quoted+".catalog_groups ORDER BY group_id")
		if err != nil {
			return nil, t.failed("group list", err)
		}
		var all []catalog.GroupState
		for rows.Next() {
			var s catalog.GroupState
			var gen, revision, values int64
			if err := rows.Scan(&s.ID, &s.Slot, &gen, &s.Retired, &s.Buckets, &revision, &s.KeyFilterHead, &values); err != nil {
				rows.Close()
				return nil, t.failed("group list", err)
			}
			s.NamespaceComplete = true
			s.Generation = uint64(gen)
			s.KeyRevision = uint64(revision)
			s.ValueRevision = uint64(values)
			all = append(all, s)
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return nil, t.failed("group list", err)
		}
		t.groupSnapshot = all
		t.groupSnapshotLoaded = true
	}
	var out []catalog.GroupState
	for _, g := range t.groupSnapshot {
		if retired || !g.Retired {
			g.Buckets = append([]string(nil), g.Buckets...)
			g.KeyFilterHead = append([]byte(nil), g.KeyFilterHead...)
			out = append(out, g)
		}
	}
	return out, nil
}
func (t *ptx) liveGroupSlots(bucket string) ([]int32, error) {
	return t.liveGroupSlotsSubset(bucket, nil)
}
func (t *ptx) liveGroupSlotsSubset(bucket string, wanted map[string]bool) ([]int32, error) {
	if wanted != nil && len(wanted) == 0 {
		return nil, nil
	}
	var groups []catalog.GroupState
	var err error
	if t.groupSnapshotLoaded || t.writable {
		// A write transaction looks in several namespaces before it
		// writes (a record, its custody row, its transaction). One
		// registry snapshot serves them all; it is discarded by the
		// transaction's own native mutations.
		groups, err = t.Groups(false)
	} else {
		groups, err = t.namespaceMembershipGroups(bucket)
	}
	if err != nil {
		return nil, err
	}
	slots := make([]int32, 0, len(groups))
	for _, g := range groups {
		if wanted != nil && !wanted[g.ID] {
			continue
		}
		if slices.Contains(g.Buckets, bucket) {
			if err := t.checkGroupRead(g); err != nil {
				return nil, err
			}
			slots = append(slots, int32(g.Slot))
		}
	}
	return slots, nil
}
func (t *ptx) liveGroup(id string) (catalog.GroupState, error) {
	if t.groupSnapshotLoaded {
		for _, s := range t.groupSnapshot {
			if s.ID == id {
				if s.Retired {
					return s, catalog.ErrGroupRetired
				}
				return s, t.checkGroupRead(s)
			}
		}
		return catalog.GroupState{}, catalog.ErrGroupMissing
	}
	s, found, err := t.GroupState(id)
	if err != nil {
		return s, err
	}
	if !found {
		return s, catalog.ErrGroupMissing
	}
	if s.Retired {
		return s, catalog.ErrGroupRetired
	}
	return s, t.checkGroupRead(s)
}

func (t *ptx) GetGroupMany(id, bucket string, keys [][]byte) (map[string][]byte, error) {
	if t.writable {
		defer writerdiag.BeginBucketRead(writerdiag.ClassOf(t.ctx), bucket, "native_batch", len(keys))()
	}

	out := map[string][]byte{}
	if len(keys) == 0 {
		return out, nil
	}
	s, err := t.liveGroup(id)
	if err != nil {
		return nil, err
	}
	t.groupWork.Reads++
	rows, err := t.tx.Query(t.ctx, "SELECT key,value FROM "+t.b.quoted+".catalog_group_entries WHERE slot=$1 AND bucket=$2 AND key=ANY($3::bytea[])"+knownGroupSlotClause(s.Slot), s.Slot, bucket, keys)
	if err != nil {
		return nil, t.failed("group scoped read", err)
	}
	defer rows.Close()
	for rows.Next() {
		var k, v []byte
		if err := rows.Scan(&k, &v); err != nil {
			return nil, t.failed("group scoped read", err)
		}
		if v == nil {
			v = []byte{}
		}
		out[string(k)] = v
	}
	return out, t.groupError("group scoped read", rows.Err())
}

// GetGroupOverlayMany preserves the ordinary-first lookup while using one SQL
// round trip for both locations. The current registry still fences retirement
// and slot reuse; this is never a global evidence-ID lookup shortcut.
func (t *ptx) GetGroupOverlayMany(id, bucket string, keys [][]byte) (map[string]catalog.GroupValue, error) {
	if t.writable {
		defer writerdiag.BeginBucketRead(writerdiag.ClassOf(t.ctx), bucket, "native_overlay", len(keys))()
	}

	out := map[string]catalog.GroupValue{}
	if len(keys) == 0 {
		return out, nil
	}
	s, err := t.liveGroup(id)
	if err != nil {
		if !errors.Is(err, catalog.ErrGroupMissing) && !errors.Is(err, catalog.ErrGroupRetired) {
			return nil, err
		}
		legacy, readErr := t.GetMany(bucket, keys)
		if readErr != nil {
			return nil, readErr
		}
		for k, v := range legacy {
			out[k] = catalog.GroupValue{Value: v}
		}
		for _, k := range keys {
			if _, ok := out[string(k)]; !ok {
				return out, err
			}
		}
		return out, nil
	}
	t.groupWork.Reads++
	query := "SELECT DISTINCT ON (key) key,value,group_id FROM (SELECT key,value,''::text AS group_id,0 AS precedence FROM " + t.b.quoted + ".catalog_entries WHERE bucket=$1 AND key=ANY($2::bytea[]) UNION ALL SELECT key,value,$4::text AS group_id,1 AS precedence FROM " + t.b.quoted + ".catalog_group_entries WHERE slot=$3 AND bucket=$1 AND key=ANY($2::bytea[])" + knownGroupSlotClause(s.Slot) + ") values_by_location ORDER BY key,precedence"
	rows, err := t.tx.Query(t.ctx, query, bucket, keys, s.Slot, id)
	if err != nil {
		return nil, t.failed("group overlay read", err)
	}
	defer rows.Close()
	for rows.Next() {
		var k, v []byte
		var group string
		if err := rows.Scan(&k, &v, &group); err != nil {
			return nil, t.failed("group overlay read", err)
		}
		if v == nil {
			v = []byte{}
		}
		out[string(k)] = catalog.GroupValue{Group: group, Value: v}
	}
	return out, t.groupError("group overlay read", rows.Err())
}
func (t *ptx) GetGroup(id, bucket string, key []byte) ([]byte, error) {
	if t.writable {
		defer writerdiag.BeginBucketRead(writerdiag.ClassOf(t.ctx), bucket, "native_point", 1)()
	}

	s, err := t.liveGroup(id)
	if err != nil {
		return nil, err
	}
	var v []byte
	t.groupWork.Reads++
	err = t.tx.QueryRow(t.ctx, "SELECT value FROM "+t.b.quoted+".catalog_group_entries WHERE slot=$1 AND bucket=$2 AND key=$3"+knownGroupSlotClause(s.Slot), s.Slot, bucket, key).Scan(&v)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	return v, t.groupError("group get", err)
}
func (t *ptx) GetGrouped(bucket string, key []byte) (catalog.GroupValue, bool, error) {
	m, err := t.GetGroupedMany(bucket, [][]byte{key})
	v, found := m[string(key)]
	return v, found, err
}
func (t *ptx) GetGroupedMany(bucket string, keys [][]byte) (map[string]catalog.GroupValue, error) {
	if t.writable {
		defer writerdiag.BeginBucketRead(writerdiag.ClassOf(t.ctx), bucket, "native_global", len(keys))()
	}

	out := map[string]catalog.GroupValue{}
	if len(keys) == 0 {
		return out, nil
	}
	slots, err := t.liveGroupSlots(bucket)
	if err != nil {
		return nil, err
	}
	if len(slots) == 0 {
		return out, nil
	}
	t.groupWork.Reads++
	rows, err := t.tx.Query(t.ctx, t.groupedLookupSQL(slots), bucket, keys, slots)
	if err != nil {
		return nil, t.failed("group get many", err)
	}
	defer rows.Close()
	for rows.Next() {
		var g string
		var k, v []byte
		if err := rows.Scan(&g, &k, &v); err != nil {
			return nil, t.failed("group get many", err)
		}
		if _, found := out[string(k)]; found {
			return nil, catalog.ErrDuplicateGroupedKey
		}
		if v == nil {
			v = []byte{}
		}
		out[string(k)] = catalog.GroupValue{Group: g, Value: v}
	}
	return out, t.groupError("group get many", rows.Err())
}
func (t *ptx) PutGroup(id, bucket string, key, value []byte) error {
	return t.WriteGroupBatch(id, catalog.Batch{PutBuckets: []string{bucket}, PutKeys: [][]byte{key}, PutValues: [][]byte{value}})
}
func (t *ptx) DeleteGroupKey(id, bucket string, key []byte) error {
	return t.WriteGroupBatch(id, catalog.Batch{DeleteBuckets: []string{bucket}, DeleteKeys: [][]byte{key}})
}
func (t *ptx) WriteGroupBatch(id string, b catalog.Batch) error {
	if !t.writable {
		return catalog.ErrReadOnly
	}
	if len(b.PutBuckets) != len(b.PutKeys) || len(b.PutKeys) != len(b.PutValues) || len(b.DeleteBuckets) != len(b.DeleteKeys) || len(b.CounterBuckets) > 0 {
		return errors.New("invalid group batch")
	}
	s, err := t.liveGroup(id)
	if err != nil {
		return err
	}
	if len(b.PutKeys) > 0 {
		names := append([]string(nil), s.Buckets...)
		changed := false
		for _, bucket := range b.PutBuckets {
			if !slices.Contains(names, bucket) {
				names = append(names, bucket)
				changed = true
			}
		}
		if changed {
			slices.Sort(names)
			if _, err := t.tx.Exec(t.ctx, "UPDATE "+t.b.quoted+".catalog_groups SET buckets=$2::text[] WHERE group_id=$1", id, names); err != nil {
				return t.failed("group namespace index", err)
			}
			t.groupWork.Writes++
			t.groupSnapshotLoaded = false
		}
	}
	if len(b.PutKeys) > 0 {
		t.groupSnapshotLoaded = false
		values := make([][]byte, len(b.PutValues))
		for i, v := range b.PutValues {
			if v == nil {
				v = []byte{}
			}
			values[i] = v
		}
		_, err = t.tx.Exec(t.ctx, "INSERT INTO "+t.b.quoted+".catalog_group_entries(slot,bucket,key,value) SELECT $1,b,k,v FROM unnest($2::text[],$3::bytea[],$4::bytea[]) AS x(b,k,v) ON CONFLICT(slot,bucket,key) DO UPDATE SET value=excluded.value", s.Slot, b.PutBuckets, b.PutKeys, values)
		t.groupWork.Writes++
		if err != nil {
			return t.failed("group put batch", err)
		}
	}
	if len(b.DeleteKeys) > 0 {
		t.groupSnapshotLoaded = false
		_, err = t.tx.Exec(t.ctx, "DELETE FROM "+t.b.quoted+".catalog_group_entries e USING unnest($2::text[],$3::bytea[]) AS x(b,k) WHERE e.slot=$1 AND e.bucket=x.b AND e.key=x.k", s.Slot, b.DeleteBuckets, b.DeleteKeys)
		t.groupWork.Writes++
		if err != nil {
			return t.failed("group delete batch", err)
		}
	}
	return nil
}
func (t *ptx) ScanGroup(id, bucket string, o catalog.ScanOptions, fn func([]byte, []byte) error) error {
	s, err := t.liveGroup(id)
	if err != nil {
		return err
	}
	return t.scanGroups(bucket, &s, o, func(_ string, k, v []byte) error { return fn(k, v) }, nil)
}
func (t *ptx) ScanGrouped(bucket string, o catalog.ScanOptions, fn func(string, []byte, []byte) error) error {
	if t.writable {
		defer writerdiag.BeginBucketRead(writerdiag.ClassOf(t.ctx), bucket, "native_scan", 0)()
	}

	return t.scanGroups(bucket, nil, o, fn, nil)
}
func (t *ptx) scanGroups(bucket string, g *catalog.GroupState, o catalog.ScanOptions, fn func(string, []byte, []byte) error, wanted map[string]bool) error {
	var slots []int32
	if g == nil {
		var err error
		slots, err = t.liveGroupSlotsSubset(bucket, wanted)
		if err != nil {
			return err
		}
		if len(slots) == 0 {
			return nil
		}
	}
	after := o.Start
	exclusive := o.Exclusive
	pageRows := 256
	if o.PageRows > 0 && o.PageRows < pageRows {
		pageRows = o.PageRows
	}
	for {
		query, args := t.scanPageQuery(bucket, g, slots, o, after, exclusive, pageRows)
		rows, err := t.tx.Query(t.ctx, query, args...)
		t.groupWork.Reads++
		if err != nil {
			return t.failed("group scan", err)
		}
		type row struct {
			g    string
			k, v []byte
		}
		var batch []row
		pageBytes := 0
		bounded := false
		for rows.Next() {
			var r row
			if err := rows.Scan(&r.g, &r.k, &r.v); err != nil {
				rows.Close()
				return t.failed("group scan", err)
			}
			if r.v == nil {
				r.v = []byte{}
			}
			batch = append(batch, r)
			pageBytes += len(r.k) + len(r.v)
			// Keep one lookahead row to detect a duplicate at the page boundary.
			if bounded {
				break
			}
			if pageBytes >= scanPageBytes {
				bounded = true
				// The byte frontier may shrink the delivered page, never promote
				// a SQL lookahead row without fetching another lookahead.
				pageRows = min(pageRows, len(batch))
			}
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return t.failed("group scan", err)
		}
		if len(batch) > pageRows {
			if string(batch[pageRows-1].k) == string(batch[pageRows].k) {
				return catalog.ErrDuplicateGroupedKey
			}
			batch = batch[:pageRows]
		}
		for i, r := range batch {
			// Detect a duplicate before delivering its first copy. A callback
			// may stop here; comparing only with the previous row could then
			// hide the second copy beyond the caller's exclusive frontier.
			if i+1 < len(batch) && string(r.k) == string(batch[i+1].k) {
				return catalog.ErrDuplicateGroupedKey
			}
			if err := fn(r.g, r.k, r.v); err != nil {
				if errors.Is(err, catalog.ErrStop) {
					return nil
				}
				return err
			}
		}
		if len(batch) < pageRows {
			return nil
		}
		after = batch[len(batch)-1].k
		exclusive = true
	}
}
func (t *ptx) RetireGroup(id string) error {
	if !t.writable {
		return catalog.ErrReadOnly
	}
	tag, err := t.tx.Exec(t.ctx, "UPDATE "+t.b.quoted+".catalog_groups SET retired=true WHERE group_id=$1", id)
	t.groupWork.Writes++
	if err != nil {
		return t.failed("group retire", err)
	}
	t.groupSnapshotLoaded = false
	if tag.RowsAffected() == 0 {
		return catalog.ErrGroupMissing
	}
	return nil
}
func (t *ptx) PhysicalDropGroup(id string) error {
	if !t.writable {
		return catalog.ErrReadOnly
	}
	state, found, err := t.GroupState(id)
	if err != nil {
		return err
	}
	if !found {
		return nil
	}
	if !state.Retired {
		return catalog.ErrGroupRetired
	}
	if budget := catalog.GroupPhysicalLockBudget(t.ctx); budget > 0 {
		ms := budget.Milliseconds()
		if ms < 1 || ms > 1000 {
			return errors.New("invalid native physical lock budget")
		}
		if _, err := t.tx.Exec(t.ctx, "SELECT pg_catalog.set_config('lock_timeout',$1,true)", fmt.Sprintf("%dms", ms)); err != nil {
			return t.failed("physical lock budget", err)
		}
	}
	_, err = t.tx.Exec(t.ctx, "SELECT "+t.b.quoted+".group_slot_drop($1)", id)
	t.groupWork.PhysicalDrops++
	if err == nil {
		t.groupSnapshotLoaded = false
	}
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) && pgErr.Code == "55P03" {
		return errors.Join(catalog.ErrGroupPhysicalBusy, t.failed("group physical lock", err))
	}
	return t.groupError("group physical drop", err)
}
func (t *ptx) groupError(op string, err error) error {
	if err == nil {
		return nil
	}
	return t.failed(op, err)
}
func (t *ptx) GroupWork() catalog.GroupWork { return t.groupWork }

func (t *ptx) GroupBuckets(id string) ([]string, error) {
	t.groupWork.Reads++
	state, err := t.liveGroup(id)
	if err != nil {
		return nil, err
	}
	rows, err := t.tx.Query(t.ctx, "SELECT DISTINCT bucket FROM "+t.b.quoted+".catalog_group_entries WHERE slot=$1"+knownGroupSlotClause(state.Slot)+" ORDER BY bucket", state.Slot)
	if err != nil {
		return nil, t.failed("group buckets", err)
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var b string
		if err := rows.Scan(&b); err != nil {
			return nil, t.failed("group buckets", err)
		}
		out = append(out, b)
	}
	return out, t.groupError("group buckets", rows.Err())
}
func (t *ptx) GetGroupedForShare(bucket string, key []byte) (catalog.GroupValue, bool, error) {
	if !t.writable {
		return catalog.GroupValue{}, false, catalog.ErrReadOnly
	}
	slots, err := t.liveGroupSlots(bucket)
	if err != nil {
		return catalog.GroupValue{}, false, err
	}
	if len(slots) == 0 {
		return catalog.GroupValue{}, false, nil
	}
	rows, err := t.tx.Query(t.ctx, "SELECT g.group_id,e.value FROM "+t.b.quoted+".catalog_group_entries e JOIN "+t.b.quoted+".catalog_groups g ON g.slot=e.slot WHERE NOT g.retired AND e.bucket=$1 AND e.key=$2 AND e.slot=ANY($3::integer[])"+groupSlotPruning(slots)+" FOR SHARE OF g,e", bucket, key, slots)
	if err != nil {
		return catalog.GroupValue{}, false, t.failed("group shared read", err)
	}
	defer rows.Close()
	var out catalog.GroupValue
	found := false
	for rows.Next() {
		if found {
			return out, false, catalog.ErrDuplicateGroupedKey
		}
		if err := rows.Scan(&out.Group, &out.Value); err != nil {
			return out, false, t.failed("group shared read", err)
		}
		found = true
	}
	return out, found, t.groupError("group shared read", rows.Err())
}

func (t *ptx) groupedLookupSQL(slots []int32) string {
	return "SELECT g.group_id,e.key,e.value FROM " + t.b.quoted + ".catalog_group_entries e JOIN " + t.b.quoted + ".catalog_groups g ON g.slot=e.slot WHERE NOT g.retired AND e.bucket=$1 AND e.key=ANY($2::bytea[]) AND e.slot=ANY($3::integer[])" + groupSlotPruning(slots)
}

// PostgreSQL cannot execution-prune this ANY(array parameter) in a generic
// prepared plan. Include the transaction's bounded integer slot set as plan
// constants as well, so even a cached generic plan excludes unrelated native
// partitions. Only typed integers read from the registry enter SQL; bucket,
// keys and values remain bind parameters. The live registry join and the
// parameter predicate remain authoritative, including after slot reuse.
func groupSlotPruning(slots []int32) string {
	if len(slots) == 0 {
		return " AND false"
	}
	var q strings.Builder
	q.WriteString(" AND e.slot IN (")
	for i, slot := range slots {
		if i > 0 {
			q.WriteByte(',')
		}
		fmt.Fprint(&q, slot)
	}
	q.WriteByte(')')
	return q.String()
}

func (t *ptx) AllocatedGroupCount() (int, error) {
	t.groupWork.Reads++
	var n int
	err := t.tx.QueryRow(t.ctx, "SELECT allocated FROM "+t.b.quoted+".catalog_group_allocation WHERE id=1").Scan(&n)
	return n, t.groupError("group allocation count", err)
}

// scanPageQuery is shared by execution and partition-plan conformance tests.
func (t *ptx) scanPageQuery(bucket string, g *catalog.GroupState, slots []int32, o catalog.ScanOptions, after []byte, exclusive bool, pageRows int) (string, []any) {
	args := []any{bucket}
	var q strings.Builder
	q.WriteString("SELECT g.group_id,e.key,e.value FROM " + t.b.quoted + ".catalog_group_entries e JOIN " + t.b.quoted + ".catalog_groups g ON g.slot=e.slot WHERE NOT g.retired AND e.bucket=$1")
	add := func(expr string, v any) { args = append(args, v); fmt.Fprintf(&q, " AND %s $%d", expr, len(args)) }
	if g != nil {
		add("e.slot =", g.Slot)
		q.WriteString(groupSlotPruning([]int32{int32(g.Slot)}))
	} else {
		args = append(args, slots)
		fmt.Fprintf(&q, " AND e.slot=ANY($%d::integer[])", len(args))
		q.WriteString(groupSlotPruning(slots))
	}
	if len(o.Prefix) > 0 {
		add("e.key >=", o.Prefix)
	}
	if end := catalog.PrefixEnd(o.Prefix); end != nil {
		add("e.key <", end)
	}
	if after != nil {
		op := ">="
		if exclusive {
			op = ">"
		}
		if o.Reverse {
			op = "<="
			if exclusive {
				op = "<"
			}
		}
		add("e.key "+op, after)
	}
	q.WriteString(" ORDER BY e.key")
	if o.Reverse {
		q.WriteString(" DESC")
	}
	fmt.Fprintf(&q, " LIMIT %d", pageRows+1)
	return q.String(), args
}

func (t *ptx) checkGroupRead(state catalog.GroupState) error {
	err := catalog.CheckGroupRead(t.ctx, state)
	if err != nil && t.err == nil {
		t.err = err
	}
	return err
}

// Keep pruning at plan time even when PostgreSQL chooses a generic plan.
// A parameter alone can acquire locks on unrelated partitions before pruning.
func knownGroupSlotClause(slot int) string { return fmt.Sprintf(" AND slot=%d", slot) }
