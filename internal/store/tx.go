package store

import (
	"bytes"
	"encoding/json"
	"errors"
	"sort"
	"strings"

	"github.com/drost-ai/sentry/internal/catalog"
	"github.com/drost-ai/sentry/internal/catalog/writerdiag"
)

// Tx is a catalog transaction. Reads see this transaction's own writes;
// writes are buffered in an overlay and applied to the backend when the
// function returns, so a savepoint can roll back part of a transaction on
// any backend (a batch rejects one record without the others), and a
// networked backend sends the writes together.
//
// A backend error during a read is sticky: GetRaw returns nil and the
// transaction fails with that error even if the function returns nil, so a
// failed read can never be mistaken for an absent key in committed state.
type Tx struct {
	custodyMaterializationActive     bool
	nativeSensorAdmissionBatch       bool
	custodyPublicationActive         bool
	groupSummaries                   *groupSummaryBatch
	groupIdentities                  map[groupIdentityPayload]string
	decodedGroups                    map[string]decodedGroup
	decodedRecords                   map[string]decodedRecord
	decodedBytes                     int
	legacyOnly                       bool
	groupExisting                    map[string]bool
	groupAllocated                   *int
	custodyBatches                   map[string]uint64
	groupAdmissionID, groupAdmission string
	groupAdmissionKind               string
	// httpScanIDs caches httpGroupScanIDs for this transaction.
	httpScanIDs          []string
	httpScanRawIDs       []string
	httpScanTombstoneIDs []string
	httpScanIDsKnown     bool
	// httpScanByBucket caches the registry's answer per namespace.
	httpScanByBucket map[string][]string
	groupRoutes      map[string]string
	groupLocations   map[string]map[string]string
	groupCreates     map[string]bool
	btx              catalog.Tx
	s                *Store
	ov               overlay
	appended         bool
	onCommit         []func()
	err              error
	// reads caches the backend's value of each key read in this
	// transaction (nil: absent). The backend does not change under a
	// transaction and every write goes to the overlay first, so a key read
	// again costs no backend read (on PostgreSQL, a round trip each; a
	// batch commit reads the same epoch, target and queue rows per record).
	reads  map[string]map[string][]byte
	nreads int
	// breads counts this transaction's backend reads (writer diagnostics).
	breads int
	// expiredRaw and expiredDerived count the records this transaction
	// expired (Expired).
	expiredRaw, expiredDerived int
	cohorts                    map[string]cachedLifecycleCohort
}

// maxCachedReads bounds a transaction's read cache: long scans (index
// validation, backups) read many distinct keys once each and gain nothing.
const maxCachedReads = 4096

// overlay holds a transaction's uncommitted writes and counters.
type overlay struct {
	writes   map[string]map[string]*entry // bucket -> key -> write
	counters map[string]*counterState     // bucket -> counter
	undo     []undoRec
}

type entry struct {
	summaryPending bool
	group          string
	value          []byte
	deleted        bool
}

type counterState struct {
	value uint64
	dirty bool
}

type undoRec struct {
	bucket, key string
	counter     bool
	prev        *entry        // write that was replaced (nil: none)
	prevCounter *counterState // counter state that was replaced (nil: unknown)
}

func newTx(s *Store, btx catalog.Tx) *Tx { return &Tx{btx: btx, s: s} }

func (t *Tx) fail(err error) {
	if t.err == nil && err != nil {
		t.err = err
	}
}

// Store returns the owning store.
func (t *Tx) Store() *Store { return t.s }

// Writable reports whether t can modify state.
func (t *Tx) Writable() bool { return t.btx.Writable() }

// OnCommit registers f to run after the read-write transaction commits
// (never if it rolls back, and not for writes rolled back to a savepoint).
// Use it to wake waiters about committed state.
func (t *Tx) OnCommit(f func()) { t.onCommit = append(t.onCommit, f) }

// Savepoint marks the current state of the transaction.
type Savepoint struct {
	undo, onCommit int
}

// Savepoint returns a mark RollbackTo can return to.
func (t *Tx) Savepoint() Savepoint {
	if err := t.materializeGroupSummaries(); err != nil {
		t.fail(err)
	}
	return Savepoint{undo: len(t.ov.undo), onCommit: len(t.onCommit)}
}

// RollbackTo discards every write, counter change and OnCommit callback
// made after sp. Earlier writes stay.
func (t *Tx) RollbackTo(sp Savepoint) {
	if b := t.groupSummaries; b != nil && !b.flushing {
		b.rows = map[string]bufferedGroupSummary{}
	}
	for len(t.ov.undo) > sp.undo {
		u := t.ov.undo[len(t.ov.undo)-1]
		t.ov.undo = t.ov.undo[:len(t.ov.undo)-1]
		if u.counter {
			if u.prevCounter == nil {
				delete(t.ov.counters, u.bucket)
			} else {
				t.ov.counters[u.bucket] = u.prevCounter
			}
			continue
		}
		if u.prev == nil {
			delete(t.ov.writes[u.bucket], u.key)
		} else {
			t.ov.writes[u.bucket][u.key] = u.prev
		}
	}
	if len(t.onCommit) > sp.onCommit {
		t.onCommit = t.onCommit[:sp.onCommit]
	}
}

func (t *Tx) write(bucket, key string, e *entry) error {
	if b := t.groupSummaries; bucket == evidenceGroups && b != nil && !b.flushing && !b.storing && !b.disabled {
		if err := t.exposeGroupSummaries(); err != nil {
			return err
		}
	}
	if !t.btx.Writable() {
		return catalog.ErrReadOnly
	}
	if bucket == archiveSegmentBucket {
		if err := t.trackArchiveSegment(key, e); err != nil {
			return err
		}
	}
	if t.ov.writes == nil {
		t.ov.writes = map[string]map[string]*entry{}
	}
	b := t.ov.writes[bucket]
	if b == nil {
		b = map[string]*entry{}
		t.ov.writes[bucket] = b
	}
	t.ov.undo = append(t.ov.undo, undoRec{bucket: bucket, key: key, prev: b[key]})
	b[key] = e
	return nil
}

// Get decodes the JSON value at bucket/key into out.
func (t *Tx) Get(bucket, key string, out any) (bool, error) {
	raw := t.GetRaw(bucket, key)
	if raw == nil {
		return false, t.err
	}
	return true, json.Unmarshal(raw, out)
}

// GetForShare obtains the backend row lock even if the value was already
// cached. Overlay writes still take precedence. Read failures are sticky
// just like GetRaw; a failed fence read cannot look like missing state.
func (t *Tx) GetForShare(bucket, key string, out any) (bool, error) {
	if bucket == evidenceGroups {
		if err := t.exposeGroupSummaries(); err != nil {
			return false, err
		}
	}
	if t.err != nil {
		return false, t.err
	}
	t.s.backendReads.Add(1)
	t.breads++
	raw, err := t.btx.GetForShare(bucket, []byte(key))
	if err == nil && raw == nil && t.s.hasGroups && t.s.groupedDomain(bucket) {
		if g, ok := t.btx.(catalog.GroupShareReader); ok {
			var value catalog.GroupValue
			var found bool
			value, found, err = g.GetGroupedForShare(bucket, []byte(key))
			if found {
				raw = value.Value
				t.rememberGroup(bucket, key, value.Group)
			}
		} else {
			err = errors.New("grouped shared read unavailable")
		}
	}
	if err != nil {
		t.fail(err)
		return false, err
	}
	if e, ok := t.ov.writes[bucket][key]; ok {
		if e.deleted {
			return false, nil
		}
		raw = e.value
	}
	if raw == nil {
		return false, nil
	}
	return true, json.Unmarshal(raw, out)
}

// GetRaw returns the raw value, or nil if absent (or if the read failed,
// which fails the transaction).
func (t *Tx) GetRaw(bucket, key string) []byte {
	if bucket == evidenceGroups {
		if err := t.exposeGroupSummaries(); err != nil {
			return nil
		}
	}
	if e, ok := t.ov.writes[bucket][key]; ok {
		if e.deleted {
			return nil
		}
		return e.value
	}
	if t.err != nil {
		return nil
	}
	if v, ok := t.reads[bucket][key]; ok {
		return v
	}
	var v []byte
	var err error
	reader, merged := t.btx.(catalog.GroupOverlayReader)
	if id := t.groupLocations[bucket][key]; merged && t.s.hasGroups && t.s.groupedDomain(bucket) && id != "" {
		t.s.backendReads.Add(1)
		t.breads++
		var rows map[string]catalog.GroupValue
		rows, err = reader.GetGroupOverlayMany(id, bucket, [][]byte{[]byte(key)})
		if bucket == bucketEnvelopes && (errors.Is(err, catalog.ErrGroupRetired) || errors.Is(err, catalog.ErrGroupMissing)) {
			err = nil
		}
		if row, found := rows[key]; found {
			v = row.Value
			t.rememberGroup(bucket, key, row.Group)
			if bucket == bucketRecords && row.Group == "" {
				t.rememberLegacyRecord(key, row.Value)
			}
		}
	} else {
		t.s.backendReads.Add(1)
		t.breads++
		v, err = t.btx.Get(bucket, []byte(key))
		if err == nil {
			v, err = t.groupFallback(bucket, key, v)
		}
	}
	if err != nil {
		t.fail(err)
		return nil
	}
	if t.nreads < maxCachedReads {
		if t.reads == nil {
			t.reads = map[string]map[string][]byte{}
		}
		if t.reads[bucket] == nil {
			t.reads[bucket] = map[string][]byte{}
		}
		t.reads[bucket][key] = v
		t.nreads++
	}
	return v
}

// Prefetch reads the given keys of bucket in one backend round trip where
// the backend can (PostgreSQL) and keeps them in the transaction's read
// cache, so the reads that follow cost nothing; elsewhere it does nothing.
// It is for a transaction about to read many known keys (a segment's
// records); it is not bounded by the cache's limit on incidental reads.
func (t *Tx) Prefetch(bucket string, keys []string) {
	br, ok := t.btx.(catalog.BatchReader)
	if !ok || t.err != nil || len(keys) == 0 {
		return
	}
	var want [][]byte
	for _, k := range keys {
		if _, written := t.ov.writes[bucket][k]; written {
			continue
		}
		if _, cached := t.reads[bucket][k]; cached {
			continue
		}
		want = append(want, []byte(k))
	}
	if len(want) == 0 {
		return
	}
	got, remaining, err := t.prefetchGroupOverlay(bucket, want)
	if err == nil && len(remaining) > 0 {
		t.s.backendReads.Add(1)
		t.breads++
		var legacy map[string][]byte
		legacy, err = br.GetMany(bucket, remaining)
		if err == nil {
			err = t.groupPrefetch(bucket, remaining, legacy)
		}
		if got == nil {
			got = legacy
		} else {
			for k, v := range legacy {
				got[k] = v
			}
		}
	}
	if err != nil {
		t.fail(err)
		return
	}
	if t.reads == nil {
		t.reads = map[string]map[string][]byte{}
	}
	if t.reads[bucket] == nil {
		t.reads[bucket] = map[string][]byte{}
	}
	for _, k := range want {
		t.reads[bucket][string(k)] = got[string(k)] // nil: absent
	}
}

// DiscardReadCache releases cached snapshot values between bounded batches.
// It preserves the backend snapshot, pending writes/counters, rollback history,
// commit callbacks and sticky errors. It does not make reads see newer state.
func (t *Tx) DiscardReadCache() {
	if err := t.exposeGroupSummaries(); err != nil {
		t.fail(err)
	}
	t.decodedGroups = nil
	t.decodedRecords = nil
	t.decodedBytes = 0
	t.cohorts = nil
	t.groupLocations = nil
	t.reads = nil
	t.nreads = 0
}

// PrefetchObservations prefetches the observation rows of evidenceIDs.
func (t *Tx) PrefetchObservations(evidenceIDs []string) { t.Prefetch(bucketObservations, evidenceIDs) }

// Put stores v as JSON.
func (t *Tx) Put(bucket, key string, v any) error {
	data, err := json.Marshal(v)
	if err != nil {
		return err
	}
	return t.PutRaw(bucket, key, data)
}

// PutRaw stores raw bytes (copied).
func (t *Tx) PutRaw(bucket, key string, data []byte) error {
	if bucket == evidenceGroups {
		if err := t.exposeGroupSummaries(); err != nil {
			return err
		}
	}
	if data == nil {
		data = []byte{}
	}
	group := t.groupRoutes[bucket]
	if group == "" {
		group = t.groupLocation(bucket, key)
	}
	return t.write(bucket, key, &entry{value: bytes.Clone(data), group: group})
}

// Delete removes bucket/key.
func (t *Tx) Delete(bucket, key string) error {
	if bucket == evidenceGroups {
		if err := t.exposeGroupSummaries(); err != nil {
			return err
		}
	}
	group := t.groupLocation(bucket, key)
	return t.write(bucket, key, &entry{deleted: true, group: group})
}

// ErrStop ends a ForEach scan early without error.
var ErrStop = catalog.ErrStop

// ForEach scans keys with prefix in ascending order, starting after the key
// `after` when non-empty.
func (t *Tx) ForEach(bucket, prefix, after string, fn func(key string, raw []byte) error) error {
	o := catalog.ScanOptions{Prefix: []byte(prefix)}
	if after != "" {
		o.Start, o.Exclusive = []byte(after), true
	}
	return t.scan(bucket, o, fn)
}

// ForEachReverse scans keys with prefix in descending order.
func (t *Tx) ForEachReverse(bucket, prefix string, fn func(key string, raw []byte) error) error {
	return t.scan(bucket, catalog.ScanOptions{Prefix: []byte(prefix), Reverse: true}, fn)
}

// forEachFrom scans keys with prefix starting at (inclusive) from.
func (t *Tx) forEachFrom(bucket, prefix, from string, fn func(string, []byte) error) error {
	return t.scan(bucket, catalog.ScanOptions{Prefix: []byte(prefix), Start: []byte(from)}, fn)
}

// inRange reports whether key lies in the scan range of o.
func inRange(key string, o catalog.ScanOptions) bool {
	if !strings.HasPrefix(key, string(o.Prefix)) {
		return false
	}
	if o.Start == nil {
		return true
	}
	c := strings.Compare(key, string(o.Start))
	switch {
	case !o.Reverse && o.Exclusive:
		return c > 0
	case !o.Reverse:
		return c >= 0
	case o.Exclusive:
		return c < 0
	default:
		return c <= 0
	}
}

// scan merges the backend's committed keys with this transaction's
// overlay: overlay writes made before the scan replace or hide backend
// keys and add new ones, in key order. The overlay keys are fixed when the
// scan starts; each visited key's value is read from the overlay at visit
// time, so a key deleted earlier in the same scan is not visited again.
func (t *Tx) scan(bucket string, o catalog.ScanOptions, fn func(key string, raw []byte) error) error {
	if bucket == evidenceGroups {
		if err := t.exposeGroupSummaries(); err != nil {
			return err
		}
	}
	if t.err != nil {
		return t.err
	}
	var pending []string
	for k, e := range t.ov.writes[bucket] {
		if inRange(k, o) && (!t.legacyOnly || e.group == "") {
			pending = append(pending, k)
		}
	}
	sort.Strings(pending)
	if o.Reverse {
		for i, j := 0, len(pending)-1; i < j; i, j = i+1, j-1 {
			pending[i], pending[j] = pending[j], pending[i]
		}
	}
	before := func(a, b string) bool {
		if o.Reverse {
			return a > b
		}
		return a < b
	}
	stopped := false
	visit := func(k string, backend []byte, fromBackend bool) error {
		if bucket == evidenceGroups {
			if err := t.exposeGroupSummaries(); err != nil {
				return err
			}
		}
		if e, ok := t.ov.writes[bucket][k]; ok {
			if t.legacyOnly && e.group != "" {
				if fromBackend {
					return fn(k, backend)
				}
				return nil
			}
			if e.deleted {
				return nil
			}
			return fn(k, e.value)
		}
		if !fromBackend {
			return nil
		}
		return fn(k, backend)
	}
	t.s.backendReads.Add(1)
	t.breads++
	err := t.scanCommitted(bucket, o, func(kb, v []byte) error {
		k := string(kb)
		for len(pending) > 0 && before(pending[0], k) {
			ok := pending[0]
			pending = pending[1:]
			if err := visit(ok, nil, false); err != nil {
				if errors.Is(err, ErrStop) {
					stopped = true
				}
				return err
			}
		}
		if len(pending) > 0 && pending[0] == k {
			pending = pending[1:]
		}
		if err := visit(k, v, true); err != nil {
			if errors.Is(err, ErrStop) {
				stopped = true
			}
			return err
		}
		return nil
	})
	if err != nil {
		if !errors.Is(err, ErrStop) {
			t.fail(err)
		}
		return err
	}
	if stopped {
		return nil
	}
	for _, k := range pending {
		if err := visit(k, nil, false); err != nil {
			if errors.Is(err, ErrStop) {
				return nil
			}
			return err
		}
	}
	return nil
}

// counter returns the overlay state of a bucket counter, reading it from
// the backend on first use.
func (t *Tx) counter(bucket string) (*counterState, error) {
	if c, ok := t.ov.counters[bucket]; ok {
		return c, nil
	}
	v, err := t.btx.Counter(bucket)
	if err != nil {
		t.fail(err)
		return nil, err
	}
	if t.ov.counters == nil {
		t.ov.counters = map[string]*counterState{}
	}
	c := &counterState{value: v}
	t.ov.counters[bucket] = c
	return c, nil
}

// NextSequence returns the next value of a per-bucket counter.
func (t *Tx) NextSequence(bucket string) (uint64, error) {
	if !t.btx.Writable() {
		return 0, catalog.ErrReadOnly
	}
	c, err := t.counter(bucket)
	if err != nil {
		return 0, err
	}
	prev := *c
	t.ov.undo = append(t.ov.undo, undoRec{bucket: bucket, counter: true, prevCounter: &prev})
	next := &counterState{value: c.value + 1, dirty: true}
	t.ov.counters[bucket] = next
	return next.value, nil
}

// Sequence returns the current value of a per-bucket counter.
func (t *Tx) Sequence(bucket string) uint64 {
	c, err := t.counter(bucket)
	if err != nil {
		return 0
	}
	return c.value
}

// flush applies the overlay to the backend transaction in key order, as
// one batch when the backend supports it.
func (t *Tx) flush() error {
	if err := t.materializeGroupSummaries(); err != nil {
		return err
	}
	// A malformed/abnormally exited summary scope must never turn a placeholder
	// into an encoded zero-length group row, even if its caller recovers.
	for _, rows := range t.ov.writes {
		for _, entry := range rows {
			if entry.summaryPending {
				return ErrIntegrity
			}
		}
	}

	if t.err != nil {
		return t.err
	}
	var w catalog.Batch
	buckets := make([]string, 0, len(t.ov.writes))
	for b := range t.ov.writes {
		buckets = append(buckets, b)
	}
	sort.Strings(buckets)
	for _, b := range buckets {
		keys := make([]string, 0, len(t.ov.writes[b]))
		for k := range t.ov.writes[b] {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			if t.ov.writes[b][k].group != "" {
				continue
			}
			if e := t.ov.writes[b][k]; e.deleted {
				w.DeleteBuckets, w.DeleteKeys = append(w.DeleteBuckets, b), append(w.DeleteKeys, []byte(k))
			} else {
				w.PutBuckets, w.PutKeys, w.PutValues = append(w.PutBuckets, b), append(w.PutKeys, []byte(k)), append(w.PutValues, e.value)
			}
		}
	}
	names := make([]string, 0, len(t.ov.counters))
	for b, c := range t.ov.counters {
		if c.dirty {
			names = append(names, b)
		}
	}
	sort.Strings(names)
	for _, b := range names {
		w.CounterBuckets, w.CounterValues = append(w.CounterBuckets, b), append(w.CounterValues, t.ov.counters[b].value)
	}
	if err := t.flushGroups(); err != nil {
		return err
	}
	if bw, ok := t.btx.(catalog.BatchWriter); ok {
		return bw.WriteBatch(w)
	}
	for i, b := range w.PutBuckets {
		if err := t.btx.Put(b, w.PutKeys[i], w.PutValues[i]); err != nil {
			return err
		}
	}
	for i, b := range w.DeleteBuckets {
		if err := t.btx.Delete(b, w.DeleteKeys[i]); err != nil {
			return err
		}
	}
	for i, b := range w.CounterBuckets {
		if err := t.btx.SetCounter(b, w.CounterValues[i]); err != nil {
			return err
		}
	}
	return nil
}

// writeBytes reports how many value bytes the transaction writes (writer
// diagnostics).
func (t *Tx) writeBytes() int {
	if err := t.materializeGroupSummaries(); err != nil {
		t.fail(err)
	}
	n := 0
	for _, b := range t.ov.writes {
		for _, e := range b {
			if !e.deleted {
				n += len(e.value)
			}
		}
	}
	return n
}

// WritesIn reports how many keys of bucket the transaction changes.
func (t *Tx) WritesIn(bucket string) int {
	if bucket == evidenceGroups {
		if err := t.materializeGroupSummaries(); err != nil {
			t.fail(err)
		}
	}
	return len(t.ov.writes[bucket])
}

// PutsIn counts value writes, excluding removed keys. A row move has one
// put and one delete; WritesIn/BackendWrites still count both operations.
func (t *Tx) PutsIn(bucket string) int {
	if bucket == evidenceGroups {
		if err := t.materializeGroupSummaries(); err != nil {
			t.fail(err)
		}
	}
	n := 0
	for _, e := range t.ov.writes[bucket] {
		if !e.deleted {
			n++
		}
	}
	return n
}

// Expired reports how many records this transaction expired, raw and
// derived (records already expired are not counted again).
func (t *Tx) Expired() (raw, derived int) { return t.expiredRaw, t.expiredDerived }

// Writes reports how many keys and counters the transaction changes
// (diagnostics and tests).
func (t *Tx) Writes() int {
	if err := t.materializeGroupSummaries(); err != nil {
		t.fail(err)
	}
	n := 0
	for _, b := range t.ov.writes {
		n += len(b)
	}
	for _, c := range t.ov.counters {
		if c.dirty {
			n++
		}
	}
	return n
}

// committedBucketWrites reads only the successful attempt's final overlay.
// Coalesced overwrites count once; rolled-back savepoints are already absent.
// It runs after commit, outside the backend's writer admission/transaction.
func (t *Tx) committedBucketWrites() []writerdiag.BucketWrite {
	rows := make(map[string]writerdiag.BucketWrite, len(t.ov.writes))
	for bucket, changes := range t.ov.writes {
		row := writerdiag.BucketWrite{Bucket: bucket}
		for key, e := range changes {
			row.KeyBytes += uint64(len(key))
			if e.deleted {
				row.Deletes++
			} else {
				row.Puts++
				row.ValueBytes += uint64(len(e.value))
			}
		}
		if row.Puts+row.Deletes > 0 {
			rows[bucket] = row
		}
	}
	for bucket, c := range t.ov.counters {
		if c.dirty {
			row := rows[bucket]
			row.Bucket = bucket
			row.CounterWrites++
			rows[bucket] = row
		}
	}
	out := make([]writerdiag.BucketWrite, 0, len(rows))
	for _, row := range rows {
		out = append(out, row)
	}
	return out
}

func (t *Tx) NativeGroupWork() catalog.GroupWork {
	if reporter, ok := t.btx.(catalog.GroupWorkReporter); ok {
		return reporter.GroupWork()
	}
	return catalog.GroupWork{}
}
func (t *Tx) BackendReadsInAttempt() int { return t.breads }

// ForEachLegacy is for the established individual lifecycle only. Ordinary
// grouped members are visited through their summaries, while extracted copies
// and all pre-activation records retain their existing individual policy.
func (t *Tx) ForEachLegacy(bucket, prefix, after string, fn func(string, []byte) error) error {
	old := t.legacyOnly
	t.legacyOnly = true
	defer func() { t.legacyOnly = old }()
	return t.ForEach(bucket, prefix, after, fn)
}
