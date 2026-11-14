package store

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"github.com/drost-ai/sentry/internal/catalog/writerdiag"
	"sort"
	"strings"
	"time"

	"github.com/drost-ai/sentry/internal/catalog"
	"github.com/drost-ai/sentry/internal/contract"
)

var groupedDomains = map[string]bool{
	"records": true, "record_envelopes": true, "sensor_observations": true, "sensor_by_time": true, "sensor_index": true,
	custodyMemberPages: true, custodySealState: true, custodyCoverageState: true,
	"custody": true, "custody_pending": true, "custody_exceptions": true, "journal": true, "journal_by_recorded_time": true,
}

// httpGroupedDomains are the ordinary HTTP namespaces that an HTTP evidence
// group may hold (docs/e11-http-evidence-groups.md). They are grouped
// domains only in a catalog marked as one that may hold HTTP groups, so a
// catalog that never enabled the prototype keeps its read paths and their
// cost exactly.
var httpGroupedDomains = map[string]bool{bucketObservations: true, bucketObsTime: true, bucketRequestFeatures: true, bucketTransactions: true,
	bucketBlobs: true, bucketBodies: true, bucketBlobDigests: true, bucketGroupHandles: true, bucketHTTPTombstones: true}

// bucketHTTPTombstones holds one row per member of an HTTP group, keyed by
// evidence ID, in the group's tombstone slot. An ordinary expired record
// keeps a tombstone in its record row and answers "evidence expired" for
// the tombstone lookup horizon. A group-retired exchange has no record row
// left, so this row is what lets it give the same answer, until the group's
// history horizon ends and the slot is dropped whole.
const bucketHTTPTombstones = "http_tombstones"

type httpTombstoneRow struct {
	Kind       string    `json:"k"`
	ObservedAt time.Time `json:"o"`
}

// bucketGroupHandles holds the match handles a grouped exchange registered,
// in that exchange's group, keyed by handle and group. The catalog treats
// one key present in two groups as an integrity error, so the same handle
// seen in several groups has a distinct key in each. These rows carry no
// reference count: they go with their group. The ordinary dictionary
// (internal/features, "match_handles") is unchanged and is where a durable
// owner adopts a handle.
const bucketGroupHandles = "match_handles_grouped"

func groupHandleKey(handle, group string) string { return handle + "\x00" + group }

// AdmittingHTTPGroup reports whether the record being admitted right now is
// going into an HTTP evidence group.
func (t *Tx) AdmittingHTTPGroup() bool {
	return t.groupAdmission != "" && t.groupAdmissionKind == GroupKindHTTP
}

// GroupHandleWritten reports whether this transaction already wrote handle
// for the group being admitted to.
func (t *Tx) GroupHandleWritten(handle string) bool {
	if !t.AdmittingHTTPGroup() {
		return false
	}
	e := t.ov.writes[bucketGroupHandles][groupHandleKey(handle, t.groupAdmission+"_d")]
	return e != nil && !e.deleted
}

// PutGroupHandle stores a handle's sealed entry in the group being admitted
// to. It is a blind write: an earlier exchange of the same group may have
// stored the same handle, and replacing it is equivalent.
func (t *Tx) PutGroupHandle(handle string, value []byte) error {
	if !t.AdmittingHTTPGroup() || t.groupRoutes[bucketGroupHandles] != t.groupAdmission+"_d" {
		return ErrIntegrity
	}
	return t.PutRaw(bucketGroupHandles, groupHandleKey(handle, t.groupAdmission+"_d"), value)
}

// GroupHandle returns a handle's entry from a live HTTP group, if any holds
// it: the first match of an exact prefix scan over the HTTP groups only.
// Every group's copy describes the same sealed literal.
func (t *Tx) GroupHandle(handle string) ([]byte, error) {
	if !t.s.hasGroups || !t.s.groupedDomain(bucketGroupHandles) || handle == "" || strings.ContainsRune(handle, 0) {
		return nil, t.err
	}
	var found []byte
	err := t.ForEach(bucketGroupHandles, handle+"\x00", "", func(_ string, raw []byte) error {
		found = bytes.Clone(raw)
		return ErrStop
	})
	return found, err
}

// bucketBlobDigests holds, for a grouped exchange, what the ordinary layout
// keeps in the catalog's meta namespace under "blobsha/<blob id>": the keyed
// digest of a committed blob. The meta namespace cannot be grouped.
const bucketBlobDigests = "blob_digests"

// httpRawSide are the HTTP namespaces kept in a group's raw slot, retired
// with the raw period: the body bytes.
var httpRawSide = map[string]bool{bucketBodies: true}

// bucketRequestFeatures is the features package's projection, keyed by
// evidence ID (internal/features).
const bucketRequestFeatures = "request_features"

// httpRecordKeyed are the HTTP namespaces keyed by evidence ID. Such a row
// sits wherever its record sits, so its placement is resolved by the exact,
// filtered lookup of that record and never by searching every group.
var httpRecordKeyed = map[string]bool{bucketObservations: true, bucketRequestFeatures: true}

// placeByRecord resolves the placement of record-keyed HTTP rows from the
// transaction's own lookup of their records.
func (t *Tx) placeByRecord(bucket string, keys ...string) {
	if !httpRecordKeyed[bucket] || !t.s.groupedDomain(bucket) {
		return
	}
	var unknown []string
	for _, k := range keys {
		if _, known := t.groupLocations[bucket][k]; !known {
			unknown = append(unknown, k)
		}
	}
	if len(unknown) == 0 {
		return
	}
	if len(unknown) > 1 {
		t.Prefetch(bucketRecords, unknown)
	}
	for _, k := range unknown {
		t.groupLocation(bucketRecords, k)
		if _, known := t.groupLocations[bucket][k]; !known {
			// No record, or one the related placement does not cover: the
			// row can only be ordinary.
			t.rememberGroup(bucket, k, "")
		}
	}
}

const metaHTTPGroups = "http_evidence_groups"

// ErrHTTPGroupsUnsupported refuses offline migration of a catalog marked
// as one that may hold HTTP evidence groups. Online backup and restore carry
// such a catalog completely and verify the bodies held in its groups
// (TestHTTPEvidenceThroughBackupAndRestore,
// TestBackupVerifiesBodiesHeldInHTTPGroups). Offline migration to another
// catalog backend has not been taken through HTTP groups and stays refused
// until it has. The refusal follows the durable marker, not the admission
// switch.
var ErrHTTPGroupsUnsupported = errors.New("this catalog may hold HTTP evidence groups (experimental_grouped_http was enabled on it); offline migration does not support them yet and is refused")

// HTTPGroupsMarked reports whether a catalog is durably marked as one that
// may hold HTTP evidence groups. It reads the marker directly, so tools that
// work on a catalog without opening a Store can refuse it too.
func HTTPGroupsMarked(tx catalog.Tx) (bool, error) {
	v, err := tx.Get(bucketMeta, []byte(metaHTTPGroups))
	return len(v) > 0, err
}

// groupedDomain reports whether rows of bucket may be in a native group of
// this catalog.
func (s *Store) groupedDomain(bucket string) bool {
	return groupedDomains[bucket] || s.httpGroups && httpGroupedDomains[bucket]
}

// EnableGroupedCatalog provisions bounded native storage before serving
// traffic. Existing persisted groups remain readable without new admission.
func (s *Store) EnableGroupedCatalog(slots int) error {
	err := s.Update(func(tx *Tx) error {
		g, ok := tx.btx.(catalog.GroupTx)
		if !ok {
			return errors.New("catalog has no native groups")
		}
		if err := g.PrepareGroupSlots(slots); err != nil {
			return err
		}
		return tx.PutRaw(bucketMeta, "grouped_catalog_format", []byte("v1"))
	})
	if err == nil {
		s.hasGroups = true
	}
	return err
}
func (t *Tx) nativeGroups() (catalog.GroupTx, error) {
	g, ok := t.btx.(catalog.GroupTx)
	if !ok {
		return nil, errors.New("catalog has no native groups")
	}
	return g, nil
}

// RouteGroup is an admission scope, restored on every return path. Writes are
// still in the ordinary overlay, so savepoint rollback also discards placement.
func (t *Tx) RouteGroup(id string, buckets ...string) (func(), error) {
	if !catalog.ValidGroup(id) {
		return nil, ErrIntegrity
	}
	if !t.s.hasGroups {
		return nil, errors.New("grouped catalog not enabled")
	}
	old := t.groupRoutes
	t.groupRoutes = map[string]string{}
	for b, g := range old {
		t.groupRoutes[b] = g
	}
	for _, b := range buckets {
		if !t.s.groupedDomain(b) {
			t.groupRoutes = old
			return nil, errors.New("namespace is not grouped")
		}
		t.groupRoutes[b] = id
	}
	return func() { t.groupRoutes = old }, nil
}
func (t *Tx) CreateCatalogGroup(id string) error {
	if !catalog.ValidGroup(id) {
		return ErrIntegrity
	}
	if t.groupCreates == nil {
		t.groupCreates = map[string]bool{}
	}
	t.groupCreates[id] = true
	return nil
}
func (t *Tx) rememberGroup(bucket, key, id string) {
	if t.groupLocations == nil {
		t.groupLocations = map[string]map[string]string{}
	}
	if t.groupLocations[bucket] == nil {
		t.groupLocations[bucket] = map[string]string{}
	}
	t.groupLocations[bucket][key] = id
	// Only an actual native record lookup establishes these related placements.
	// No persisted ID directory, decoded envelope or caller-supplied hint is
	// trusted. Legacy exception rows still take precedence at every read.
	if bucket == bucketRecords && strings.HasPrefix(id, "eg_") && strings.HasSuffix(id, "_d") {
		for _, related := range []string{bucketSensorObs, bucketObservations, bucketRequestFeatures, "custody", bucketEnvelopes} {
			if !t.s.groupedDomain(related) {
				continue
			}
			if t.groupLocations[related] == nil {
				t.groupLocations[related] = map[string]string{}
			}
			location := id
			if related == bucketEnvelopes {
				location = strings.TrimSuffix(id, "_d") + "_r"
			}
			t.groupLocations[related][key] = location
		}
	}
}

// placedRaw reads a row that admission routed to the same native group as
// its record (the time and dimension index keys carry no evidence-ID key, so
// the record lookup alone cannot place them). The placement comes only from
// this transaction's actual native lookup of that record, never from a caller
// hint, and the scoped read still gives ordinary rows precedence. A scoped
// miss repeats the unscoped read, so the result never differs from GetRaw;
// without it each key was searched across every live group.
func (t *Tx) placedRaw(recordID, bucket, key string) []byte {
	hinted := false
	if _, known := t.groupLocations[bucket][key]; !known {
		_, written := t.ov.writes[bucket][key]
		_, cached := t.reads[bucket][key]
		if loc := t.groupLocations[bucketRecords][recordID]; !written && !cached && strings.HasPrefix(loc, "eg_") && strings.HasSuffix(loc, "_d") {
			t.rememberGroup(bucket, key, loc)
			hinted = true
		}
	}
	v := t.GetRaw(bucket, key)
	if v == nil && hinted && t.err == nil {
		delete(t.groupLocations[bucket], key)
		if _, cached := t.reads[bucket][key]; cached {
			delete(t.reads[bucket], key)
			t.nreads--
		}
		v = t.GetRaw(bucket, key)
	}
	return v
}

// A positive legacy record lookup establishes the placement of its related
// rows. Existing records are not promoted piecemeal into native groups; exact
// extracted exceptions copy these rows in the same transaction. Only a real
// matching record identity from the backend snapshot is used, never an input
// hint, an opaque-ID guess or an uncommitted partial copy.
func (t *Tx) rememberLegacyRecord(key string, raw []byte) {
	var row struct {
		EvidenceID string                    `json:"evidence_id"`
		Identity   contract.EvidenceIdentity `json:"identity"`
		Group      string                    `json:"group,omitempty"`
	}
	if json.Unmarshal(raw, &row) != nil || row.EvidenceID != key || row.Identity.EvidenceID() != key || row.Group != "" {
		return
	}
	for _, bucket := range []string{bucketSensorObs, bucketObservations, bucketRequestFeatures, "custody", bucketEnvelopes} {
		if t.s.groupedDomain(bucket) {
			t.rememberGroup(bucket, key, "")
		}
	}
}
func (t *Tx) groupLocation(bucket, key string) string {
	if e, ok := t.ov.writes[bucket][key]; ok {
		return e.group
	}
	if id, ok := t.groupLocations[bucket][key]; ok {
		return id
	}
	if t.s.hasGroups && t.s.groupedDomain(bucket) {
		t.GetRaw(bucket, key)
	}
	return t.groupLocations[bucket][key]
}

// RecordUsesNativeGroup reports actual record placement already resolved by
// PrefetchRecordFacts. It does not infer placement from an evidence hash.
func (t *Tx) RecordUsesNativeGroup(id string) (bool, error) {
	location := t.groupLocation(bucketRecords, id)
	return strings.HasPrefix(location, "eg_") && strings.HasSuffix(location, "_d"), t.err
}

// RowNativeGroup reports the native group that actually holds the row
// (bucket, key) in this transaction's snapshot, or "" when the row is
// ordinary or absent. It resolves placement by reading, never by inference.
func (t *Tx) RowNativeGroup(bucket, key string) (string, error) {
	if !t.s.hasGroups || !t.s.groupedDomain(bucket) {
		return "", t.err
	}
	return t.groupLocation(bucket, key), t.err
}

// BlobRowGroups reports, for each body part of a record, the native group
// that actually holds its metadata row, its catalog bytes and its digest
// ("" for an ordinary or absent row), in that order.
func (t *Tx) BlobRowGroups(evidenceID string) (map[string][3]string, error) {
	var row recordEntry
	found, err := t.readRecordEntry(evidenceID, &row)
	if err != nil || !found {
		return nil, err
	}
	out := map[string][3]string{}
	for _, cb := range row.Blobs {
		var where [3]string
		for i, bucket := range []string{bucketBlobs, bucketBodies, bucketBlobDigests} {
			if t.GetRaw(bucket, cb.BlobID) != nil {
				where[i], err = t.RowNativeGroup(bucket, cb.BlobID)
				if err != nil {
					return nil, err
				}
			}
		}
		out[cb.Part] = where
	}
	return out, t.err
}

// KnownLegacyArchiveMembers accepts only the archive's authenticated legacy
// classification or its retired group's extracted exceptions. These records
// can never be promoted independently to native storage. Unknown API evidence
// identifiers must not use this internal optimization.
func (t *Tx) KnownLegacyArchiveMembers(ids []string) error {
	for _, id := range ids {
		if !contract.ValidEvidenceID(id) {
			return ErrIntegrity
		}
		for _, bucket := range []string{bucketRecords, bucketSensorObs, "custody", bucketEnvelopes} {
			t.rememberGroup(bucket, id, "")
		}
	}
	return nil
}
func (t *Tx) groupFallback(bucket, key string, v []byte) ([]byte, error) {
	if v != nil || !t.s.hasGroups || !t.s.groupedDomain(bucket) {
		if v != nil && t.s.hasGroups && bucket == bucketRecords {
			t.rememberLegacyRecord(key, v)
		}
		return v, nil
	}
	g, err := t.nativeGroups()
	if err != nil {
		return nil, err
	}
	t.placeByRecord(bucket, key)
	if t.err != nil {
		return nil, t.err
	}
	if id, known := t.groupLocations[bucket][key]; known {
		if id == "" {
			return nil, nil
		}
		t.s.backendReads.Add(1)
		t.breads++
		v, err := g.GetGroup(id, bucket, []byte(key))
		if bucket == bucketEnvelopes && (errors.Is(err, catalog.ErrGroupRetired) || errors.Is(err, catalog.ErrGroupMissing)) {
			return nil, nil
		}
		return v, err
	}
	values, err := t.getGroupedValues(bucket, [][]byte{[]byte(key)})
	found, ok := values[key]
	if err != nil {
		return nil, err
	}
	if ok {
		t.rememberGroup(bucket, key, found.Group)
		return found.Value, nil
	}
	t.rememberGroup(bucket, key, "")
	return nil, nil
}
func (t *Tx) groupPrefetch(bucket string, want [][]byte, got map[string][]byte) error {
	if !t.s.hasGroups || !t.s.groupedDomain(bucket) {
		return nil
	}
	if bucket == bucketRecords {
		for _, k := range want {
			if raw := got[string(k)]; raw != nil {
				t.rememberLegacyRecord(string(k), raw)
			}
		}
	}
	var missing [][]byte
	for _, k := range want {
		if got[string(k)] == nil {
			missing = append(missing, k)
		}
	}
	if len(missing) == 0 {
		return nil
	}
	g, err := t.nativeGroups()
	if err != nil {
		return err
	}
	if httpRecordKeyed[bucket] {
		keys := make([]string, len(missing))
		for i, k := range missing {
			keys[i] = string(k)
		}
		t.placeByRecord(bucket, keys...)
		if t.err != nil {
			return t.err
		}
	}
	// Once the record's physical location is known, related projections and
	// custody/envelope values need only that group. Unknown identities still
	// use the full duplicate-detecting lookup across all relevant live groups.
	if scoped, ok := g.(catalog.GroupBatchReader); ok {
		byGroup := map[string][][]byte{}
		var unknown [][]byte
		for _, k := range missing {
			if id, known := t.groupLocations[bucket][string(k)]; known {
				if id == "" {
					continue
				}
				byGroup[id] = append(byGroup[id], k)
			} else {
				unknown = append(unknown, k)
			}
		}
		ids := make([]string, 0, len(byGroup))
		for id := range byGroup {
			ids = append(ids, id)
		}
		sort.Strings(ids)
		if reader, ok := g.(catalog.MultiGroupOverlayReader); ok && t.s.multiGroupPrefetch.Load() && len(byGroup) > 1 {
			t.s.backendReads.Add(1)
			t.breads++
			batch, err := reader.GetGroupsOverlayMany(bucket, byGroup)
			if err != nil {
				return err
			}
			for group, unavailable := range batch.Unavailable {
				if bucket == bucketEnvelopes {
					continue
				}
				for _, key := range byGroup[group] {
					if _, found := batch.Values[string(key)]; !found {
						return unavailable
					}
				}
			}
			for key, row := range batch.Values {
				got[key] = row.Value
				t.rememberGroup(bucket, key, row.Group)
			}
			missing = unknown
			if len(missing) == 0 {
				return nil
			}
			rows, err := t.getGroupedValues(bucket, missing)
			if err != nil {
				return err
			}
			for _, key := range missing {
				if row, found := rows[string(key)]; found {
					got[string(key)] = row.Value
					t.rememberGroup(bucket, string(key), row.Group)
				} else {
					t.rememberGroup(bucket, string(key), "")
				}
			}
			return nil
		}
		for _, id := range ids {
			t.s.backendReads.Add(1)
			t.breads++
			values, err := scoped.GetGroupMany(id, bucket, byGroup[id])
			if bucket == bucketEnvelopes && (errors.Is(err, catalog.ErrGroupRetired) || errors.Is(err, catalog.ErrGroupMissing)) {
				continue
			}
			if err != nil {
				return err
			}
			for k, v := range values {
				got[k] = v
			}
		}
		missing = unknown
		if len(missing) == 0 {
			return nil
		}
	}
	rows, err := t.getGroupedValues(bucket, missing)
	if err != nil {
		return err
	}
	for _, k := range missing {
		v, found := rows[string(k)]
		if found {
			got[string(k)] = v.Value
			t.rememberGroup(bucket, string(k), v.Group)
		} else {
			t.rememberGroup(bucket, string(k), "")
		}
	}
	return nil
}

// prefetchGroupOverlay combines known native placement with its ordinary
// override in the backend snapshot. It removes a network round trip, never the
// override lookup itself. Unknown identities and backends without this optional
// operation retain the existing global duplicate-detecting path.
func (t *Tx) prefetchGroupOverlay(bucket string, want [][]byte) (map[string][]byte, [][]byte, error) {
	reader, ok := t.btx.(catalog.GroupOverlayReader)
	if !ok || !t.s.hasGroups || !t.s.groupedDomain(bucket) {
		return nil, want, nil
	}
	byGroup := map[string][][]byte{}
	var remaining [][]byte
	for _, k := range want {
		if id, known := t.groupLocations[bucket][string(k)]; known && id != "" {
			byGroup[id] = append(byGroup[id], k)
		} else {
			remaining = append(remaining, k)
		}
	}
	if len(byGroup) == 0 {
		return nil, want, nil
	}
	if reader, ok := t.btx.(catalog.MultiGroupOverlayReader); ok && t.s.multiGroupPrefetch.Load() && len(byGroup) > 1 {
		t.s.backendReads.Add(1)
		t.breads++
		batch, err := reader.GetGroupsOverlayMany(bucket, byGroup)
		if err != nil {
			return nil, nil, err
		}
		for group, unavailable := range batch.Unavailable {
			if bucket == bucketEnvelopes {
				continue
			}
			for _, key := range byGroup[group] {
				if _, found := batch.Values[string(key)]; !found {
					return nil, nil, unavailable
				}
			}
		}
		got := map[string][]byte{}
		for key, row := range batch.Values {
			got[key] = row.Value
			t.rememberGroup(bucket, key, row.Group)
			if bucket == bucketRecords && row.Group == "" {
				t.rememberLegacyRecord(key, row.Value)
			}
		}
		return got, remaining, nil
	}
	got := map[string][]byte{}
	ids := make([]string, 0, len(byGroup))
	for id := range byGroup {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	for _, id := range ids {
		t.s.backendReads.Add(1)
		t.breads++
		rows, err := reader.GetGroupOverlayMany(id, bucket, byGroup[id])
		if bucket == bucketEnvelopes && (errors.Is(err, catalog.ErrGroupRetired) || errors.Is(err, catalog.ErrGroupMissing)) {
			err = nil
		}
		if err != nil {
			return nil, nil, err
		}
		for key, row := range rows {
			got[key] = row.Value
			t.rememberGroup(bucket, key, row.Group)
			if bucket == bucketRecords && row.Group == "" {
				t.rememberLegacyRecord(key, row.Value)
			}
		}
	}
	return got, remaining, nil
}
func (t *Tx) RetireCatalogGroup(id string) error {
	g, err := t.nativeGroups()
	if err != nil {
		return err
	}
	if err := g.RetireGroup(id); err != nil {
		return err
	}
	t.DiscardReadCache()
	t.httpScanIDs, t.httpScanRawIDs, t.httpScanTombstoneIDs, t.httpScanIDsKnown = nil, nil, nil, false
	t.httpScanByBucket = nil
	return nil
}

// PhysicalGroupDrop drains Store readers/backups before invoking the native
// transactional physical operation. It never waits for those readers holding
// the catalog writer. authorize receives the raw transaction, without entering
// Store's gate recursively; commit callbacks are not permitted here.
func (s *Store) PhysicalGroupDrop(ctx context.Context, id string, authorize func(*Tx) error) error {
	return s.physicalGroupDrop(ctx, id, authorize, nil)
}

func (s *Store) physicalGroupDrop(ctx context.Context, id string, authorize func(*Tx) error, observed func(time.Time, time.Time, uint64)) (result error) {
	var observedStart time.Time
	if observed != nil {
		observedStart = time.Now()
	}
	var physicalDrops uint64
	if authorize == nil || !catalog.ValidGroup(id) {
		return ErrIntegrity
	}
	finish, err := s.operation()
	if err != nil {
		return err
	}
	if observed != nil {
		defer func() {
			if result == nil && physicalDrops > 0 {
				observed(observedStart, time.Now(), physicalDrops)
			}
		}()
	}
	defer finish()
	if s.faults != nil && s.faults.BeforeGroupPhysical != nil {
		if err := s.faults.BeforeGroupPhysical(id); err != nil {
			return err
		}
	}
	wait := time.Now()
	var input *nativeCollectionInput
	attempted := false
	if s.scopedPhysical {
		input, err = s.nativeCollectionInput(ctx, id)
		if err != nil {
			return err
		}
	}
	var release func()
	if s.scopedPhysical && input != nil {
		drain, cancel := context.WithTimeout(ctx, 250*time.Millisecond)
		endNative, scopeErr := s.nativeReaders.collect(drain, nativeResource{input.state.ID, input.state.Slot, input.state.Generation})
		cancel()
		if scopeErr != nil {
			if ctx.Err() == nil && errors.Is(scopeErr, context.DeadlineExceeded) {
				return nativeCollectionRetry(scopeErr, false)
			}
			return scopeErr
		}
		// Closing remains installed throughout the DB attempt. Even an unknown
		// commit result installs a sticky generation fence before reopening it.
		defer func() { endNative(attempted) }()
		release, err = s.payloads.nativeEffect(ctx)
	} else {
		// Retain the global exclusion required by bbolt and the conservative
		// PostgreSQL path, but do not stop new Store traffic indefinitely while
		// old readers or queued transactions drain. This deadline bounds only
		// admission to collection; no database effect has started yet.
		drain, cancel := context.WithTimeout(ctx, 250*time.Millisecond)
		release, err = s.payloads.collect(drain)
		cancel()
		if err != nil && ctx.Err() == nil && errors.Is(err, context.DeadlineExceeded) {
			return ErrPayloadScopeBusy
		}
	}
	if err != nil {
		return err
	}
	defer release()
	writerdiag.Record(writerdiag.ClassGroupPhysical, "group_quiescence_wait", time.Since(wait))
	var last *Tx
	var started time.Time
	parent := ctx
	var effectCtx context.Context
	if s.scopedPhysical && input != nil {
		var cancel context.CancelFunc
		effectCtx, cancel = context.WithTimeout(ctx, 2*time.Second)
		defer cancel()
		ctx = catalog.WithGroupPhysicalLockBudget(effectCtx, 50*time.Millisecond)
	}
	ctx = catalog.WithWriteLane(ctx, catalog.LaneRetention)
	ctx = writerdiag.WithClass(ctx, writerdiag.ClassGroupPhysical)
	err = s.db.Update(ctx, func(raw catalog.Tx) error {
		started = time.Now()
		tx := newTx(s, raw)
		last = tx
		if err := authorize(tx); err != nil {
			return err
		}
		if len(tx.onCommit) > 0 || tx.appended {
			return errors.New("physical maintenance may not register commit callbacks")
		}
		if s.scopedPhysical {
			if err := checkNativeCollectionInput(tx, id, input); err != nil {
				return err
			}
		}
		g, err := tx.nativeGroups()
		if err != nil {
			return err
		}
		if s.scopedPhysical && input != nil {
			attempted = true
		}
		if err := g.PhysicalDropGroup(id); err != nil {
			return err
		}
		return tx.flush()
	})
	if err != nil && input != nil && parent.Err() == nil && (errors.Is(err, catalog.ErrGroupPhysicalBusy) || effectCtx.Err() != nil) {
		err = nativeCollectionRetry(err, attempted)
	}
	if err == nil && last != nil {
		physicalDrops = last.NativeGroupWork().PhysicalDrops
		held := time.Since(started)
		s.commits.Add(1)
		s.backendWrites.Add(uint64(last.Writes()))
		s.writerNanos.Add(int64(held))
		s.groupPhysicalNanos.Add(int64(held))
		s.recordGroupWork(writerdiag.ClassGroupPhysical, last.NativeGroupWork())
		if audit := writerdiag.ActiveBucketAudit(); audit != nil {
			audit.RecordCommitted(writerdiag.ClassGroupPhysical, last.committedBucketWrites())
		}
	}
	return err
}
func (t *Tx) flushGroups() error {
	groups := map[string]catalog.Batch{}
	for bucket, rows := range t.ov.writes {
		for key, e := range rows {
			if e.group == "" {
				continue
			}
			b := groups[e.group]
			if e.deleted {
				b.DeleteBuckets = append(b.DeleteBuckets, bucket)
				b.DeleteKeys = append(b.DeleteKeys, []byte(key))
			} else {
				b.PutBuckets = append(b.PutBuckets, bucket)
				b.PutKeys = append(b.PutKeys, []byte(key))
				b.PutValues = append(b.PutValues, e.value)
			}
			groups[e.group] = b
		}
	}
	if len(groups) == 0 {
		return nil
	}
	g, err := t.nativeGroups()
	if err != nil {
		return err
	}
	ids := make([]string, 0, len(groups))
	for id := range groups {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	for _, id := range ids {
		if t.groupCreates[id] {
			if err := g.CreateGroup(id); err != nil {
				return err
			}
		}
		if err := g.WriteGroupBatch(id, groups[id]); err != nil {
			return err
		}
	}
	return nil
}

// httpGroupScanIDs lists the committed derived slots of the HTTP groups
// whose derived data is live, from the group descriptors (bounded by the
// configured slots plus summaries in their history horizon). A group this
// transaction is creating has no committed slot yet; its rows are in the
// transaction's own writes, which the caller merges separately.
func (t *Tx) httpGroupScanIDs(bucket string) ([]string, error) {
	// A catalog that can say which live groups hold a namespace answers
	// from its registry: only HTTP groups hold an HTTP namespace, and a
	// slot is retired in the registry in the same transaction that records
	// its retirement in the group's descriptor. This avoids reading and
	// decoding every group descriptor in every transaction that touches
	// HTTP rows, which at a few hundred live groups cost more writer time
	// than grouping saved.
	if lister, ok := t.btx.(catalog.GroupBucketLister); ok {
		if ids, known := t.httpScanByBucket[bucket]; known {
			return ids, nil
		}
		all, err := lister.LiveGroupsWithBucket(bucket)
		if err != nil {
			return nil, err
		}
		ids := make([]string, 0, len(all))
		for _, id := range all {
			if !t.groupCreates[id] {
				ids = append(ids, id)
			}
		}
		if t.httpScanByBucket == nil {
			t.httpScanByBucket = map[string][]string{}
		}
		t.httpScanByBucket[bucket] = ids
		return ids, nil
	}
	if !t.httpScanIDsKnown {
		if err := t.loadHTTPGroupScanIDs(); err != nil {
			return nil, err
		}
	}
	if httpRawSide[bucket] {
		return t.httpScanRawIDs, nil
	}
	if bucket == bucketHTTPTombstones {
		return t.httpScanTombstoneIDs, nil
	}
	return t.httpScanIDs, nil
}
func (t *Tx) loadHTTPGroupScanIDs() error {
	var ids, raw, tombstones []string
	after := ""
	for {
		page, err := t.EvidenceGroups(after, 256)
		if err != nil {
			return err
		}
		for _, g := range page {
			if g.Kind != GroupKindHTTP {
				continue
			}
			if g.DerivedRetiredAt == nil && !g.DerivedCollected && !t.groupCreates[g.DerivedID()] {
				ids = append(ids, g.DerivedID())
			}
			if g.RawRetiredAt == nil && !g.RawCollected && !t.groupCreates[g.RawID()] {
				raw = append(raw, g.RawID())
			}
			if g.TombstonesRetiredAt == nil && !g.TombstonesCollected && !t.groupCreates[g.TombstoneID()] {
				tombstones = append(tombstones, g.TombstoneID())
			}
		}
		if len(page) < 256 {
			break
		}
		after = page[len(page)-1].ID
	}
	t.httpScanIDs, t.httpScanRawIDs, t.httpScanTombstoneIDs, t.httpScanIDsKnown = ids, raw, tombstones, true
	return nil
}

// putHTTPTombstone writes the tombstone row of the exchange being admitted.
func (t *Tx) putHTTPTombstone(evidenceID, kind string, observedAt time.Time) error {
	raw, err := json.Marshal(httpTombstoneRow{Kind: kind, ObservedAt: observedAt})
	if err != nil {
		return err
	}
	return t.PutRaw(bucketHTTPTombstones, evidenceID, raw)
}

// httpGroupTombstone answers for an exchange whose record row went with its
// group: if the exchange was a member of an HTTP group whose derived data is
// retired and whose history horizon has not ended, it returns the tombstone
// ordinary expiry would have left. One exact lookup over the tombstone slots.
func (t *Tx) httpGroupTombstone(evidenceID string) (*Tombstone, error) {
	if !t.s.hasGroups || !t.s.groupedDomain(bucketHTTPTombstones) {
		return nil, t.err
	}
	raw := t.GetRaw(bucketHTTPTombstones, evidenceID)
	if raw == nil {
		return nil, t.err
	}
	slot := t.groupLocations[bucketHTTPTombstones][evidenceID]
	if !strings.HasPrefix(slot, "eg_") || !strings.HasSuffix(slot, "_t") {
		return nil, ErrIntegrity
	}
	g, err := t.EvidenceGroup(strings.TrimSuffix(slot, "_t"))
	if err != nil {
		return nil, err
	}
	if g == nil || g.Kind != GroupKindHTTP {
		return nil, ErrIntegrity
	}
	if g.DerivedRetiredAt == nil {
		// The group still has its record rows: a missing record there was
		// never a matter for this tombstone.
		return nil, nil
	}
	var row httpTombstoneRow
	if err := json.Unmarshal(raw, &row); err != nil {
		return nil, err
	}
	return &Tombstone{EvidenceID: evidenceID, Target: g.Target, Kind: row.Kind, ObservedAt: row.ObservedAt, RawExpiredAt: g.RawRetiredAt, DerivedExpiredAt: g.DerivedRetiredAt, Reason: HTTPRawExpiryReason}, nil
}

// blobsStagedHere reports whether every blob of a record was staged by this
// transaction as catalog bytes (no committed row exists for it yet).
func (t *Tx) blobsStagedHere(blobs []committedBlob) bool {
	for _, cb := range blobs {
		meta, body := t.ov.writes[bucketBlobs][cb.BlobID], t.ov.writes[bucketBodies][cb.BlobID]
		if meta == nil || meta.deleted || meta.group != "" || body == nil || body.deleted || body.group != "" {
			return false
		}
	}
	return true
}

// moveStagedBlobsToGroup re-homes blob rows this transaction staged, before
// anything is flushed: metadata to the group's derived slot, bytes to its raw
// slot. The writes go through the overlay, so a savepoint rollback restores
// the ordinary placement together with everything else.
func (t *Tx) moveStagedBlobsToGroup(g *EvidenceGroup, blobs []committedBlob) error {
	for _, cb := range blobs {
		meta, body := t.ov.writes[bucketBlobs][cb.BlobID], t.ov.writes[bucketBodies][cb.BlobID]
		if meta == nil || body == nil {
			return ErrIntegrity
		}
		if err := t.write(bucketBlobs, cb.BlobID, &entry{value: meta.value, group: g.DerivedID()}); err != nil {
			return err
		}
		if err := t.write(bucketBodies, cb.BlobID, &entry{value: body.value, group: g.RawID()}); err != nil {
			return err
		}
	}
	return nil
}

// putBlobDigest records a committed blob's keyed digest: in the group for a
// grouped exchange (the admission routes are in force), else in meta.
func (t *Tx) putBlobDigest(grouped bool, blobID string, mac []byte) error {
	if grouped {
		return t.PutRaw(bucketBlobDigests, blobID, mac)
	}
	return t.PutRaw(bucketMeta, "blobsha/"+blobID, mac)
}

// blobDigest reads a committed blob's keyed digest from either layout.
func (t *Tx) blobDigest(blobID string) []byte {
	if v := t.GetRaw(bucketMeta, "blobsha/"+blobID); v != nil || !t.s.hasGroups || !t.s.groupedDomain(bucketBlobDigests) {
		return v
	}
	return t.GetRaw(bucketBlobDigests, blobID)
}

// scanCommitted merges bounded pages from legacy and native group storage.
// Legacy exception copies take precedence for an identical key. The safe page
// frontier prevents one source's next page from being skipped by the other.
func (t *Tx) scanCommitted(bucket string, o catalog.ScanOptions, fn func([]byte, []byte) error) error {
	if t.legacyOnly || !t.s.hasGroups || !t.s.groupedDomain(bucket) {
		return t.btx.Scan(bucket, o, fn)
	}
	// Align the merge frontier with the native/legacy scan pages. Stopping a
	// native scan halfway through its page could skip a duplicate at that
	// frontier, and ignored one-row hints caused 128 unnecessary seek reads.
	pageRows := 256
	if o.PageRows > 0 && o.PageRows < pageRows {
		pageRows = o.PageRows
	}
	o.PageRows = pageRows

	g, err := t.nativeGroups()
	if err != nil {
		return err
	}
	plan, bounded, err := t.pendingScanPlan(bucket)
	if err != nil {
		return err
	}
	journalPlan, journalBounded, err := t.journalScanPlan(bucket)
	if err != nil {
		return err
	}
	type row struct {
		k, v  []byte
		group string
	}
	before := func(a, b []byte) bool {
		if o.Reverse {
			return bytes.Compare(a, b) > 0
		}
		return bytes.Compare(a, b) < 0
	}
	for {
		var legacy, native []row
		lf, nf := false, false
		pageBytes := map[*[]row]int{}
		collect := func(rows *[]row, full *bool, group string, k, v []byte) error {
			*rows = append(*rows, row{bytes.Clone(k), bytes.Clone(v), group})
			pageBytes[rows] += len(k) + len(v)
			if len(*rows) >= pageRows || pageBytes[rows] >= 8<<20 {
				*full = true
				return catalog.ErrStop
			}
			return nil
		}
		if err := t.btx.Scan(bucket, o, func(k, v []byte) error { return collect(&legacy, &lf, "", k, v) }); err != nil {
			return err
		}
		scan := func(id string, k, v []byte) error { return collect(&native, &nf, id, k, v) }
		var nativeErr error
		if journalBounded {
			nativeErr = t.btx.(catalog.GroupSubsetScanner).ScanGroupedSubset(bucket, o, t.journalScanIDs(journalPlan, o), scan)
		} else if bounded {
			ids := pendingScanIDs(plan, o)
			counters := t.pendingScanCounters()
			if counters != nil {
				counters.selection(len(ids))
			}
			started := time.Now()
			nativeErr = t.btx.(catalog.GroupSubsetScanner).ScanGroupedSubset(bucket, o, ids, scan)
			if counters != nil {
				counters.nativeNS.Add(uint64(time.Since(started)))
				counters.rows.Add(uint64(len(native)))
				if nativeErr == nil && len(native) == 0 {
					counters.empty.Add(1)
				}
			}
		} else if httpGroupedDomains[bucket] {
			// Only HTTP groups can hold these rows. Scanning every live
			// group would visit the sensor groups for nothing.
			ids, err := t.httpGroupScanIDs(bucket)
			if err != nil {
				return err
			}
			if len(ids) > 0 {
				nativeErr = t.btx.(catalog.GroupSubsetScanner).ScanGroupedSubset(bucket, o, ids, scan)
			}
		} else {
			nativeErr = g.ScanGrouped(bucket, o, scan)
		}
		if nativeErr != nil {
			return nativeErr
		}
		if len(legacy) == 0 && len(native) == 0 {
			return nil
		}
		var frontier []byte
		if lf {
			frontier = legacy[len(legacy)-1].k
		}
		if nf && (frontier == nil || before(native[len(native)-1].k, frontier)) {
			frontier = native[len(native)-1].k
		}
		i, j := 0, 0
		var last []byte
		for i < len(legacy) || j < len(native) {
			var r row
			if j == len(native) || i < len(legacy) && before(legacy[i].k, native[j].k) {
				r = legacy[i]
				i++
			} else if i == len(legacy) || before(native[j].k, legacy[i].k) {
				r = native[j]
				j++
			} else {
				r = legacy[i]
				i++
				j++
			}
			if frontier != nil && before(frontier, r.k) {
				break
			}
			t.rememberGroup(bucket, string(r.k), r.group)
			last = r.k
			if err := fn(r.k, r.v); err != nil {
				if errors.Is(err, catalog.ErrStop) {
					return nil
				}
				return err
			}
		}
		if !lf && !nf {
			return nil
		}
		if last == nil {
			return errors.New("group scan made no progress")
		}
		o.Start = last
		o.Exclusive = true
	}
}

func (t *Tx) PutLegacyRaw(bucket, key string, data []byte) error {
	if data == nil {
		data = []byte{}
	}
	return t.write(bucket, key, &entry{value: bytes.Clone(data)})
}
func (t *Tx) PutLegacy(bucket, key string, v any) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	return t.PutLegacyRaw(bucket, key, b)
}

// Related indexes share their authoritative row's physical group. Resolving
// their location by a second opaque-key lookup is unnecessary and expensive;
// no record-level location row is created. Legacy authority stays legacy.
func (t *Tx) relatedGroup(originBucket, originKey, bucket string) (string, error) {
	if !t.s.groupedDomain(originBucket) || !t.s.groupedDomain(bucket) {
		return "", ErrIntegrity
	}
	group := t.groupRoutes[originBucket]
	if group == "" {
		group = t.groupLocation(originBucket, originKey)
	}
	return group, t.err
}
func (t *Tx) DeleteRelated(bucket, key, originBucket, originKey string) error {
	group, err := t.relatedGroup(originBucket, originKey, bucket)
	if err != nil {
		return err
	}
	return t.write(bucket, key, &entry{deleted: true, group: group})
}
func (t *Tx) PutRelatedRaw(bucket, key, originBucket, originKey string, value []byte) error {
	group, err := t.relatedGroup(originBucket, originKey, bucket)
	if err != nil {
		return err
	}
	if value == nil {
		value = []byte{}
	}
	return t.write(bucket, key, &entry{value: bytes.Clone(value), group: group})
}
