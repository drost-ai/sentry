package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/drost-ai/sentry/internal/catalog"
	"github.com/drost-ai/sentry/internal/contract"
)

// GroupRetirement reports logical work separately from physical collection.
type GroupRetirement struct {
	Raw, Derived uint64
	Deferred     string
}

func (t *Tx) copyGroupException(g *EvidenceGroup, x GroupException) error {
	var row recordEntry
	found, err := t.readRecordEntry(x.EvidenceID, &row)
	if err != nil {
		return err
	}
	if !found {
		return ErrIntegrity
	}

	if row.Group == "" {
		keepRaw := false
		for _, required := range x.Owners {
			keepRaw = keepRaw || required
		}
		if g.SealedCustody() && !keepRaw && row.ExpiredAt == nil {
			// A metadata-only exception never extends the group's raw window.
			// Native sensor records have no blobs; a grouped HTTP exchange
			// has catalog-stored bodies only, which expire in this
			// transaction and leave no file behind.
			if len(row.Blobs) != 0 && g.Kind != GroupKindHTTP {
				return ErrIntegrity
			}
			files, err := t.ExpireRaw(x.EvidenceID, "group raw period ended; metadata-only exception")
			if err != nil {
				return err
			}
			if len(files) != 0 {
				return fmt.Errorf("%w: a grouped exchange had a file-backed body", ErrIntegrity)
			}
		}
		return nil
	} // an earlier phase already extracted it
	if row.Group != g.ID {
		return ErrIntegrity
	}
	keepRaw := false
	for _, raw := range x.Owners {
		keepRaw = keepRaw || raw
	}
	var envelope []byte
	if keepRaw {
		envelope = t.GetRaw(bucketEnvelopes, x.EvidenceID)
		if envelope == nil {
			return ErrIntegrity
		}
		if _, err := t.RecordEnvelope(x.EvidenceID); err != nil {
			return fmt.Errorf("%w: protected envelope verification failed", ErrIntegrity)
		}
	}
	row.OriginGroup = row.Group
	row.Group = ""
	// As an ordinary record its blob rows are ordinary rows again.
	blobsInGroup := row.GroupBlobs
	row.GroupBlobs = false
	if !keepRaw {
		at := t.s.clock()
		row.ExpiredAt = &at
		row.ExpiryReason = "group raw period ended"
		row.SharedEnvelope = nil
		row.Envelope = nil
	}
	bytes := len(envelope)
	put := func(bucket, key string, v []byte) error {
		bytes += len(key) + len(v)
		if v == nil {
			return nil
		}
		return t.PutLegacyRaw(bucket, key, v)
	}
	if keepRaw {
		if err := put(bucketEnvelopes, x.EvidenceID, envelope); err != nil {
			return err
		}
	}
	raw, err := json.Marshal(row)
	if err != nil {
		return err
	}
	if err := put(bucketRecords, x.EvidenceID, raw); err != nil {
		return err
	}
	for _, bucket := range []string{bucketSensorObs, "custody"} {
		if err := put(bucket, x.EvidenceID, t.GetRaw(bucket, x.EvidenceID)); err != nil {
			return err
		}
	}
	timeKey := row.Target + "\x00" + TimeKey(row.ObservedAt) + "\x00" + x.EvidenceID
	if err := put(bucketSensorTime, timeKey, t.placedRaw(x.EvidenceID, bucketSensorTime, timeKey)); err != nil {
		return err
	}
	for _, key := range row.GroupIndexKeys {
		if err := put(bucketSensorIndex, key, t.placedRaw(x.EvidenceID, bucketSensorIndex, key)); err != nil {
			return err
		}
	}
	if g.Kind == GroupKindHTTP {
		if err := t.copyHTTPException(g, &row, blobsInGroup, keepRaw, put); err != nil {
			return err
		}
	}
	for _, hook := range t.s.groupExceptionCopied {
		if err := hook(t, x.EvidenceID); err != nil {
			return err
		}
	}
	// The copy is never refused for size. Its reservation was taken when the
	// evidence was first protected, and its custody history can have grown
	// since. A copy larger than its reservation takes the difference from
	// the budget now, even past its limit: the guarantee was admitted and is
	// not revoked, the group is not held back, and every byte stays counted
	// until the last owner releases it (ChargeProtectedGrowth).
	if err := t.growProtection(x, int64(bytes)); err != nil {
		return err
	}
	return t.err
}

// copyHTTPException copies the HTTP rows of a protected exchange out of its
// group into the ordinary layout, where the per-record lifecycle takes over:
// the projection and its time index, the request features, the transaction
// row, and for each body its metadata and keyed digest. Body bytes are copied
// only for an owner that requires raw data; otherwise the copy is in the
// state ordinary raw expiry leaves (metadata marked expired, no bytes). Match
// handles and their counted ownership are restored by the features package
// through the exception-copied hook, while the group is still readable.
func (t *Tx) copyHTTPException(g *EvidenceGroup, row *recordEntry, blobsInGroup, keepRaw bool, put func(bucket, key string, v []byte) error) error {
	id := row.EvidenceID
	obsRaw := t.GetRaw(bucketObservations, id)
	if obsRaw == nil {
		return fmt.Errorf("%w: protected HTTP exchange has no projection in its group", ErrIntegrity)
	}
	if err := put(bucketObservations, id, obsRaw); err != nil {
		return err
	}
	// The time index entry carries no value; it must exist as an ordinary key.
	timeKey := row.Target + "\x00" + TimeKey(row.ObservedAt) + "\x00" + id
	if err := put(bucketObsTime, timeKey, []byte{}); err != nil {
		return err
	}
	if err := put(bucketRequestFeatures, id, t.GetRaw(bucketRequestFeatures, id)); err != nil {
		return err
	}
	var obs struct {
		HTTP *struct {
			RequestID string `json:"request_id"`
		} `json:"http"`
	}
	if err := json.Unmarshal(obsRaw, &obs); err != nil {
		return err
	}
	if obs.HTTP != nil && obs.HTTP.RequestID != "" {
		key := txKey(row.Target, obs.HTTP.RequestID)
		if err := put(bucketTransactions, key, t.GetRaw(bucketTransactions, key)); err != nil {
			return err
		}
	}
	if !blobsInGroup {
		return t.err
	}
	for _, cb := range row.Blobs {
		var meta blobMeta
		found, err := t.Get(bucketBlobs, cb.BlobID, &meta)
		if err != nil {
			return err
		}
		if !found || !meta.Catalog {
			return fmt.Errorf("%w: protected HTTP exchange has no blob row in its group", ErrIntegrity)
		}
		var body []byte
		if keepRaw {
			if body = t.GetRaw(bucketBodies, cb.BlobID); body == nil {
				return fmt.Errorf("%w: protected HTTP body is missing from its group", ErrIntegrity)
			}
		} else {
			meta.State = "expired"
		}
		metaRaw, err := json.Marshal(meta)
		if err != nil {
			return err
		}
		if err := put(bucketBlobs, cb.BlobID, metaRaw); err != nil {
			return err
		}
		if err := put(bucketMeta, "blobsha/"+cb.BlobID, t.GetRaw(bucketBlobDigests, cb.BlobID)); err != nil {
			return err
		}
		if keepRaw {
			if err := put(bucketBodies, cb.BlobID, body); err != nil {
				return err
			}
		}
	}
	return t.err
}

// httpExceptionBytes is what copying a protected HTTP exchange out of its
// group can write, raw data included (an owner may later require raw without
// a new reservation), beyond the rows every grouped record has.
func (t *Tx) httpExceptionBytes(row *recordEntry) int64 {
	id := row.EvidenceID
	obsRaw := t.GetRaw(bucketObservations, id)
	size := int64(2*len(id)+len(obsRaw)+len(t.GetRaw(bucketRequestFeatures, id))) + int64(len(row.Target)+len(id)+40)
	var obs struct {
		HTTP *struct {
			RequestID string `json:"request_id"`
		} `json:"http"`
	}
	if json.Unmarshal(obsRaw, &obs) == nil && obs.HTTP != nil && obs.HTTP.RequestID != "" {
		key := txKey(row.Target, obs.HTTP.RequestID)
		size += int64(len(key) + len(t.GetRaw(bucketTransactions, key)))
	}
	if row.GroupBlobs {
		for _, cb := range row.Blobs {
			size += int64(3*len(cb.BlobID)+len("blobsha/")) + int64(len(t.GetRaw(bucketBlobs, cb.BlobID))+len(t.GetRaw(bucketBlobDigests, cb.BlobID))+len(t.GetRaw(bucketBodies, cb.BlobID))) + 64
		}
	}
	for _, extra := range t.s.groupExceptionBytes {
		size += extra(t, id)
	}
	return size
}

// AddHTTPGroupRetired registers a callback run in the transaction that
// retires the raw or derived data of an HTTP evidence group, with the
// number of members whose raw and derived data went with it.
func (s *Store) AddHTTPGroupRetired(fn func(tx *Tx, target string, raw, derived uint64) error) {
	s.httpGroupRetired = append(s.httpGroupRetired, fn)
}

// AddGroupExceptionBytes registers what a package's exception-copied hook
// may write for a record, so a protection reservation covers it.
func (s *Store) AddGroupExceptionBytes(fn func(*Tx, string) int64) {
	s.groupExceptionBytes = append(s.groupExceptionBytes, fn)
}

// RetireEvidenceGroup performs no ordinary member read or delete. Exceptions
// alone are extracted. The group descriptor is the conflict point shared with
// admission, custody changes and registration of each protection owner.
func (t *Tx) RetireEvidenceGroup(id string, authorize func(*Tx) error) (GroupRetirement, error) {
	return t.retireEvidenceGroup(id, 0, 0, authorize)
}

// RetireEvidenceGroupForPolicy runs after the caller reads the current enabled
// target policy in this transaction. No target policy can shorten the explicit
// grouped-mode periods. Disabling it prevents new transitions in the worker.
func (t *Tx) RetireEvidenceGroupForPolicy(id string, raw, derived int64, authorize func(*Tx) error) (GroupRetirement, error) {
	if raw < 1 || derived < raw {
		return GroupRetirement{}, ErrIntegrity
	}
	return t.retireEvidenceGroup(id, raw, derived, authorize)
}
func (t *Tx) retireEvidenceGroup(id string, rawPeriod, derivedPeriod int64, authorize func(*Tx) error) (out GroupRetirement, err error) {
	finished := false
	defer func() {
		if !finished || err != nil {
			if err != nil {
				t.fail(err)
			} else {
				t.fail(ErrIntegrity)
			}
		}
	}()
	out, err = t.doRetireEvidenceGroup(id, rawPeriod, derivedPeriod, authorize)
	finished = true
	return
}

func (t *Tx) doRetireEvidenceGroup(id string, rawPeriod, derivedPeriod int64, authorize func(*Tx) error) (GroupRetirement, error) {
	var out GroupRetirement
	if authorize == nil {
		return out, ErrIntegrity
	}
	if err := authorize(t); err != nil {
		return out, err
	}
	g, err := t.EvidenceGroup(id)
	if err != nil || g == nil {
		return out, err
	}
	// HTTP groups are retired under sealed-group custody only: member
	// authentication, per-member custody events, protected copies and
	// tombstones exist on that path and nowhere else. An HTTP group without
	// sealed custody can exist only in a catalog written by an early build
	// of the prototype; it is never retired, whatever the admission switch
	// says, because retiring it would lose its members' ordinary rows.
	if g.Kind == GroupKindHTTP && !g.SealedCustody() {
		out.Deferred = DeferredHTTPLayoutIncomplete
		return out, nil
	}
	// Structural custody uses authenticated exact coverage rather than the
	// legacy per-record pending-row counter.
	if g.SealedCustody() {
		return t.retireNativeCustodyGroup(g, rawPeriod, derivedPeriod, authorize)
	}
	if g.SealedAt == nil {
		out.Deferred = "membership_open"
		return out, nil
	}
	var cfg GroupRetention
	if found, err := t.Get(evidenceGroupConfig, "current", &cfg); err != nil {
		return out, err
	} else if !found {
		return out, ErrIntegrity
	}
	if err := cfg.Validate(); err != nil {
		return out, err
	}
	cfg.RawSeconds = max(cfg.RawSeconds, rawPeriod)
	cfg.DerivedSeconds = max(cfg.DerivedSeconds, derivedPeriod)
	now := t.s.clock()
	if g.RawRetiredAt == nil {
		switch {
		case now.Before(g.SealedAt.Add(time.Duration(cfg.RawSeconds) * time.Second)):
			out.Deferred = "raw_period"
			return out, nil
		case g.PendingCustody > 0:
			out.Deferred = "pending_custody"
			return out, nil
		case t.protectedFloor() < g.JournalThrough:
			out.Deferred = "consumer"
			return out, nil
		}
		exceptions, err := t.groupExceptionsFor(g)
		if err != nil {
			return out, err
		}
		for _, prepare := range t.s.groupRawPrepare {
			ready, err := prepare(t, g, exceptions)
			if err != nil {
				return out, err
			}
			if !ready {
				out.Deferred = "protected_archive_copy"
				return out, nil
			}
		}
		for _, x := range exceptions {
			if err := t.copyGroupException(g, x); err != nil {
				return out, err
			}
		}
		if err := t.retireGroupSegments(g, exceptions); err != nil {
			return out, err
		}
		if err := t.RetireCatalogGroup(g.RawID()); err != nil {
			return out, err
		}
		g.RawRetiredAt = &now
		if err := t.wakeGroupPayloads(g.ID); err != nil {
			return out, err
		}
		protectedRaw := uint64(0)
		for _, x := range exceptions {
			for _, raw := range x.Owners {
				if raw {
					protectedRaw++
					break
				}
			}
		}
		t.expiredRaw += int(g.Count - protectedRaw)
		out.Raw = g.Count
		for _, hook := range t.s.groupRawRetired {
			if err := hook(t, g); err != nil {
				return out, err
			}
		}
	}
	if g.DerivedRetiredAt == nil && !now.Before(g.SealedAt.Add(time.Duration(cfg.DerivedSeconds)*time.Second)) {
		if t.protectedFloor() < g.JournalThrough {
			out.Deferred = "consumer"
		} else {
			// Bounds are only an accelerator for the durable settlement floor test;
			// no exact membership is inferred from a source interval.
			for _, src := range g.Sources {
				floor, err := t.ReplayFloor(src.Identity)
				if err != nil {
					return out, err
				}
				if floor < src.Last {
					out.Deferred = "unsettled_source"
					if err := t.waitForGroupSettlement(g, src); err != nil {
						return out, err
					}
				}
			}
			if out.Deferred == "" {
				exceptions, err := t.groupExceptionsFor(g)
				if err != nil {
					return out, err
				}
				for _, x := range exceptions {
					if err := t.copyGroupException(g, x); err != nil {
						return out, err
					}
				}
				if err := t.RetireCatalogGroup(g.DerivedID()); err != nil {
					return out, err
				}
				if err := t.retireGroupSegmentMetadata(g); err != nil {
					return out, err
				}
				if err := t.clearGroupSettlementWaiters(g); err != nil {
					return out, err
				}
				g.DerivedRetiredAt = &now
				t.expiredDerived += int(g.Count - g.Exceptions)
				out.Derived = g.Count
			}
		}
	}
	if out.Raw > 0 || out.Derived > 0 {
		data, _ := json.Marshal(map[string]any{"group_id": g.ID, "member_count": g.Count, "raw_retired": out.Raw > 0, "derived_retired": out.Derived > 0})
		event, err := t.AppendEvent(contract.Event{Type: contract.EventSensorGroupRetired, Target: g.Target, Subject: contract.Subject{Kind: "evidence_group", ID: g.ID}, Data: data})
		if err != nil {
			return out, err
		}
		g.LastEvent = event.Sequence
		if err := t.putEvidenceGroup(g); err != nil {
			return out, err
		}
	}
	return out, nil
}

// CollectEvidenceGroup checks the exact current descriptor under the store
// reader/backup gate. Native deletion and progress share a durable transaction.
// An old worker's authorization is rechecked on every retry.
// EvidenceGroupPhysical is an optional in-process qualification observation.
// It never authorizes or mutates storage. Only positively committed drops are
// observed, after resource and lifecycle gates release. Observers must not access Store.
type EvidenceGroupPhysical struct {
	Group       string
	Target      string
	Kind        string
	Raw         bool
	Members     uint64
	Drops       uint64
	StartedAt   time.Time
	CompletedAt time.Time
}

func (s *Store) CollectEvidenceGroup(ctx context.Context, id string, raw bool, authorize func(*Tx) error) error {
	native := id + "_d"
	if raw {
		native = id + "_r"
	}
	var members uint64
	var target, kind string
	var observed func(time.Time, time.Time, uint64)
	if s.faults != nil && s.faults.AfterEvidenceGroupPhysical != nil {
		observer := s.faults.AfterEvidenceGroupPhysical
		observed = func(start, end time.Time, drops uint64) {
			observer(EvidenceGroupPhysical{Group: id, Target: target, Kind: kind, Raw: raw, Members: members, Drops: drops, StartedAt: start, CompletedAt: end})
		}
	}
	return s.physicalGroupDrop(ctx, native, func(tx *Tx) error {
		if authorize == nil {
			return ErrIntegrity
		}
		if err := authorize(tx); err != nil {
			return err
		}
		g, err := tx.EvidenceGroup(id)
		if err != nil {
			return err
		}
		if g == nil {
			return ErrIntegrity
		}
		if raw && g.RawRetiredAt == nil && g.RawEvictedAt == nil || !raw && g.DerivedRetiredAt == nil {
			return catalog.ErrGroupRetired
		}
		members, target, kind = g.Count, g.Target, g.Kind
		if raw {
			g.RawCollected = true
		} else {
			g.DerivedCollected = true
		}
		return tx.putEvidenceGroup(g)
	}, observed)
}
func (s *Store) AddGroupRawRetired(fn func(*Tx, *EvidenceGroup) error) {
	s.groupRawRetired = append(s.groupRawRetired, fn)
}

func (s *Store) AddGroupRawPrepare(fn func(*Tx, *EvidenceGroup, []GroupException) (bool, error)) {
	s.groupRawPrepare = append(s.groupRawPrepare, fn)
}
func (s *Store) AddGroupExceptionCopied(fn func(*Tx, string) error) {
	s.groupExceptionCopied = append(s.groupExceptionCopied, fn)
}
func (s *Store) AddArchiveOrphanWork(fn func(*Tx, string) error) {
	s.archiveOrphanWork = append(s.archiveOrphanWork, fn)
}
func (t *Tx) QueueArchiveOrphan(id string) error {
	if len(t.s.archiveOrphanWork) == 0 {
		return errors.New("archive orphan collector is not configured")
	}
	for _, fn := range t.s.archiveOrphanWork {
		if err := fn(t, id); err != nil {
			return err
		}
	}
	return nil
}
func (t *Tx) GroupedEvidence(id string) (bool, error) {
	g, err := t.EvidenceGroupFor(id)
	return g != nil, err
}
func (t *Tx) groupRawExpiry(key string, row *recordEntry) error {
	if row.Group == "" {
		return nil
	}
	if row.EvidenceID != key || row.Identity.EvidenceID() != key || t.groupLocation(bucketRecords, key) != row.Group+"_d" {
		return fmt.Errorf("%w: grouped record identity/placement mismatch", ErrIntegrity)
	}
	g, err := t.EvidenceGroup(row.Group)
	if err != nil {
		return err
	}
	if g == nil {
		return fmt.Errorf("%w: missing evidence group", ErrIntegrity)
	}
	if !groupHolds(g, row) {
		return fmt.Errorf("%w: grouped record scope mismatch", ErrIntegrity)
	}
	if row.GroupBlobs {
		// The record says its blob rows were admitted with it. They are
		// keyed by blob ID, so this is what places them.
		if g.Kind != GroupKindHTTP {
			return fmt.Errorf("%w: blob rows claimed in a group that cannot hold them", ErrIntegrity)
		}
		for _, cb := range row.Blobs {
			t.rememberGroup(bucketBlobs, cb.BlobID, g.DerivedID())
			t.rememberGroup(bucketBlobDigests, cb.BlobID, g.DerivedID())
			t.rememberGroup(bucketBodies, cb.BlobID, g.RawID())
		}
	}
	if g.RawRetiredAt != nil {
		row.ExpiredAt = g.RawRetiredAt
		row.ExpiryReason = "group raw period ended"
	}
	if g.RawRetiredAt == nil && g.RawEvictedAt != nil {
		row.EvictedAt = g.RawEvictedAt
	}
	return nil
}

// EvidenceGroups is bounded by configured physical capacity plus summaries in
// their explicit history horizon. Callers rotate the cursor to avoid starvation.
func (t *Tx) EvidenceGroups(after string, limit int) ([]EvidenceGroup, error) {
	if limit < 1 || limit > 256 {
		return nil, ErrIntegrity
	}
	var out []EvidenceGroup
	err := t.ForEach(evidenceGroups, "", after, func(key string, raw []byte) error {
		var g EvidenceGroup
		if err := json.Unmarshal(raw, &g); err != nil {
			return err
		}
		if g.ID != key {
			return ErrIntegrity
		}
		out = append(out, g)
		if len(out) >= limit {
			return ErrStop
		}
		return nil
	})
	return out, err
}
func (t *Tx) RetireGroupHistory(id string, authorize func(*Tx) error) (bool, error) {
	if authorize == nil {
		return false, ErrIntegrity
	}
	if err := authorize(t); err != nil {
		return false, err
	}
	g, err := t.EvidenceGroup(id)
	if err != nil || g == nil {
		return false, err
	}
	if !g.RawCollected || !g.DerivedCollected || g.DerivedRetiredAt == nil {
		return false, nil
	}
	var c GroupRetention
	if _, err := t.Get(evidenceGroupConfig, "current", &c); err != nil {
		return false, err
	}
	_, floor := t.Head()
	if floor < g.LastEvent || t.s.clock().Before(g.DerivedRetiredAt.Add(time.Duration(c.HistorySeconds)*time.Second)) {
		return false, nil
	}
	if g.SealedCustody() {
		// Native resource references derive their retirement authority from
		// this descriptor. A delayed remote collector may still need it after
		// both local slots and the ordinary history horizon have ended. Keep
		// it until resource-history cleanup has discharged every such edge;
		// absence of the descriptor must never become deletion permission.
		for segment, count := range g.Segments {
			var ref GroupSegmentReference
			found, err := t.Get(groupArchiveSegments, segment+"\x00"+g.ID, &ref)
			if err != nil {
				return false, err
			}
			if found {
				if ref.Group != g.ID || ref.Segment != segment || ref.Count != count || ref.Count == 0 {
					return false, ErrIntegrity
				}
				return false, nil
			}
		}
	}
	if g.Kind == GroupKindHTTP && !g.TombstonesCollected {
		// The history horizon has ended: the tombstone slot goes now, and
		// the summary only after that slot is physically collected. From
		// here an expired member answers "not found", as an ordinary record
		// does once its tombstone lookup horizon has ended.
		if g.TombstonesRetiredAt == nil {
			if err := t.RetireCatalogGroup(g.TombstoneID()); err != nil {
				return false, err
			}
			at := t.s.clock()
			g.TombstonesRetiredAt = &at
			if err := t.putEvidenceGroup(g); err != nil {
				return false, err
			}
		}
		return false, nil
	}
	if err := t.clearGroupSettlementWaiters(g); err != nil {
		return false, err
	}
	if g.DueKey != "" {
		if err := t.Delete(evidenceGroupDue, g.DueKey); err != nil {
			return false, err
		}
	}
	return true, t.Delete(evidenceGroups, g.ID)
}

// CollectHTTPGroupTombstones physically drops an HTTP group's retired
// tombstone slot, under the same gates as CollectEvidenceGroup.
func (s *Store) CollectHTTPGroupTombstones(ctx context.Context, id string, authorize func(*Tx) error) error {
	return s.physicalGroupDrop(ctx, id+"_t", func(tx *Tx) error {
		if authorize == nil {
			return ErrIntegrity
		}
		if err := authorize(tx); err != nil {
			return err
		}
		g, err := tx.EvidenceGroup(id)
		if err != nil {
			return err
		}
		if g == nil || g.Kind != GroupKindHTTP {
			return ErrIntegrity
		}
		if g.TombstonesRetiredAt == nil || g.DerivedRetiredAt == nil {
			return catalog.ErrGroupRetired
		}
		g.TombstonesCollected = true
		return tx.putEvidenceGroup(g)
	}, nil)
}

func (s *Store) AddGroupExceptionMaterializer(fn func(*Tx, string) (bool, error)) {
	s.groupExceptionMaterialize = append(s.groupExceptionMaterialize, fn)
}
