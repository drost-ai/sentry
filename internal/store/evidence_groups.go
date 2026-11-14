package store

import (
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"time"

	"github.com/drost-ai/sentry/internal/catalog"
	"github.com/drost-ai/sentry/internal/contract"
	"github.com/drost-ai/sentry/internal/groupconfig"
)

const evidenceGroups = "evidence_groups"
const evidenceGroupOpen = "evidence_group_open"
const evidenceGroupConfig = "evidence_group_config"
const evidenceGroupSealing = "evidence_group_sealing"

// GroupRetention is the shared, validated explicit group lifecycle configuration.
type GroupRetention = groupconfig.Config

type GroupSource struct {
	Identity contract.EvidenceIdentity `json:"identity"` // bounds, not exact membership
	First    uint64                    `json:"first_sequence"`
	Last     uint64                    `json:"last_sequence"`
	Count    uint64                    `json:"count"`
}
type EvidenceGroup struct {
	Identity         *GroupIdentity    `json:"identity_contract,omitempty"`
	DueKey           string            `json:"due_key"`
	EnvelopeBytes    int64             `json:"sealed_envelope_bytes"`
	Closed           bool              `json:"closed"`
	Segments         map[string]uint64 `json:"archive_segments,omitempty"`
	RawCollected     bool              `json:"raw_collected"`
	DerivedCollected bool              `json:"derived_collected"`
	LastEvent        uint64            `json:"last_event"`
	ID               string            `json:"id"`
	Target           string            `json:"target"`
	Kind             string            `json:"kind"`
	Revision         uint64            `json:"revision"`
	OpenedAt         time.Time         `json:"opened_at"`
	LastPublishedAt  time.Time         `json:"last_published_at"`
	SealedAt         *time.Time        `json:"sealed_at,omitempty"`
	RawEvictedAt     *time.Time        `json:"raw_evicted_at,omitempty"`
	RawRetiredAt     *time.Time        `json:"raw_retired_at,omitempty"`
	// TombstonesRetiredAt and TombstonesCollected are the lifecycle of an
	// HTTP group's tombstone slot, after its history horizon.
	TombstonesRetiredAt *time.Time `json:"tombstones_retired_at,omitempty"`
	TombstonesCollected bool       `json:"tombstones_collected,omitempty"`
	// RawExpiryEvents is, for an HTTP group, the last member ordinal whose
	// expiry was announced to clients after the raw data was retired.
	RawExpiryEvents  uint64                 `json:"raw_expiry_events,omitempty"`
	DerivedRetiredAt *time.Time             `json:"derived_retired_at,omitempty"`
	Count            uint64                 `json:"count"`
	JournalThrough   uint64                 `json:"journal_through"`
	PendingCustody   uint64                 `json:"pending_custody"`
	Exceptions       uint64                 `json:"exceptions"`
	Sources          map[string]GroupSource `json:"source_bounds"`
}

func (g EvidenceGroup) RawID() string     { return g.ID + "_r" }
func (g EvidenceGroup) DerivedID() string { return g.ID + "_d" }

// TombstoneID is an HTTP group's third native slot. It holds one small row
// per member and outlives the group's derived data until the group's history
// horizon, so an expired exchange keeps answering "expired".
func (g EvidenceGroup) TombstoneID() string { return g.ID + "_t" }
func (t *Tx) EvidenceGroup(id string) (*EvidenceGroup, error) {
	if g, handled, err := t.bufferedEvidenceGroup(id); handled || err != nil {
		if err == nil {
			err = t.validateGroupIdentity(g)
		}
		return g, err
	}
	raw := t.GetRaw(evidenceGroups, id)
	if raw == nil {
		return nil, t.err
	}
	g, err := t.decodedGroupValue(id, raw)
	if err != nil {
		return nil, err
	}
	if g.ID != id || !catalog.ValidGroup(id) || g.Target == "" || g.Revision == 0 {
		return nil, ErrIntegrity
	}
	if err := t.validateGroupIdentity(&g); err != nil {
		return nil, err
	}
	return &g, nil
}
func (t *Tx) putEvidenceGroup(g *EvidenceGroup) error {
	if err := t.validateGroupIdentity(g); err != nil {
		return err
	}
	if g.Revision == math.MaxUint64 {
		return ErrIntegrity
	}
	g.Revision++
	if b := t.groupSummaries; b != nil && !b.disabled && !b.flushing {
		if canonicalGroupSummaryDTO(g) {
			return t.bufferGroupSummary(g, true)
		}
		if err := t.disableGroupSummaries(); err != nil {
			return err
		}
	}
	t.s.groupSummaryEncodes.Add(1)
	raw, err := json.Marshal(g)
	if err != nil {
		return err
	}
	if err := t.PutRaw(evidenceGroups, g.ID, raw); err != nil {
		return err
	}
	t.rememberDecodedGroup(g, raw)
	return nil
}

// MaxLiveHTTPGroups bounds the HTTP evidence groups that hold catalog rows
// at one time (a group counts until its tombstones are retired at the
// history horizon). An exact lookup of evidence that may be in any group
// costs time in proportion to the live groups; that cost was measured to
// grow linearly up to about a hundred live HTTP groups and faster beyond
// (docs/e11-http-evidence-groups.md). At the bound no new HTTP group is
// opened: an exchange that would need one is stored in the ordinary layout,
// which is always correct, and counted (GroupedHTTPAdmission.PopulationFull).
const MaxLiveHTTPGroups = 64

// errHTTPGroupsFull tells the admitting commit to keep the exchange ordinary.
var errHTTPGroupsFull = errors.New("live HTTP group population is at its bound")

// ConfigureEvidenceGroups is called before serving. The admission feature is
// persisted: omitting the setting on restart does not silently change it.
func (s *Store) ConfigureEvidenceGroups(c GroupRetention) error {
	if err := c.Validate(); err != nil {
		return err
	}
	if err := s.EnableGroupedCatalog(c.Slots); err != nil {
		return err
	}
	if err := s.Update(func(tx *Tx) error {
		if tx.GetRaw(bucketMeta, journalGroupBoundary) == nil {
			head, floor := tx.Head()
			if head > floor && !s.journal.Enabled() && s.retention == 0 {
				return errors.New("configure legacy journal retention before enabling grouped mode on retained history")
			}
			var value [8]byte
			binary.BigEndian.PutUint64(value[:], head)
			if err := tx.PutRaw(bucketMeta, journalGroupBoundary, value[:]); err != nil {
				return err
			}
		}
		if c.CustodyMode != "" {
			if err := tx.PutRaw(bucketMeta, "sealed_custody_required", []byte("v1")); err != nil {
				return err
			}
		}
		return tx.Put(evidenceGroupConfig, "current", c)
	}); err != nil {
		return err
	}
	s.groupRetention = &c
	if c.CustodyMode != "" {
		s.structuralCustody.Store(true)
	}
	return nil
}
func (s *Store) GroupRetention() *GroupRetention {
	if s.groupRetention == nil {
		return nil
	}
	c := *s.groupRetention
	return &c
}
func sourceBoundsKey(i contract.EvidenceIdentity) string {
	return i.Target + "\x00" + i.Producer + "\x00" + i.Epoch
}
func (t *Tx) beginSensorGroup(rec *contract.SensorRecord, id string) (*EvidenceGroup, func(), error) {
	return t.beginEvidenceGroup(rec.Identity, rec.Kind, id, []string{bucketRecords, bucketSensorObs, bucketSensorTime, bucketSensorIndex, "custody", "custody_pending", "custody_exceptions"})
}

// DeferredHTTPLayoutIncomplete is the reason group retirement gives for
// leaving untouched an HTTP group that is not under sealed custody.
const DeferredHTTPLayoutIncomplete = "http_layout_incomplete"

// GroupKindHTTP is the group kind of ordinary HTTP exchanges admitted under
// Options.ExperimentalGroupedHTTP. No sensor record kind has this name.
const GroupKindHTTP = "http"

// GroupedHTTPAdmission is how producer records have been admitted since the
// store was opened.
type GroupedHTTPAdmission struct {
	// Enabled: admission to HTTP groups is on and the catalog is under
	// sealed custody, so eligible records can take the grouped path.
	Enabled bool `json:"enabled"`
	// ProducerRecords is every committed producer record.
	ProducerRecords uint64 `json:"producer_records"`
	// Eligible is those of a kind and shape the grouped path admits
	// (single-record exchanges and capture gaps).
	Eligible uint64 `json:"eligible_records"`
	// Grouped is those admitted to an HTTP group. Eligible minus Grouped
	// stayed ordinary (a body staged earlier or held as a file, a request
	// with an existing transaction, a shared payload file).
	Grouped uint64 `json:"grouped_records"`
	// PopulationFull is the eligible records kept ordinary because the
	// live HTTP group population was at MaxLiveHTTPGroups.
	PopulationFull uint64 `json:"population_full_records"`
}

func (s *Store) GroupedHTTPAdmission() GroupedHTTPAdmission {
	return GroupedHTTPAdmission{Enabled: s.groupedHTTP && s.httpGroups && s.groupRetention != nil && s.groupRetention.CustodyMode == SealedGroupCustodyV1,
		ProducerRecords: s.producerRecords.Load(), Eligible: s.groupedEligibleRecords.Load(), Grouped: s.groupedHTTPRecords.Load(), PopulationFull: s.groupedHTTPFullRecords.Load()}
}

// groupedHTTPEligibleShape is the part of the admission rule that depends on
// the record alone.
func groupedHTTPEligibleShape(rec *contract.ProducerRecord) bool {
	switch rec.Kind {
	case contract.KindCaptureGap:
		return true
	case contract.KindHTTPTransaction:
		h := rec.HTTP
		return h != nil && h.Stage == "" && len(h.Segments) == 0 && h.Upgrade == nil
	}
	return false
}

// groupedHTTPRecord reports whether rec takes the grouped path: the
// experiment is on, group retention is configured, and the record is a
// complete single-record exchange or a capture gap. Staged transactions
// (open, segments, final), upgrades and shared payload files keep the
// ordinary per-record layout.
func (t *Tx) groupedHTTPRecord(rec *contract.ProducerRecord, shared bool) bool {
	if !t.s.groupedHTTP || !t.s.httpGroups || t.s.groupRetention == nil || !t.s.hasGroups || shared {
		return false
	}
	// Grouped HTTP exists under sealed-group custody only. Without it the
	// group path re-archives protected records visibly and has no member
	// authentication; such a catalog keeps HTTP on the ordinary path.
	if t.s.groupRetention.CustodyMode != SealedGroupCustodyV1 {
		return false
	}
	// A live-published transaction carries a stage; a single-record
	// exchange carries none.
	return groupedHTTPEligibleShape(rec)
}

// groupAdmitsKind reports whether a record of this kind can be a member of g:
// a sensor group holds one sensor kind, an HTTP group the producer record
// kinds the grouped path admits.
func groupAdmitsKind(g *EvidenceGroup, kind string) bool {
	if g.Kind == GroupKindHTTP {
		return kind == contract.KindHTTPTransaction || kind == contract.KindCaptureGap
	}
	return kind == g.Kind
}

// groupHolds reports whether row is a legitimate member of g: same target,
// and a sensor record of the group's kind, or for an HTTP group a producer
// record of a kind the grouped path admits.
func groupHolds(g *EvidenceGroup, row *recordEntry) bool {
	if row.Target != g.Target {
		return false
	}
	if g.Kind == GroupKindHTTP {
		return row.Format == "" && (row.Kind == contract.KindHTTPTransaction || row.Kind == contract.KindCaptureGap)
	}
	return row.Format == contract.FormatSensorRecord && row.Kind == g.Kind
}

// beginHTTPGroup routes the rows of one grouped exchange. This increment
// places the record, its envelope and its custody rows; the projections and
// bodies follow (docs/e11-http-evidence-groups.md).
func (t *Tx) beginHTTPGroup(rec *contract.ProducerRecord, id string) (*EvidenceGroup, func(), error) {
	return t.beginEvidenceGroup(rec.Identity, GroupKindHTTP, id, []string{bucketRecords, bucketObservations, bucketObsTime, bucketRequestFeatures, bucketTransactions, bucketBlobs, bucketBlobDigests, bucketGroupHandles, "custody", "custody_pending", "custody_exceptions"}, bucketBodies)
}

func (t *Tx) beginEvidenceGroup(identity contract.EvidenceIdentity, kind, id string, derived []string, raw ...string) (*EvidenceGroup, func(), error) {
	c := t.s.groupRetention
	if c == nil {
		return nil, func() {}, nil
	}
	key := identity.Target + "\x00" + kind
	var g *EvidenceGroup
	if current := t.GetRaw(evidenceGroupOpen, key); len(current) > 0 {
		var err error
		g, err = t.EvidenceGroup(string(current))
		if err != nil {
			return nil, nil, err
		}
		if g == nil {
			return nil, nil, ErrIntegrity
		}
	}
	now := t.s.clock()
	closedOpen := false
	if g != nil {
		_, sourceExists := g.Sources[sourceBoundsKey(identity)]
		if g.Closed || g.SealedAt != nil {
			return nil, nil, ErrIntegrity
		}
		modeChanged := false
		if g.Identity == nil {
			modeChanged = c.CustodyMode != ""
		} else {
			modeChanged = g.Identity.CustodyMode != c.CustodyMode || g.Identity.ArchiveClass != c.ArchiveClass || g.CustodyOverdueAfter() != c.CustodyOverdueAfter()
		}
		if modeChanged || g.EnvelopeBytes >= 64<<20 || g.Count >= uint64(c.MaxRecords) || !now.Before(g.OpenedAt.Add(time.Duration(c.BucketSeconds)*time.Second)) || !sourceExists && len(g.Sources) >= c.MaxSources {
			g.Closed = true
			if err := t.PutRaw(evidenceGroupSealing, g.ID, nil); err != nil {
				return nil, nil, err
			}
			if err := t.scheduleEvidenceGroup(g, now); err != nil {
				return nil, nil, err
			}
			g = nil
			closedOpen = true
		}
	}
	if g == nil {
		slots := 2
		if kind == GroupKindHTTP {
			slots = 3
			live, err := t.httpGroupScanIDs(bucketHTTPTombstones)
			if err != nil {
				return nil, nil, err
			}
			if len(live) >= MaxLiveHTTPGroups {
				// The group that was open has just been closed; nothing
				// replaces it, so nothing may still name it as open.
				if closedOpen {
					if err := t.Delete(evidenceGroupOpen, key); err != nil {
						return nil, nil, err
					}
				}
				return nil, func() {}, errHTTPGroupsFull
			}
		}
		if err := t.requireGroupSlots(slots, groupControlReserve); err != nil {
			return nil, nil, err
		}
		seq, err := t.NextSequence(evidenceGroups)
		if err != nil {
			return nil, nil, err
		}
		g = &EvidenceGroup{ID: fmt.Sprintf("eg_%016x", seq), Target: identity.Target, Kind: kind, OpenedAt: now, Revision: 1, Sources: map[string]GroupSource{}}
		if err := t.newGroupIdentity(g); err != nil {
			return nil, nil, err
		}
		if err := t.CreateCatalogGroup(g.RawID()); err != nil {
			return nil, nil, err
		}
		if err := t.CreateCatalogGroup(g.DerivedID()); err != nil {
			return nil, nil, err
		}
		if kind == GroupKindHTTP {
			if err := t.CreateCatalogGroup(g.TombstoneID()); err != nil {
				return nil, nil, err
			}
		}
		if err := t.PutRaw(evidenceGroupOpen, key, []byte(g.ID)); err != nil {
			return nil, nil, err
		}
		if err := t.scheduleEvidenceGroup(g, now.Add(time.Duration(c.BucketSeconds)*time.Second)); err != nil {
			return nil, nil, err
		}
	}
	restore, err := t.RouteGroup(g.DerivedID(), derived...)
	if err != nil {
		return nil, nil, err
	}
	restoreRaw, err := t.RouteGroup(g.RawID(), append([]string{bucketEnvelopes}, raw...)...)
	if err != nil {
		restore()
		return nil, nil, err
	}
	restoreTombstone := func() {}
	if kind == GroupKindHTTP {
		restoreTombstone, err = t.RouteGroup(g.TombstoneID(), bucketHTTPTombstones)
		if err != nil {
			restoreRaw()
			restore()
			return nil, nil, err
		}
	}
	oldID, oldGroup, oldKind := t.groupAdmissionID, t.groupAdmission, t.groupAdmissionKind
	t.groupAdmissionID, t.groupAdmission, t.groupAdmissionKind = id, g.ID, kind
	return g, func() {
		t.groupAdmissionID, t.groupAdmission, t.groupAdmissionKind = oldID, oldGroup, oldKind
		restoreTombstone()
		restoreRaw()
		restore()
	}, nil
}
func (t *Tx) finishSensorGroup(g *EvidenceGroup, rec *contract.SensorRecord, seq uint64, envelopeBytes int) error {
	return t.finishEvidenceGroup(g, rec.Identity, seq, envelopeBytes)
}
func (t *Tx) finishEvidenceGroup(g *EvidenceGroup, recIdentity contract.EvidenceIdentity, seq uint64, envelopeBytes int) error {
	if g == nil {
		return nil
	}
	// Hooks may have updated the same descriptor (custody). Always reload it.
	current, err := t.EvidenceGroup(g.ID)
	if err != nil {
		return err
	}
	if current == nil || current.Closed || current.SealedAt != nil {
		return ErrIntegrity
	}
	current.Count++
	current.EnvelopeBytes += int64(envelopeBytes)
	current.JournalThrough = max(current.JournalThrough, seq)
	now := t.s.clock()
	if now.After(current.LastPublishedAt) {
		current.LastPublishedAt = now
	}
	key := sourceBoundsKey(recIdentity)
	src, ok := current.Sources[key]
	if !ok {
		identity := recIdentity
		identity.Sequence = 0
		src = GroupSource{Identity: identity, First: recIdentity.Sequence}
	}
	src.First = min(src.First, recIdentity.Sequence)
	src.Last = max(src.Last, recIdentity.Sequence)
	src.Count++
	current.Sources[key] = src
	return t.putEvidenceGroup(current)
}
func (t *Tx) EvidenceGroupFor(id string) (*EvidenceGroup, error) {
	if id == t.groupAdmissionID && t.groupAdmission != "" {
		return t.EvidenceGroup(t.groupAdmission)
	}
	var row recordEntry
	found, err := t.readRecordEntry(id, &row)
	if err != nil || !found || row.Group == "" {
		return nil, err
	}
	return t.EvidenceGroup(row.Group)
}

// GroupCustodyTransition updates a summary in the transaction that changes
// custody. Retirement never discovers pending work by scanning group members.
func (t *Tx) GroupCustodyTransition(id string, before, after bool) error {
	if t.s.groupRetention == nil || before == after {
		return nil
	}
	g, err := t.EvidenceGroupFor(id)
	if err != nil || g == nil {
		return err
	}
	if g.RawRetiredAt != nil {
		return ErrExpired
	}
	if after {
		if g.PendingCustody == math.MaxUint64 {
			return ErrIntegrity
		}
		g.PendingCustody++
	} else {
		if g.PendingCustody == 0 {
			return ErrIntegrity
		}
		g.PendingCustody--
	}
	if g.PendingCustody == 0 && g.Closed {
		// This durable hint is committed with the last archive completion.
		// A stopped worker therefore discovers the wake after restart too.
		return t.scheduleEvidenceGroup(g, t.s.clock())
	}
	return t.putEvidenceGroup(g)
}
func (t *Tx) SealEvidenceGroups(limit int) (int, error) {
	if limit < 1 || limit > 4096 {
		return 0, ErrIntegrity
	}
	var sealing []string
	// Only entries already committed before this transaction can receive their
	// retention anchor. A long admission transaction may close its own groups.
	if err := t.btx.Scan(evidenceGroupSealing, catalog.ScanOptions{}, func(k, v []byte) error {
		sealing = append(sealing, string(k))
		if len(sealing) >= limit {
			return catalog.ErrStop
		}
		return nil
	}); err != nil {
		return 0, err
	}
	var groups []*EvidenceGroup
	err := t.ForEach(evidenceGroupOpen, "", "", func(key string, raw []byte) error {
		g, err := t.EvidenceGroup(string(raw))
		if err != nil {
			return err
		}
		if g == nil || g.Closed || g.SealedAt != nil {
			return ErrIntegrity
		}
		if !t.s.clock().Before(g.OpenedAt.Add(time.Duration(t.s.groupRetention.BucketSeconds) * time.Second)) {
			groups = append(groups, g)
		}
		if len(groups) >= limit {
			return ErrStop
		}
		return nil
	})
	if err != nil {
		return 0, err
	}
	for _, g := range groups {
		g.Closed = true
		if err := t.PutRaw(evidenceGroupSealing, g.ID, nil); err != nil {
			return 0, err
		}
		if err := t.scheduleEvidenceGroup(g, t.s.clock().Add(100*time.Millisecond)); err != nil {
			return 0, err
		}
		if err := t.Delete(evidenceGroupOpen, g.Target+"\x00"+g.Kind); err != nil {
			return 0, err
		}
	}
	for _, id := range sealing {
		g, err := t.EvidenceGroup(id)
		if err != nil {
			return 0, err
		}
		if g == nil || !g.Closed || g.SealedAt != nil {
			return 0, ErrIntegrity
		}
		at := t.s.clock()
		if at.Before(g.LastPublishedAt) {
			at = g.LastPublishedAt
		}
		g.SealedAt = &at
		if g.SealedCustody() {
			if err := t.PutRaw(nativeCustodySealQueue, g.ID, []byte("1")); err != nil {
				return 0, err
			}
		}
		if err := t.scheduleEvidenceGroup(g, at.Add(time.Duration(t.s.groupRetention.RawSeconds)*time.Second)); err != nil {
			return 0, err
		}
		if err := t.Delete(evidenceGroupSealing, id); err != nil {
			return 0, err
		}
	}
	return len(groups) + len(sealing), nil
}

// SealedCustodyRequired survives disabling new admission. Readers must never
// reinterpret already-written structural groups as ordinary custody storage.
func (s *Store) SealedCustodyRequired() (bool, error) {
	required := s.structuralCustody.Load()
	err := s.View(func(tx *Tx) error {
		raw := tx.GetRaw(bucketMeta, "sealed_custody_required")
		if raw == nil {
			return tx.err
		}
		if string(raw) != "v1" {
			return ErrIntegrity
		}
		required = true
		return nil
	})
	return required, err
}

// UsesSealedCustody selects required stored-format readers, not support status.
func (s *Store) UsesSealedCustody() bool { return s.structuralCustody.Load() }
