// Package archive archives locally durable records into encrypted segments
// in an object store, independently of the live path
// (docs/e03-custody-contract.md section 8). A committed record is queued
// for archival in its own commit transaction; the archiver groups queued
// records by target and class into bounded segments, writes and syncs each
// segment locally, uploads it with a conditional create, proves the
// commitment (exact version with matching size and checksum, readable and
// decryptable index, verified manifest read back) and only then marks its
// records remote_committed in one catalog transaction. Every step is a
// recorded state, so a crash at any point is reconciled from the catalog
// and the store: an existing object is adopted only if it is exactly the
// sealed segment, and nothing is ever overwritten.
package archive

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync/atomic"
	"time"

	"github.com/drost-ai/sentry/internal/archive/objstore"
	"github.com/drost-ai/sentry/internal/archive/segment"
	"github.com/drost-ai/sentry/internal/catalog/writerdiag"
	"github.com/drost-ai/sentry/internal/contract"
	"github.com/drost-ai/sentry/internal/durable"
	"github.com/drost-ai/sentry/internal/keys"
	"github.com/drost-ai/sentry/internal/store"
	"github.com/drost-ai/sentry/internal/work"
)

// Catalog buckets and queues.
const (
	bucketSegments = "archive_segments" // segment ID -> Segment
	bucketActive   = "archive_active"   // segment ID -> nil, through terminal staging cleanup
	bucketCustody  = "custody"          // evidence ID -> Custody
	// bucketExceptions indexes records in overdue or confirmed_lost
	// state: target \x00 state \x00 evidence ID -> nil.
	bucketExceptions = "custody_exceptions"
	// bucketPending orders the records awaiting commitment (pending or
	// overdue) by queue time: pendingKey -> nil. Health reads its size
	// and oldest entry without scanning every custody row.
	bucketPending  = "custody_pending"
	bucketMeta     = "archive_meta"
	QueueRecords   = "archive"         // evidence ID items (bulk lane)
	QueueSegments  = "archive-segment" // segment ID items (bulk lane)
	LeaseName      = "archiver"
	ManifestFormat = "drost.sentry.archive-manifest.v1"
)

// Segment states.
const (
	StateBuilding  = "building"
	StateSealed    = "sealed"
	StateUploading = "uploading"
	StateUploaded  = "uploaded"
	StateCommitted = "committed"
	StateConflict  = "conflict"
)

// Config bounds archival. Zero values take the defaults of the contract.
type Config struct {
	// IndexedWork admits common pending work through custody indexes (experimental).
	IndexedWork        bool
	Class              string
	SegmentMaxBytes    int64
	SegmentMaxRecords  int
	SegmentMaxAge      time.Duration
	MultipartThreshold int64
	PartSize           int64
	OverdueAfter       time.Duration
	StagingDir         string
	// EvictLocalAfter (optional) removes a record's local bytes this long
	// after its archive commitment; zero keeps local copies.
	EvictLocalAfter time.Duration
	// LostRecheck is how often a lost record is checked for a restored
	// local copy.
	LostRecheck time.Duration
	// Trace (diagnostics, optional) receives each committed segment's
	// timing and size; it carries no evidence content.
	Trace func(SegmentTrace)
}

// SegmentTrace describes one committed segment for measurement.
type SegmentTrace struct {
	SegmentID      string    `json:"segment_id"`
	Target         string    `json:"target"`
	Class          string    `json:"class"`
	Records        int       `json:"records"`
	PlaintextBytes int64     `json:"plaintext_bytes"`
	ObjectBytes    int64     `json:"object_bytes"`
	ManifestBytes  int       `json:"manifest_bytes"`
	Parts          int       `json:"parts"`
	FirstQueuedAt  time.Time `json:"first_queued_at"`
	LastQueuedAt   time.Time `json:"last_queued_at"`
	CreatedAt      time.Time `json:"created_at"`
	SealedAt       time.Time `json:"sealed_at"`
	UploadedAt     time.Time `json:"uploaded_at"`
	CommittedAt    time.Time `json:"committed_at"`
}

func (c Config) withDefaults() Config {
	if c.Class == "" {
		c.Class = "routine"
	}
	if c.SegmentMaxBytes <= 0 {
		c.SegmentMaxBytes = 64 << 20
	}
	if c.SegmentMaxRecords <= 0 {
		c.SegmentMaxRecords = 4096
	}
	if c.SegmentMaxAge <= 0 {
		c.SegmentMaxAge = 30 * time.Second
	}
	if c.MultipartThreshold <= 0 {
		c.MultipartThreshold = 16 << 20
	}
	if c.PartSize <= 0 {
		c.PartSize = 16 << 20
	}
	if c.PartSize < 5<<20 {
		c.PartSize = 5 << 20
	}
	if c.OverdueAfter <= 0 {
		c.OverdueAfter = 10 * time.Minute
	}
	if c.LostRecheck <= 0 {
		c.LostRecheck = time.Hour
	}
	return c
}

// Segment is the catalog row of one archive segment.
type Segment struct {
	NativeOrphan      *NativeOrphanDisposition      `json:"unpublished_native_disposition,omitempty"`
	NativeClaims      []store.CustodyClaimReference `json:"native_claims,omitempty"`
	MemberIndex       int                           `json:"member_index_version,omitempty"`
	NativeMembers     uint64                        `json:"native_members,omitempty"`
	LegacyMembers     []string                      `json:"legacy_members,omitempty"`
	MemberMAC         string                        `json:"member_classification_mac,omitempty"`
	MetadataRetiredAt *time.Time                    `json:"metadata_retired_at,omitempty"`
	IsolatedCopy      *IsolatedCopySource           `json:"isolated_copy_source,omitempty"`
	Unbound           bool                          `json:"unbound_copy,omitempty"`
	ID                string                        `json:"segment_id"`
	Target            string                        `json:"target"`
	Class             string                        `json:"class"`
	State             string                        `json:"state"`
	Entries           []string                      `json:"entries"` // evidence IDs
	Skipped           []SkippedRecord               `json:"skipped,omitempty"`
	ObjectKey         string                        `json:"object_key"`
	ManifestKey       string                        `json:"manifest_key"`
	CreatedAt         time.Time                     `json:"created_at"`
	SealedAt          *time.Time                    `json:"sealed_at,omitempty"`
	UploadedAt        *time.Time                    `json:"uploaded_at,omitempty"`
	CommittedAt       *time.Time                    `json:"committed_at,omitempty"`
	Size              int64                         `json:"size,omitempty"`
	SHA256            string                        `json:"sha256,omitempty"`   // base64 of the whole ciphertext
	Checksum          string                        `json:"checksum,omitempty"` // what the store must report
	Key               *keys.WrappedKey
	UploadID          string     `json:"upload_id,omitempty"`
	VersionID         string     `json:"version_id,omitempty"`
	ManifestVer       string     `json:"manifest_version_id,omitempty"`
	ManifestSum       string     `json:"manifest_sha256,omitempty"`
	ReplacedBy        string     `json:"replaced_by,omitempty"`
	Conflict          string     `json:"conflict,omitempty"`
	Bytes             int64      `json:"plaintext_bytes,omitempty"`
	Parts             []PartInfo `json:"parts,omitempty"`
}

// PartInfo records a multipart part's digest (to compute the composite).
type PartInfo struct {
	Number int    `json:"number"`
	Size   int64  `json:"size"`
	SHA256 string `json:"sha256"` // base64
}

// SkippedRecord is a queued record whose local bytes could not be read
// when its segment was built (reconciled by custody, never silently lost).
type SkippedRecord struct {
	EvidenceID string `json:"evidence_id"`
	Reason     string `json:"reason"`
}

// Custody is a record's archive assurance and its appended history.
type Custody struct {
	LegacyCounted      bool                       `json:"legacy_reference_counted,omitempty"`
	IsolationAttempts  int                        `json:"isolation_attempts,omitempty"`
	IsolationLimit     int                        `json:"isolation_limit,omitempty"`
	Isolated           bool                       `json:"isolated,omitempty"`
	ReplacementSegment string                     `json:"replacement_segment,omitempty"`
	EvidenceID         string                     `json:"evidence_id"`
	Target             string                     `json:"target"`
	Class              string                     `json:"class"`
	State              string                     `json:"state"`
	SegmentID          string                     `json:"segment_id,omitempty"`
	VersionID          string                     `json:"version_id,omitempty"`
	QueuedAt           time.Time                  `json:"queued_at"`
	CommittedAt        *time.Time                 `json:"committed_at,omitempty"`
	Bytes              int64                      `json:"bytes"`
	History            []contract.CustodyRevision `json:"history"`
	// PendingKey is the record's entry in the pending index ("" when it
	// is not awaiting commitment).
	PendingKey string `json:"pending_key,omitempty"`
	// Dispatch is empty for legacy jobs, indexed for common work, or retry
	// for a sparse generic job whose age/due semantics must be retained.
	Dispatch string `json:"dispatch,omitempty"`
}

func awaiting(state string) bool {
	return state == contract.ArchivePending || state == contract.ArchiveOverdue
}

// pendingKey orders the pending index by queue time.
func pendingKey(c *Custody) string {
	return fmt.Sprintf("%016x\x00%s", c.QueuedAt.UnixNano(), c.EvidenceID)
}

// putCustody writes a custody row and keeps the pending index in step
// with its state and queue time.
func putCustody(tx *store.Tx, c *Custody) error {
	if _, err := materializeNativeCustody(tx, c.EvidenceID); err != nil {
		return err
	}
	var prior Custody
	found, err := tx.Get(bucketCustody, c.EvidenceID, &prior)
	if err != nil {
		return err
	}
	if err := updateLegacyReference(tx, &prior, c); err != nil {
		return err
	}
	pendingBefore := found && prior.State != contract.ArchiveCommitted
	pendingAfter := c.State != contract.ArchiveCommitted
	if err := tx.GroupCustodyTransition(c.EvidenceID, pendingBefore, pendingAfter); err != nil {
		return err
	}
	preserve := prior.State == contract.ArchiveCommitted
	if !preserve && prior.SegmentID != "" && prior.SegmentID != c.SegmentID && prior.VersionID != "" {
		source, err := GetSegment(tx, prior.SegmentID)
		if err != nil {
			return err
		}
		preserve = source != nil && source.CommittedAt != nil && source.VersionID == prior.VersionID && source.ManifestVer != ""
	}
	if err := tx.GroupArchiveSegmentMembership(c.EvidenceID, prior.SegmentID, c.SegmentID, preserve); err != nil {
		return err
	}
	want := ""
	if awaiting(c.State) {
		want = pendingKey(c)
	}
	if c.PendingKey != want {
		if c.PendingKey != "" {
			if err := tx.DeleteRelated(bucketPending, c.PendingKey, bucketCustody, c.EvidenceID); err != nil {
				return err
			}
		}
		if want != "" {
			if err := tx.PutRelatedRaw(bucketPending, want, bucketCustody, c.EvidenceID, nil); err != nil {
				return err
			}
		}
		c.PendingKey = want
	}
	if c.Dispatch != "" && c.Dispatch != dispatchIndexed && c.Dispatch != dispatchRetry {
		return fmt.Errorf("%w: unknown archive dispatch representation", store.ErrIntegrity)
	}
	if want != "" && c.Dispatch != "" {
		if err := tx.PutRelatedRaw(bucketPending, want, bucketCustody, c.EvidenceID, pendingFlags(c)); err != nil {
			return err
		}
	}
	if err := tx.Put(bucketCustody, c.EvidenceID, c); err != nil {
		return err
	}
	// A protected record's custody history can outgrow what its protection
	// reserved; the budget is charged for the difference as it happens.
	return tx.ChargeProtectedGrowth(c.EvidenceID)
}

// IndexPending builds the pending index once for custody rows written
// before it existed (an earlier E03 build). It returns how many rows it
// indexed.
func IndexPending(st *store.Store) (int, error) {
	n := 0
	err := st.Update(func(tx *store.Tx) error {
		n = 0
		if tx.GetRaw(bucketMeta, "pending_index") != nil {
			return nil
		}
		var rows []Custody
		if err := tx.ForEach(bucketCustody, "", "", func(_ string, raw []byte) error {
			var c Custody
			if err := json.Unmarshal(raw, &c); err != nil {
				return err
			}
			if awaiting(c.State) && c.PendingKey == "" {
				rows = append(rows, c)
			}
			return nil
		}); err != nil {
			return err
		}
		for i := range rows {
			if err := putCustody(tx, &rows[i]); err != nil {
				return err
			}
			n++
		}
		return tx.PutRaw(bucketMeta, "pending_index", []byte("1"))
	})
	return n, err
}

// Revision is the record's current custody revision.
func (c *Custody) Revision() int { return len(c.History) }

// Manifest is the published description of one committed segment. It
// binds the segment's exact object version and ciphertext digest and the
// records it holds; record and body digests are keyed (HMAC under the
// installation's catalog MAC subkey), never plaintext digests.
type Manifest struct {
	NativeClaims []store.CustodyClaimReference `json:"native_claims,omitempty"`
	Format       string                        `json:"format"`
	SegmentID    string                        `json:"segment_id"`
	Installation string                        `json:"installation"`
	Target       string                        `json:"target"`
	Class        string                        `json:"class"`
	ObjectKey    string                        `json:"object_key"`
	VersionID    string                        `json:"version_id"`
	Size         int64                         `json:"size"`
	SHA256       string                        `json:"sha256"`
	Checksum     string                        `json:"checksum"`
	Key          keys.WrappedKey               `json:"key"`
	Records      []ManifestEntry               `json:"records"`
	SealedAt     time.Time                     `json:"sealed_at"`
}

// ManifestEntry is one record of a manifest.
type ManifestEntry struct {
	EvidenceID string                    `json:"evidence_id"`
	Identity   contract.EvidenceIdentity `json:"identity"`
	DigestMAC  string                    `json:"record_digest_mac"`
	Parts      []ManifestPart            `json:"parts"`
}

// ManifestPart is one archived part of a record.
type ManifestPart struct {
	Part string `json:"part"`
	Size int64  `json:"size"`
	MAC  string `json:"digest_mac"`
}

// Faults are test hooks at the archive's crash windows.
type Faults struct {
	AfterSeal, AfterUpload, AfterManifest, BeforeCommit func() error
	// AfterIndexedScan is a test-only transaction boundary hook.
	AfterIndexedScan func() error
	// BeforeStagingDirectorySync is a test-only cleanup boundary, outside the
	// writer after all unlink attempts and before their common durable barrier.
	BeforeStagingDirectorySync func() error
}

// Archiver runs archival for one installation.
type Archiver struct {
	st               *store.Store
	cfg              Config
	writer           objstore.Store
	reader           objstore.Store
	keys             keys.Provider
	log              *slog.Logger
	owner            string
	Faults           *Faults
	wake             chan struct{}
	indexedActive    atomic.Bool
	groupSummaries   atomic.Bool
	nativeFrames     atomic.Bool
	nativeFrameStats nativeFrameStatistics
	placements       archivePlacementCache
}

// New creates the archiver.
func New(st *store.Store, cfg Config, writer, reader objstore.Store, kp keys.Provider, log *slog.Logger) (*Archiver, error) {
	cfg = cfg.withDefaults()
	if grouped := st.GroupRetention(); grouped != nil {
		cfg.SegmentMaxRecords = min(cfg.SegmentMaxRecords, grouped.ArchivePublicationBound())
	}
	if cfg.StagingDir == "" {
		return nil, errors.New("archive: staging directory required")
	}
	if err := os.MkdirAll(cfg.StagingDir, 0o700); err != nil {
		return nil, err
	}
	if log == nil {
		log = slog.Default()
	}
	// Extend reads each committed record's custody row and queue items:
	// read them for a whole batch at once (PostgreSQL).
	st.AddPrefetcher(func(tx *store.Tx, ids []string) {
		if tx.NativeSensorAdmissionBatch() {
			return
		}
		tx.Prefetch(bucketCustody, ids)
		if !cfg.IndexedWork {
			work.Prefetch(tx, QueueCustody, ids)
			work.Prefetch(tx, QueueRecords, ids)
		}
	})
	a := &Archiver{st: st, cfg: cfg, writer: writer, reader: reader, keys: kp, log: log, owner: "archiver/" + contract.NewID("wk"), wake: make(chan struct{}, 1)}
	active := cfg.IndexedWork
	if err := st.View(func(tx *store.Tx) error {
		v := tx.GetRaw(bucketMeta, indexedWorkMarker)
		if len(v) > 0 {
			if string(v) != "1" {
				return store.ErrIntegrity
			}
			active = true
		}
		return nil
	}); err != nil {
		return nil, err
	}
	a.indexedActive.Store(active)
	if active {
		if err := st.Update(func(tx *store.Tx) error {
			if err := tx.Put(bucketMeta, indexedCursorKey, indexedCursor{}); err != nil {
				return err
			}
			if err := tx.PutRaw(bucketMeta, indexedWorkMarker, []byte("1")); err != nil {
				return err
			}
			cur, err := work.Get(tx, QueueIndexedCustody, sweepKey)
			if err != nil {
				return err
			}
			if cur == nil {
				return work.Enqueue(tx, QueueIndexedCustody, work.LaneControl, sweepKey, st.Now(), nil)
			}
			if len(cur.Payload) > 0 {
				return work.Enqueue(tx, QueueIndexedCustody, work.LaneControl, sweepKey, cur.DueAt, indexedSweep{})
			}
			return nil
		}); err != nil {
			return nil, err
		}
	}
	st.AddGroupRawRetired(func(tx *store.Tx, g *store.EvidenceGroup) error {
		item, err := work.Get(tx, QueueEvict, nativeEvictionPrefix+g.ID)
		if err != nil || item == nil {
			return err
		}
		return work.Complete(tx, *item)
	})
	st.AddGroupRawPrepare(a.prepareGroupExceptions)
	st.AddGroupExceptionMaterializer(materializeNativeCustody)
	st.AddGroupExceptionCopied(countExtractedCustody)
	return a, nil
}

// Config returns the effective configuration.
func (a *Archiver) Config() Config { return a.cfg }

// Extend is the ingest projection extender: in the record's commit
// transaction it marks the record pending, appends its first custody
// revision and queues it for archival.
func (a *Archiver) Extend(tx *store.Tx, rec *contract.ProducerRecord, evidenceID string, _ contract.TargetConfig, obs *contract.Observation) error {
	// An exchange admitted to a sealed-custody group is covered by the
	// group's authenticated membership, like a sensor record: no custody
	// row of its own and no per-record queue item.
	if group, err := tx.NativeCustodyAdmission(evidenceID, rec.Identity.Target); err != nil {
		return err
	} else if group != nil {
		if group.Identity.ArchiveClass != a.cfg.Class || group.CustodyOverdueAfter() != a.cfg.OverdueAfter {
			return fmt.Errorf("%w: archive policy differs from authenticated admission", store.ErrIntegrity)
		}
		obs.Durability.Archive = contract.ArchivePending
		tx.OnCommit(a.Wake)
		return nil
	}
	var size int64
	for _, b := range rec.Blobs {
		size += b.Size
	}
	now := a.st.Now()
	c := Custody{EvidenceID: evidenceID, Target: rec.Identity.Target, Class: a.cfg.Class, State: contract.ArchivePending, QueuedAt: now, Bytes: size,
		History: []contract.CustodyRevision{{Revision: 1, State: contract.ArchivePending, Transition: contract.CustodyQueued, At: now}}}
	if found, err := tx.Get(bucketCustody, evidenceID, &Custody{}); err != nil || found {
		return err
	}
	if a.cfg.IndexedWork {
		c.Dispatch = dispatchIndexed
	}
	if err := putCustody(tx, &c); err != nil {
		return err
	}
	obs.Durability.Archive = contract.ArchivePending
	tx.OnCommit(a.Wake)
	return a.enqueueInitial(tx, &c)
}

// ExtendSensor is Extend for sensor records (store.SensorHook): the
// envelope is the record's only part.
func (a *Archiver) ExtendSensor(tx *store.Tx, rec *contract.SensorRecord, evidenceID string, obs *contract.SensorObservation) error {
	if group, err := tx.NativeCustodyAdmission(evidenceID, rec.Identity.Target); err != nil {
		return err
	} else if group != nil {
		if group.Identity.ArchiveClass != a.cfg.Class || group.CustodyOverdueAfter() != a.cfg.OverdueAfter {
			return fmt.Errorf("%w: archive policy differs from authenticated admission", store.ErrIntegrity)
		}
		obs.Durability.Archive = contract.ArchivePending
		tx.OnCommit(a.Wake)
		return nil
	}
	now := a.st.Now()
	c := Custody{EvidenceID: evidenceID, Target: rec.Identity.Target, Class: a.cfg.Class, State: contract.ArchivePending, QueuedAt: now,
		History: []contract.CustodyRevision{{Revision: 1, State: contract.ArchivePending, Transition: contract.CustodyQueued, At: now}}}
	if found, err := tx.Get(bucketCustody, evidenceID, &Custody{}); err != nil || found {
		return err
	}
	if a.cfg.IndexedWork {
		c.Dispatch = dispatchIndexed
	}
	if err := putCustody(tx, &c); err != nil {
		return err
	}
	obs.Durability.Archive = contract.ArchivePending
	tx.OnCommit(a.Wake)
	return a.enqueueInitial(tx, &c)
}

type recordItem struct {
	Target string `json:"target"`
	Class  string `json:"class"`
	Bytes  int64  `json:"bytes"`
}

// Wake asks the archiver to look for work now.
func (a *Archiver) Wake() {
	select {
	case a.wake <- struct{}{}:
	default:
	}
}

// GetCustody returns a record's custody row.
func GetCustody(tx *store.Tx, evidenceID string) (*Custody, error) {
	if tx.Store().UsesSealedCustody() {
		native, handled, err := tx.ResolveNativeCustody(evidenceID)
		if err != nil {
			return nil, err
		}
		if handled && native != nil && !native.Ordinary {
			return &Custody{EvidenceID: native.EvidenceID, Target: native.Target, Class: native.Class, State: native.State, SegmentID: native.SegmentID, VersionID: native.VersionID, QueuedAt: native.QueuedAt, CommittedAt: native.CommittedAt, Bytes: native.Bytes, History: native.History}, nil
		}
	}
	var c Custody
	found, err := tx.Get(bucketCustody, evidenceID, &c)
	if err != nil || !found {
		return nil, err
	}
	if c.Dispatch != "" && c.Dispatch != dispatchIndexed && c.Dispatch != dispatchRetry {
		return nil, fmt.Errorf("%w: unknown archive dispatch", store.ErrIntegrity)
	}
	if c.isolationLimit() < copyBudget || c.isolationLimit() > maxCopyAttempts || c.isolationLimit()%copyBudget != 0 || c.IsolationAttempts < 0 || c.IsolationAttempts > c.isolationLimit() {
		return nil, fmt.Errorf("%w: invalid protected-copy budget", store.ErrIntegrity)
	}
	return &c, nil
}

// PrefetchCustody reads the custody rows of evidenceIDs in one round trip
// where the backend can (store.Tx.Prefetch).
func PrefetchCustody(tx *store.Tx, evidenceIDs []string) { tx.Prefetch(bucketCustody, evidenceIDs) }

// GetSegment returns a segment row.
func GetSegment(tx *store.Tx, id string) (*Segment, error) {
	var s Segment
	found, err := tx.Get(bucketSegments, id, &s)
	if err != nil || !found {
		return nil, err
	}
	return &s, nil
}

// Run archives until ctx ends: it holds the archiver lease, advances
// active segments, and seals queued records into new segments.
func (a *Archiver) Run(ctx context.Context) {
	tick := time.NewTicker(time.Second)
	defer tick.Stop()
	var lease *work.Lease
	for ctx.Err() == nil {
		if lease == nil || time.Until(lease.ExpiresAt) < 15*time.Second {
			var l work.Lease
			var err error
			if lease != nil {
				l, err = work.Renew(a.st, *lease, 30*time.Second)
			} else {
				l, err = work.Acquire(a.st, LeaseName, a.owner, 30*time.Second)
			}
			if err != nil {
				lease = nil
			} else {
				lease = &l
			}
		}
		if lease != nil {
			if err := a.Step(ctx, *lease); errors.Is(err, work.ErrLeaseLost) {
				lease = nil
			} else if err != nil && ctx.Err() == nil {
				a.log.Warn("archive step", "error", err.Error(), "group_changed_sites", store.GroupChangedSites(err))
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-a.wake:
		case <-tick.C:
		}
	}
}

// Step advances every due active segment and seals due records into new
// segments. Tests call it directly.
func (a *Archiver) Step(ctx context.Context, lease work.Lease) (result error) {
	cleanupErr, err := a.drainSegmentWork(ctx, lease)
	if err != nil {
		return errors.Join(cleanupErr, err)
	}
	result = cleanupErr
	terminal := &terminalStagingCollector{a: a, ctx: ctx, lease: lease}
	// Sealing creates and publishes new native AND indexed/legacy segments.
	// Their terminal cleanup must remain inside this Step's paid operation,
	// including when a later independent sealing candidate reports an error.
	defer func() {
		if err := ctx.Err(); err != nil {
			result = errors.Join(result, err)
			return
		}
		if errors.Is(result, work.ErrLeaseLost) {
			return
		}
		result = errors.Join(result, terminal.flush())
	}()
	if err := a.sealDue(ctx, lease, terminal); err != nil {
		return errors.Join(result, err)
	}
	var nativeErr error
	if a.st.UsesSealedCustody() {
		nativeErr = a.sealNativeDue(ctx, lease, terminal)
		if errors.Is(nativeErr, work.ErrLeaseLost) || ctx.Err() != nil {
			return errors.Join(result, nativeErr, ctx.Err())
		}
	}
	if a.indexedActive.Load() {
		return errors.Join(result, nativeErr, a.sealIndexedDue(ctx, lease, terminal))
	}
	return errors.Join(result, nativeErr)
}

// sealDue groups due queued records by target and class and creates a
// segment for each group that is full or old enough.
func (a *Archiver) sealDue(ctx context.Context, lease work.Lease, terminal *terminalStagingCollector) error {
	for {
		var groups map[string][]work.Item
		now := a.st.Now()
		if err := a.st.View(func(tx *store.Tx) error {
			items, err := work.Due(tx, QueueRecords, now, 4*a.cfg.SegmentMaxRecords)
			groups = map[string][]work.Item{}
			for _, it := range items {
				var ri recordItem
				json.Unmarshal(it.Payload, &ri)
				k := ri.Target + "\x00" + ri.Class
				groups[k] = append(groups[k], it)
			}
			return err
		}); err != nil {
			return err
		}
		sealed := false
		groupKeys := make([]string, 0, len(groups))
		for k := range groups {
			groupKeys = append(groupKeys, k)
		}
		sort.Strings(groupKeys)
		for _, k := range groupKeys {
			items := groups[k]
			var chosen []work.Item
			var bytes int64
			for _, it := range items {
				var ri recordItem
				json.Unmarshal(it.Payload, &ri)
				if len(chosen) > 0 && (len(chosen) >= a.cfg.SegmentMaxRecords || bytes+ri.Bytes > a.cfg.SegmentMaxBytes) {
					break
				}
				chosen = append(chosen, it)
				bytes += ri.Bytes
			}
			full := len(chosen) >= a.cfg.SegmentMaxRecords || bytes >= a.cfg.SegmentMaxBytes || len(chosen) < len(items)
			old := now.Sub(chosen[0].CreatedAt) >= a.cfg.SegmentMaxAge
			if !full && !old {
				continue
			}
			target, class, _ := strings.Cut(k, "\x00")
			id, err := a.claim(lease, target, class, chosen)
			if err != nil {
				return err
			}
			if err := terminal.flushFull(); err != nil {
				return err
			}
			if err := a.advanceSegment(ctx, lease, id, false, terminal); err != nil {
				if errors.Is(err, work.ErrLeaseLost) || ctx.Err() != nil {
					return err
				}
				a.log.Warn("archive segment failed; it will be retried", "segment", id, "error", err.Error())
				a.retrySegment(lease, id, err)
			}
			sealed = true
		}
		if !sealed {
			return nil
		}
	}
}

func (a *Archiver) retrySegment(lease work.Lease, id string, cause error) {
	a.summaryUpdate(func(tx *store.Tx) error {
		if err := lease.Check(tx); err != nil {
			return err
		}
		it, err := work.Get(tx, QueueSegments, id)
		if err != nil || it == nil {
			return err
		}
		return work.Retry(tx, *it, a.st.Now().Add(work.Backoff(it.Attempts)), cause.Error())
	})
}

// claim moves queued records into a new segment row (state building) and
// queues the segment's own work item, in one transaction.
func (a *Archiver) claim(lease work.Lease, target, class string, items []work.Item) (string, error) {
	id := contract.NewID("sg")
	err := a.summaryUpdate(func(tx *store.Tx) error {
		if err := lease.Check(tx); err != nil {
			return err
		}
		seg := Segment{ID: id, Target: target, Class: class, State: StateBuilding, ObjectKey: "seg/" + id + ".dsa", ManifestKey: "manifests/" + id + ".json", CreatedAt: a.st.Now()}
		keys := make([]string, len(items))
		for i, it := range items {
			keys[i] = it.Key
		}
		work.Prefetch(tx, QueueRecords, keys)
		tx.Prefetch(bucketCustody, keys)
		// Once protected data has an isolated object, later repairs keep it
		// isolated too. Leave other queued items for the next segment.
		for i, it := range items {
			c, err := GetCustody(tx, it.Key)
			if err != nil {
				return err
			}
			if c != nil && c.Isolated {
				if i == 0 {
					items = items[:1]
				} else {
					items = items[:i]
				}
				break
			}
		}
		for _, it := range items {
			seg.Entries = append(seg.Entries, it.Key)
			if err := work.Complete(tx, it); err != nil {
				return err
			}
			c, err := GetCustody(tx, it.Key)
			if err != nil {
				return err
			}
			if c != nil {
				c.SegmentID = id
				if err := putCustody(tx, c); err != nil {
					return err
				}
			}
		}
		if err := a.indexSegmentMembers(tx, &seg); err != nil {
			return err
		}
		if err := tx.Put(bucketSegments, id, seg); err != nil {
			return err
		}
		if err := tx.PutRaw(bucketActive, id, nil); err != nil {
			return err
		}
		return work.Enqueue(tx, QueueSegments, work.LaneBulk, id, a.st.Now(), nil)
	})
	return id, err
}

// putSegmentChecking records a segment and asks custody reconciliation to
// check the local copies of records its build skipped.
func (a *Archiver) putSegmentChecking(lease work.Lease, seg *Segment, skipped []string) error {
	if err := a.refreshSegmentMembers(seg); err != nil {
		return err
	}
	return a.summaryUpdate(func(tx *store.Tx) error {
		if err := lease.Check(tx); err != nil {
			return err
		}
		for _, ev := range skipped {
			if err := work.Enqueue(tx, QueueCustody, work.LaneControl, ev, a.st.Now(), custodyCheck{Local: true}); err != nil {
				return err
			}
		}
		return tx.Put(bucketSegments, seg.ID, seg)
	})
}

func (a *Archiver) putSegment(lease work.Lease, seg *Segment) error {
	return a.summaryUpdate(func(tx *store.Tx) error {
		if err := lease.Check(tx); err != nil {
			return err
		}
		return tx.Put(bucketSegments, seg.ID, seg)
	})
}

func (a *Archiver) stagingPath(id string) string { return filepath.Join(a.cfg.StagingDir, id+".dsa") }

func fault(f func() error) error {
	if f != nil {
		return f()
	}
	return nil
}

// advance moves one segment through its states until committed or an
// error stops it (the caller retries later from the recorded state).
func (a *Archiver) advance(ctx context.Context, lease work.Lease, id string) error {
	return a.advanceSegment(ctx, lease, id, true, nil)
}

// Step callers defer scratch cleanup so all terminal segments can share one
// bounded barrier. Direct callers retain the single-segment owned operation.
func (a *Archiver) advanceSegment(ctx context.Context, lease work.Lease, id string, cleanup bool, terminal *terminalStagingCollector) error {
	for {
		var seg *Segment
		var terminalWork *work.Item
		if err := a.st.View(func(tx *store.Tx) error {
			var err error
			seg, err = GetSegment(tx, id)
			if err != nil {
				return err
			}
			if (cleanup || terminal != nil) && seg != nil && (seg.State == StateCommitted || seg.State == StateConflict) {
				terminalWork, err = work.Get(tx, QueueSegments, id)
			}
			return err
		}); err != nil {
			return err
		}
		if seg == nil {
			return fmt.Errorf("archive segment %s is not in the catalog", id)
		}
		var err error
		switch seg.State {
		case StateBuilding:
			err = a.build(ctx, lease, seg)
		case StateSealed, StateUploading:
			err = a.upload(ctx, lease, seg)
		case StateUploaded:
			err = a.commit(ctx, lease, seg)
		case StateCommitted, StateConflict:
			a.placements.forget(id)
			// Custody publication is terminal, but its existing active/work
			// markers remain the durable local-cleanup obligation. A no-work
			// observation still has no consequence to authorize or commit.
			if terminalWork == nil {
				return nil
			}
			if terminal != nil {
				return terminal.add(*terminalWork)
			}
			if !cleanup {
				return nil
			}
			return a.cleanupTerminalStaging(ctx, lease, []work.Item{*terminalWork})
		default:
			return fmt.Errorf("archive segment %s in unknown state %q", id, seg.State)
		}
		if err != nil {
			return err
		}
	}
}

// build writes the segment file (fresh payload key, verified local bytes),
// syncs it and records it sealed.
func (a *Archiver) build(ctx context.Context, lease work.Lease, seg *Segment) error {
	if seg.MemberIndex != 0 {
		if err := a.st.View(func(tx *store.Tx) error { return ValidateMemberIndex(tx, seg) }); err != nil {
			return err
		}
	}
	path := a.stagingPath(seg.ID)
	os.Remove(path)
	h := segment.Header{SegmentID: seg.ID, Installation: a.st.Installation(), Target: seg.Target, Class: seg.Class, CreatedAt: seg.CreatedAt.Truncate(time.Hour)}
	dek, wrapped, err := a.keys.GenerateDataKey(ctx, h.Binding())
	if err != nil {
		return err
	}
	h.Key = wrapped
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	fail := func(err error) error { f.Close(); os.Remove(path); return err }
	// Frames are small (one per part for small bodies): buffered, a segment
	// of thousands of records is written in a few large writes.
	bw := bufio.NewWriterSize(f, 1<<20)
	w, err := segment.NewWriter(bw, h, dek)
	clear(dek)
	if err != nil {
		return fail(err)
	}
	var entries []string
	skipped := append([]SkippedRecord(nil), seg.Skipped...)
	var plain int64
	var prepared map[string]store.EnvelopeResult
	for i, ev := range seg.Entries {
		if i%32 == 0 {
			var err error
			prepared, err = a.st.RecordEnvelopeBatchPlaced(seg.Entries[i:min(i+32, len(seg.Entries))], a.placements.get(seg.ID))
			if err != nil {
				return fail(err)
			}
		}
		item := prepared[ev]
		n, err := a.addPreparedRecord(w, ev, item.Bytes, item.Err, a.placements.get(seg.ID))
		if errors.Is(err, errSkip) {
			if seg.MemberIndex == 2 {
				f.Close()
				os.Remove(path)
				return a.failNativeBuild(lease, seg, ev, "no committed copy exists and local envelope failed verification")
			}
			skipped = append(skipped, SkippedRecord{EvidenceID: ev, Reason: err.Error()})
			continue
		}
		var bad *corruptRecord
		if errors.As(err, &bad) {
			if seg.MemberIndex == 2 {
				f.Close()
				os.Remove(path)
				return a.failNativeBuild(lease, seg, ev, "no committed copy exists and local body failed verification")
			}
			// Rebuild without the record (recorded as skipped first).
			f.Close()
			os.Remove(path)
			seg.Skipped = append(skipped, SkippedRecord{EvidenceID: ev, Reason: "local body failed verification"})
			var kept []string
			for _, e := range seg.Entries {
				if e != ev {
					kept = append(kept, e)
				}
			}
			seg.Entries = kept
			if err := a.putSegmentChecking(lease, seg, []string{ev}); err != nil {
				return err
			}
			return nil // advance builds again from the updated row
		}
		if err != nil {
			return fail(err)
		}
		entries = append(entries, ev)
		plain += n
	}
	sum, err := w.Close()
	if err == nil {
		err = bw.Flush()
	}
	if err != nil {
		return fail(err)
	}
	if err := durable.SyncFiles([]*os.File{f}); err != nil {
		return fail(err)
	}
	f.Close()
	if err := durable.SyncDirs([]string{a.cfg.StagingDir}); err != nil {
		return err
	}
	var newlySkipped []string
	for _, sk := range skipped[len(seg.Skipped):] {
		newlySkipped = append(newlySkipped, sk.EvidenceID)
	}
	raw, _ := hex.DecodeString(sum.SHA256)
	now := a.st.Now()
	seg.State, seg.Entries, seg.Skipped, seg.Size, seg.Key, seg.SealedAt, seg.Bytes = StateSealed, entries, skipped, sum.Size, &wrapped, &now, plain
	seg.SHA256 = base64.StdEncoding.EncodeToString(raw)
	seg.Checksum = seg.SHA256
	seg.Parts = nil
	if seg.Size > a.cfg.MultipartThreshold {
		parts, err := partDigests(path, a.cfg.PartSize)
		if err != nil {
			return err
		}
		seg.Parts = parts
		var ds [][]byte
		for _, p := range parts {
			d, _ := base64.StdEncoding.DecodeString(p.SHA256)
			ds = append(ds, d)
		}
		seg.Checksum = objstore.CompositeChecksum(ds)
	}
	if err := a.putSegmentChecking(lease, seg, newlySkipped); err != nil {
		return err
	}
	return fault(a.faults().AfterSeal)
}

func (a *Archiver) faults() *Faults {
	if a.Faults == nil {
		return &Faults{}
	}
	return a.Faults
}

var errSkip = errors.New("local bytes unavailable")

// corruptRecord is a record whose body failed verification after its
// entry was started.
type corruptRecord struct {
	evidenceID string
	err        error
}

func (c *corruptRecord) Error() string {
	return fmt.Sprintf("record %s failed verification while archiving: %v", c.evidenceID, c.err)
}

// addRecord writes a record's verified envelope and bodies.
func (a *Archiver) addRecord(w *segment.Writer, evidenceID string) (int64, error) {
	var env []byte
	err := a.st.View(func(tx *store.Tx) error {
		var err error
		env, err = tx.RecordEnvelope(evidenceID)
		return err
	})
	return a.addPreparedRecord(w, evidenceID, env, err, store.ArchivePlacements{})
}
func (a *Archiver) addPreparedRecord(w *segment.Writer, evidenceID string, env []byte, err error, hints store.ArchivePlacements) (int64, error) {
	if err != nil {
		if errors.Is(err, os.ErrNotExist) || errors.Is(err, store.ErrIntegrity) {
			return 0, fmt.Errorf("%w: envelope: %v", errSkip, err)
		}
		return 0, err
	}
	var rec contract.ProducerRecord
	if err := json.Unmarshal(env, &rec); err != nil {
		return 0, fmt.Errorf("%w: envelope decode", errSkip)
	}
	// Bodies are verified as they are read; a body that fails makes the
	// whole record unarchivable (it is never archived partly).
	n := int64(len(env))
	if _, err := w.Add(evidenceID, "envelope", bytes.NewReader(env)); err != nil {
		return 0, err
	}
	for _, b := range rec.Blobs {
		// The record was just read and authenticated: its bodies are
		// opened from it, beside its row, without reading it again.
		r, err := a.st.OpenRecordBody(evidenceID, b.Part, &rec, hints)
		if err != nil {
			return 0, fmt.Errorf("%w: %s: %v", errSkip, b.Part, err)
		}
		_, err = w.Add(evidenceID, b.Part, r)
		r.Close()
		if err != nil {
			if errors.Is(err, store.ErrIntegrity) {
				// Part of the entry is already written: the segment is
				// rebuilt without this record.
				return 0, &corruptRecord{evidenceID: evidenceID, err: err}
			}
			return 0, err
		}
		if !r.Verified() {
			return 0, fmt.Errorf("record %s body %s did not verify", evidenceID, b.Part)
		}
		n += b.Size
	}
	return n, nil
}

func partDigests(path string, partSize int64) ([]PartInfo, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var parts []PartInfo
	for n := 1; ; n++ {
		h := sha256.New()
		m, err := io.Copy(h, io.LimitReader(f, partSize))
		if err != nil {
			return nil, err
		}
		if m == 0 {
			break
		}
		parts = append(parts, PartInfo{Number: n, Size: m, SHA256: base64.StdEncoding.EncodeToString(h.Sum(nil))})
		if m < partSize {
			break
		}
	}
	return parts, nil
}

// upload creates the object conditionally (single PUT or multipart),
// adopting an existing object only if it is exactly this segment.
func (a *Archiver) upload(ctx context.Context, lease work.Lease, seg *Segment) error {
	// The object may already exist: a previous attempt's response was lost.
	if v, err := a.writer.Head(ctx, seg.ObjectKey, ""); err == nil {
		return a.adoptOrConflict(lease, seg, v)
	} else if !errors.Is(err, objstore.ErrNotFound) {
		return err
	}
	f, err := os.Open(a.stagingPath(seg.ID))
	if errors.Is(err, os.ErrNotExist) {
		// Sealed but the local file is gone and nothing was uploaded:
		// build it again.
		seg.State = StateBuilding
		return a.putSegment(lease, seg)
	}
	if err != nil {
		return err
	}
	defer f.Close()
	if sum, err := fileSHA256(f); err != nil || sum != seg.SHA256 {
		seg.State = StateBuilding
		if perr := a.putSegment(lease, seg); perr != nil {
			return perr
		}
		return fmt.Errorf("staged segment %s does not match its sealed digest; rebuilding", seg.ID)
	}
	var v objstore.Version
	if len(seg.Parts) == 0 {
		v, err = a.writer.PutIfAbsent(ctx, seg.ObjectKey, io.NewSectionReader(f, 0, seg.Size), seg.Size, seg.Checksum)
	} else {
		v, err = a.multipart(ctx, lease, seg, f)
	}
	if errors.Is(err, objstore.ErrExists) {
		cur, herr := a.writer.Head(ctx, seg.ObjectKey, "")
		if herr != nil {
			return herr
		}
		return a.adoptOrConflict(lease, seg, cur)
	}
	if err != nil {
		return err
	}
	if err := fault(a.faults().AfterUpload); err != nil {
		return err
	}
	return a.recordUploaded(lease, seg, v)
}

func (a *Archiver) multipart(ctx context.Context, lease work.Lease, seg *Segment, f *os.File) (objstore.Version, error) {
	var have map[int]objstore.Part
	if seg.UploadID != "" {
		parts, err := a.writer.ListParts(ctx, seg.ObjectKey, seg.UploadID)
		switch {
		case err == nil:
			have = map[int]objstore.Part{}
			for _, p := range parts {
				have[p.Number] = p
			}
		case errors.Is(err, objstore.ErrNotFound):
			seg.UploadID = "" // completed or aborted: start again (the Head above saw no object)
		default:
			return objstore.Version{}, err
		}
	}
	if seg.UploadID == "" {
		id, err := a.writer.CreateUpload(ctx, seg.ObjectKey)
		if err != nil {
			return objstore.Version{}, err
		}
		seg.UploadID, seg.State = id, StateUploading
		if err := a.putSegment(lease, seg); err != nil {
			return objstore.Version{}, err
		}
		have = map[int]objstore.Part{}
	}
	var parts []objstore.Part
	var off int64
	for _, pi := range seg.Parts {
		if p, ok := have[pi.Number]; ok && p.Checksum == pi.SHA256 && p.Size == pi.Size {
			parts = append(parts, p)
			off += pi.Size
			continue
		}
		p, err := a.writer.UploadPart(ctx, seg.ObjectKey, seg.UploadID, pi.Number, io.NewSectionReader(f, off, pi.Size), pi.Size, pi.SHA256)
		if err != nil {
			return objstore.Version{}, err
		}
		parts = append(parts, p)
		off += pi.Size
	}
	return a.writer.CompleteUpload(ctx, seg.ObjectKey, seg.UploadID, parts)
}

func fileSHA256(f *os.File) (string, error) {
	h := sha256.New()
	if _, err := io.Copy(h, io.NewSectionReader(f, 0, 1<<62)); err != nil {
		return "", err
	}
	return base64.StdEncoding.EncodeToString(h.Sum(nil)), nil
}

// adoptOrConflict adopts an existing object that is exactly this segment
// (same size and checksum); anything else is a conflict: the object is
// left alone and the segment's records are sealed again under a new ID.
func (a *Archiver) adoptOrConflict(lease work.Lease, seg *Segment, v objstore.Version) error {
	if seg.State == StateBuilding || seg.SHA256 == "" {
		return a.conflict(lease, seg, "an object exists at the key of a segment that was never sealed")
	}
	if v.Size == seg.Size && v.Checksum == seg.Checksum {
		return a.recordUploaded(lease, seg, v)
	}
	return a.conflict(lease, seg, fmt.Sprintf("the object at %s has size %d and checksum %s, not the sealed segment's", seg.ObjectKey, v.Size, v.Checksum))
}

func (a *Archiver) conflict(lease work.Lease, seg *Segment, why string) error {
	a.log.Error("archive segment conflict; its records are archived again under a new segment", "segment", seg.ID, "reason", why)
	return a.summaryUpdate(func(tx *store.Tx) error {
		if err := lease.Check(tx); err != nil {
			return err
		}
		cur, err := GetSegment(tx, seg.ID)
		if err != nil || cur == nil {
			return err
		}
		if cur.State == StateCommitted || cur.State == StateConflict {
			return nil
		}
		if cur.MemberIndex == 2 {
			return a.conflictNativeSegment(tx, lease, cur, why)
		}
		cur.State, cur.Conflict = StateConflict, why
		if cur.IsolatedCopy != nil {
			c, err := GetCustody(tx, cur.IsolatedCopy.EvidenceID)
			if err != nil {
				return err
			}
			if c != nil && c.ReplacementSegment == cur.ID {
				c.ReplacementSegment = ""
				needs, err := tx.GroupNeedsRaw(c.EvidenceID)
				if err != nil {
					return err
				}
				g, err := tx.EvidenceGroup(cur.IsolatedCopy.Group)
				if err != nil {
					return err
				}
				if needs && g != nil && g.RawRetiredAt == nil && c.State == contract.ArchiveCommitted && c.SegmentID == cur.IsolatedCopy.SegmentID && c.VersionID == cur.IsolatedCopy.VersionID && c.IsolationAttempts < c.isolationLimit() {
					next, err := a.queueIsolatedCopy(tx, g.ID, c)
					if err != nil {
						return err
					}
					cur.ReplacedBy = next
				} else if err := putCustody(tx, c); err != nil {
					return err
				}
			}
			return tx.Put(bucketSegments, cur.ID, cur)
		}
		for _, ev := range append(append([]string{}, cur.Entries...), skippedIDs(cur.Skipped)...) {
			c, err := GetCustody(tx, ev)
			if err != nil {
				return err
			}
			if c == nil || c.State == contract.ArchiveCommitted || c.SegmentID != cur.ID {
				continue
			}
			c.SegmentID = ""
			if c.Dispatch != "" {
				c.Dispatch = dispatchRetry
			}
			if err := putCustody(tx, c); err != nil {
				return err
			}
			if err := work.Enqueue(tx, QueueRecords, work.LaneBulk, ev, a.st.Now(), recordItem{Target: c.Target, Class: c.Class, Bytes: c.Bytes}); err != nil {
				return err
			}
		}
		return tx.Put(bucketSegments, cur.ID, cur)
	})
}

func skippedIDs(s []SkippedRecord) []string {
	var out []string
	for _, r := range s {
		out = append(out, r.EvidenceID)
	}
	return out
}

func (a *Archiver) recordUploaded(lease work.Lease, seg *Segment, v objstore.Version) error {
	if v.VersionID == "" {
		return errors.New("the store returned no version ID; exact-version commitment needs a versioned bucket")
	}
	now := a.st.Now()
	seg.State, seg.VersionID, seg.UploadedAt = StateUploaded, v.VersionID, &now
	return a.putSegment(lease, seg)
}

// commit proves the commitment, publishes the manifest and marks the
// segment's records remote_committed.
func (a *Archiver) commit(ctx context.Context, lease work.Lease, seg *Segment) error {
	// 1. The exact version has the sealed size and checksum.
	v, err := a.reader.Head(ctx, seg.ObjectKey, seg.VersionID)
	if err != nil {
		return fmt.Errorf("commitment check: %w", err)
	}
	if v.Size != seg.Size || v.Checksum != seg.Checksum {
		return a.conflict(lease, seg, "the stored version does not match the sealed segment")
	}
	// 2. The stored version is readable and its index decrypts and lists
	// exactly the segment's records.
	ra := objstore.ReaderAt{Ctx: ctx, Store: a.reader, Key: seg.ObjectKey, VersionID: seg.VersionID, Size: seg.Size}
	opened, err := segment.Open(ctx, ra, seg.Size, segment.Expect{SegmentID: seg.ID, Installation: a.st.Installation(), Target: seg.Target, Class: seg.Class}, a.keys.Unwrap)
	if err != nil {
		return fmt.Errorf("commitment check: %w", err)
	}
	inIndex := map[string]bool{}
	for _, e := range opened.Entries() {
		inIndex[e.EvidenceID] = true
	}
	if seg.IsolatedCopy != nil && (len(inIndex) != 1 || !inIndex[seg.IsolatedCopy.EvidenceID]) {
		return a.conflict(lease, seg, "isolated protected copy has unrelated or missing evidence")
	}
	for _, ev := range seg.Entries {
		if !inIndex[ev] {
			return a.conflict(lease, seg, "the stored segment's index lacks record "+ev)
		}
	}
	// 3. The manifest is published and read back byte for byte.
	manifest, err := a.manifest(seg, opened)
	if err != nil {
		return err
	}
	mv, err := a.writer.PutIfAbsent(ctx, seg.ManifestKey, bytes.NewReader(manifest), int64(len(manifest)), objstore.Checksum(manifest))
	if errors.Is(err, objstore.ErrExists) {
		mv, err = a.writer.Head(ctx, seg.ManifestKey, "")
	}
	if err != nil {
		return err
	}
	back, err := a.reader.GetRange(ctx, seg.ManifestKey, mv.VersionID, 0, int64(len(manifest))+1)
	if err != nil {
		return err
	}
	got, err := io.ReadAll(back)
	back.Close()
	if err != nil {
		return err
	}
	if !bytes.Equal(got, manifest) {
		return a.conflict(lease, seg, "the manifest at "+seg.ManifestKey+" differs from this segment's")
	}
	if err := fault(a.faults().AfterManifest); err != nil {
		return err
	}
	if err := fault(a.faults().BeforeCommit); err != nil {
		return err
	}
	if seg.MemberIndex == 2 {
		if len(inIndex) != len(seg.Entries) {
			return fmt.Errorf("%w: native object has unrelated records", store.ErrIntegrity)
		}
		return a.publishNativeSegment(ctx, lease, seg, mv.VersionID, manifest)
	}
	// 4. One transaction commits the segment and its records' custody.
	sum := sha256.Sum256(manifest)
	var trace *SegmentTrace
	err = a.measuredSummaryUpdate(writerdiag.PhaseArchivePublishCommitted, writerdiag.PhaseArchivePublishFailed, func(tx *store.Tx) error {
		trace = nil
		if err := lease.Check(tx); err != nil {
			return err
		}
		cur, err := GetSegment(tx, seg.ID)
		if err != nil || cur == nil || cur.State != StateUploaded {
			return err
		}
		now := a.st.Now()
		cur.State, cur.CommittedAt, cur.ManifestVer, cur.ManifestSum = StateCommitted, &now, mv.VersionID, hex.EncodeToString(sum[:])
		if cur.IsolatedCopy != nil {
			return a.publishIsolatedCopy(tx, cur, seg, mv.VersionID, hex.EncodeToString(sum[:]))
		}
		frames, err := a.planNativeFrames(tx, cur, now)
		if err != nil {
			return err
		}
		if err := tx.Put(bucketSegments, cur.ID, cur); err != nil {
			return err
		}
		// Bound read-cache memory while keeping the whole segment's publication
		// atomic. Resetting cached snapshot values preserves writes, counters,
		// rollback state and locks; every chunk remains in this transaction.
		const commitReadChunk = 256
		for offset := 0; offset < len(cur.Entries); offset += commitReadChunk {
			ids := cur.Entries[offset:min(offset+commitReadChunk, len(cur.Entries))]
			endPrefetch := writerdiag.Begin(writerdiag.ClassArchive, writerdiag.PhaseArchivePublishPrefetch)
			if frames == nil {
				tx.DiscardReadCache()
				tx.PrefetchArchivePlacements(ids, a.placements.get(cur.ID))
				tx.PrefetchArchiveState(ids)
				tx.Prefetch(bucketCustody, ids)
				work.Prefetch(tx, QueueCustody, ids)
			}
			endPrefetch()
			if err := func() error {
				defer writerdiag.Begin(writerdiag.ClassArchive, writerdiag.PhaseArchivePublishMembers)()
				for _, ev := range ids {
					var c *Custody
					var err error
					member, prepared := nativePublicationMember{}, false
					if frames != nil {
						member, prepared = frames.members[ev]
					}
					if prepared {
						c = member.custody
					} else {
						c, err = GetCustody(tx, ev)
					}
					if err != nil {
						return err
					}
					if c == nil {
						return errSegmentSuperseded
					}
					if c.EvidenceID != ev || c.Target != cur.Target || c.Class != cur.Class {
						return store.ErrIntegrity
					}
					if c.SegmentID != cur.ID {
						return errSegmentSuperseded
					}
					if c.State == contract.ArchiveCommitted {
						return store.ErrIntegrity
					}
					transition := contract.CustodyCommitted
					if c.State == contract.ArchiveOverdue || c.State == contract.ArchiveLost {
						transition = contract.CustodyRecovered
					}
					if trace == nil {
						trace = &SegmentTrace{SegmentID: cur.ID, Target: cur.Target, Class: cur.Class, PlaintextBytes: cur.Bytes, ObjectBytes: cur.Size, ManifestBytes: len(manifest),
							Parts: len(cur.Parts), FirstQueuedAt: c.QueuedAt, LastQueuedAt: c.QueuedAt, CreatedAt: cur.CreatedAt, CommittedAt: now}
						if cur.SealedAt != nil {
							trace.SealedAt = *cur.SealedAt
						}
						if cur.UploadedAt != nil {
							trace.UploadedAt = *cur.UploadedAt
						}
					}
					trace.Records++
					if c.QueuedAt.Before(trace.FirstQueuedAt) {
						trace.FirstQueuedAt = c.QueuedAt
					}
					if c.QueuedAt.After(trace.LastQueuedAt) {
						trace.LastQueuedAt = c.QueuedAt
					}
					if prepared {
						if c.Revision()+1 != member.revision.Revision {
							return store.ErrIntegrity
						}
						err = appendRevisionValue(tx, c, member.revision, false)
					} else {
						err = appendRevision(tx, c, contract.ArchiveCommitted, transition, cur.ID, "")
					}
					if err != nil {
						return err
					}
					c.VersionID, c.CommittedAt = cur.VersionID, &now
					if err := putCustody(tx, c); err != nil {
						return err
					}
					if prepared {
						frame := frames.frames[member.frame]
						if frame.first == ev {
							if err := tx.AppendCompleteCustodyFrame(cur.Target, frame.group, frame.changes); err != nil {
								return err
							}
						}
					}
					if it, err := work.Get(tx, QueueCustody, ev); err != nil {
						return err
					} else if it != nil {
						if err := work.Complete(tx, *it); err != nil {
							return err
						}
					}
					if a.cfg.EvictLocalAfter > 0 {
						if err := work.Enqueue(tx, QueueEvict, work.LaneBulk, ev, now.Add(a.cfg.EvictLocalAfter), nil); err != nil {
							return err
						}
					}
				}
				return nil
			}(); err != nil {
				return err
			}
		}
		for _, sk := range cur.Skipped {
			// Unarchivable records are queued again; custody reconciliation
			// (overdue, then lost with evidence) reports them.
			c, err := GetCustody(tx, sk.EvidenceID)
			if err != nil || c == nil {
				return err
			}
			if c.State == contract.ArchiveLost || c.State == contract.ArchiveCommitted || c.SegmentID != cur.ID {
				continue
			}
			c.SegmentID = ""
			if c.Dispatch != "" {
				c.Dispatch = dispatchRetry
			}
			if err := putCustody(tx, c); err != nil {
				return err
			}
			if err := work.Enqueue(tx, QueueRecords, work.LaneBulk, sk.EvidenceID, now.Add(work.Backoff(3)), recordItem{Target: c.Target, Class: c.Class, Bytes: c.Bytes}); err != nil {
				return err
			}
		}
		a.nativeFramesPublished(tx, frames)
		return nil
	})
	if errors.Is(err, errSegmentSuperseded) {
		// The failed publication transaction has rolled back in full. Recheck
		// the current lease/segment and retire the old job, requeuing ONLY the
		// members it still owns. Never overwrite the reconciler's new work.
		return a.conflict(lease, seg, "member was requeued or reassigned before publication")
	}
	if err == nil && trace != nil && a.cfg.Trace != nil {
		a.cfg.Trace(*trace)
	}
	return err
}

// appendRevision appends a custody revision, updates the record's
// projected archive state and appends a custody.changed event.
func appendRevision(tx *store.Tx, c *Custody, state, transition, segmentID, reason string) error {
	rev := contract.CustodyRevision{Revision: c.Revision() + 1, State: state, Transition: transition, At: tx.Store().Now(), SegmentID: segmentID, Reason: reason}
	if len(rev.Reason) > 256 {
		rev.Reason = rev.Reason[:256]
	}
	return appendRevisionValue(tx, c, rev, true)
}

func appendRevisionValue(tx *store.Tx, c *Custody, rev contract.CustodyRevision, emit bool) error {
	if detached, err := materializeNativeCustody(tx, c.EvidenceID); err != nil {
		return err
	} else if detached {
		current, err := GetCustody(tx, c.EvidenceID)
		if err != nil {
			return err
		}
		if current == nil {
			return store.ErrIntegrity
		}
		c.LegacyCounted = current.LegacyCounted
		c.PendingKey = current.PendingKey
		c.Dispatch = current.Dispatch
	}
	state, transition := rev.State, rev.Transition
	if exceptional(c.State) {
		if err := tx.DeleteRelated(bucketExceptions, exceptionKey(c.Target, c.State, c.EvidenceID), bucketCustody, c.EvidenceID); err != nil {
			return err
		}
	}
	if exceptional(state) {
		if err := tx.PutRelatedRaw(bucketExceptions, exceptionKey(c.Target, state, c.EvidenceID), bucketCustody, c.EvidenceID, nil); err != nil {
			return err
		}
	}
	if transition != contract.CustodyCommitted {
		// Overdue, loss and requeuing can invalidate active controls citing
		// the record (docs/e03-custody-contract.md section 9).
		if err := work.Enqueue(tx, work.QueueRevalidate, work.LaneControl, c.Target, tx.Store().Now(), nil); err != nil {
			return err
		}
	}
	c.History = append(c.History, rev)
	c.State = state
	if err := tx.SetArchiveState(c.EvidenceID, state); err != nil {
		return err
	}
	if !emit {
		return nil
	}
	data, err := json.Marshal(contract.CustodyEventData{EvidenceID: c.EvidenceID, CustodyRevision: rev})
	if err != nil {
		return err
	}
	eventType := contract.EventCustodyChanged
	if sensor, err := tx.IsSensorRecord(c.EvidenceID); err != nil {
		return err
	} else if sensor {
		// Sensor records' custody changes are opt-in (E05), like their
		// records, so an E01-E04 client never meets a sensor evidence ID.
		eventType = contract.EventSensorCustody
		if _, handled, err := tx.AppendGroupCustodyChange(c.Target, c.EvidenceID, rev); err != nil {
			return err
		} else if handled {
			return nil
		}
	}
	event, err := tx.AppendEvent(contract.Event{Type: eventType, Target: c.Target, Subject: contract.Subject{Kind: "observation", ID: c.EvidenceID}, Data: data})
	if err != nil {
		return err
	}
	return tx.GroupJournalDependency(c.EvidenceID, event.Sequence)
}

func exceptional(state string) bool {
	return state == contract.ArchiveOverdue || state == contract.ArchiveLost
}

func exceptionKey(target, state, evidenceID string) string {
	return target + "\x00" + state + "\x00" + evidenceID
}

// AppendRevision is appendRevision for the custody reconciler.
func AppendRevision(tx *store.Tx, c *Custody, state, transition, segmentID, reason string) error {
	if err := appendRevision(tx, c, state, transition, segmentID, reason); err != nil {
		return err
	}
	return putCustody(tx, c)
}

// manifest builds the segment's manifest from the catalog and the
// verified index.
func (a *Archiver) manifest(seg *Segment, opened *segment.Segment) ([]byte, error) {
	m := Manifest{Format: ManifestFormat, SegmentID: seg.ID, Installation: a.st.Installation(), Target: seg.Target, Class: seg.Class, ObjectKey: seg.ObjectKey,
		VersionID: seg.VersionID, Size: seg.Size, SHA256: seg.SHA256, Checksum: seg.Checksum, Key: *seg.Key, SealedAt: *seg.SealedAt}
	if seg.MemberIndex == 2 {
		m.Format = "drost.sentry.archive-manifest.v2"
		m.NativeClaims = append([]store.CustodyClaimReference(nil), seg.NativeClaims...)
	}
	byRecord := map[string][]segment.Entry{}
	for _, e := range opened.Entries() {
		byRecord[e.EvidenceID] = append(byRecord[e.EvidenceID], e)
	}
	err := a.st.View(func(tx *store.Tx) error {
		// A read is run again on a fresh snapshot if a group slot it had
		// not read yet was retired under it (Store.View): start over.
		m.Records = m.Records[:0]
		// Use only the same validated positive placements as build/publication.
		// Eviction, restart or a changed history keeps exhaustive fallback.
		tx.PrefetchArchivePlacements(seg.Entries, a.placements.get(seg.ID))
		tx.PrefetchRecordFacts(seg.Entries)
		for _, ev := range seg.Entries {
			mac, _, err := tx.RecordDigestMAC(ev)
			if err != nil {
				return err
			}
			identity, _, _, err := tx.RecordIdentity(ev)
			if err != nil {
				return err
			}
			me := ManifestEntry{EvidenceID: ev, Identity: identity, DigestMAC: mac}
			for _, e := range byRecord[ev] {
				me.Parts = append(me.Parts, ManifestPart{Part: e.Part, Size: e.Size, MAC: a.st.MAC([]byte("archive-part"), []byte(ev), []byte(e.Part), []byte(e.SHA256))})
			}
			m.Records = append(m.Records, me)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return json.Marshal(m)
}

// Recover queues every active segment for another step (at start).
func (a *Archiver) Recover() (int, error) {
	n := 0
	err := a.summaryUpdate(func(tx *store.Tx) error {
		n = 0
		return tx.ForEach(bucketActive, "", "", func(k string, _ []byte) error {
			n++
			return work.Enqueue(tx, QueueSegments, work.LaneBulk, k, a.st.Now(), nil)
		})
	})
	if err != nil {
		return n, err
	}
	recovered, err := a.recoverTerminalStaging()
	return n + recovered, err
}

// CleanupUploads aborts incomplete multipart uploads under the archive's
// own seg/ prefix that no active segment records (orphans of crashed
// attempts). Uploads of other prefixes are never touched.
func (a *Archiver) CleanupUploads(ctx context.Context) (int, error) {
	ups, err := a.writer.ListUploads(ctx, "seg/")
	if err != nil {
		return 0, err
	}
	n := 0
	for _, u := range ups {
		id := strings.TrimSuffix(strings.TrimPrefix(u.Key, "seg/"), ".dsa")
		var keep bool
		if err := a.st.View(func(tx *store.Tx) error {
			seg, err := GetSegment(tx, id)
			keep = seg != nil && seg.UploadID == u.UploadID && seg.State != StateCommitted && seg.State != StateConflict
			return err
		}); err != nil {
			return n, err
		}
		if keep {
			continue
		}
		if err := a.writer.AbortUpload(ctx, u.Key, u.UploadID); err != nil && !errors.Is(err, objstore.ErrNotFound) {
			return n, err
		}
		n++
	}
	return n, nil
}

// Stats summarizes archival for health and measurements.
type Stats struct {
	Pending       int           `json:"pending_records"`
	OldestPending time.Duration `json:"oldest_pending_ns"`
	Active        int           `json:"active_segments"`
	Committed     int           `json:"committed_segments"`
	Conflicts     int           `json:"conflict_segments"`
}

// pendingOverview computes pending statistics from the pending index and
// native sealed groups. The ordinary count is a lower bound at its limit.
func pendingOverview(tx *store.Tx, now time.Time, limit int) (Stats, error) {
	var st Stats
	err := tx.ForEach(bucketPending, "", "", func(key string, _ []byte) error {
		if st.Pending == 0 {
			queued, err := pendingTime(key)
			if err != nil {
				return err
			}
			st.OldestPending = max(0, now.Sub(queued))
		}
		if st.Pending++; st.Pending >= limit {
			return store.ErrStop
		}
		return nil
	})
	if err != nil && err != store.ErrStop {
		return st, err
	}
	return addNativePendingOverview(tx, now, st)
}

func addNativePendingOverview(tx *store.Tx, now time.Time, st Stats) (Stats, error) {
	if tx.Store().UsesSealedCustody() {
		pending, oldest, err := tx.NativeCustodyOverview(now)
		if err != nil {
			return st, err
		}
		st.Pending += int(pending)
		st.OldestPending = max(st.OldestPending, oldest)
	}
	return st, nil
}

// Overview computes archive statistics by visiting the actual segment rows.
func Overview(tx *store.Tx, now time.Time, limit int) (Stats, error) {
	st, err := pendingOverview(tx, now, limit)
	if err != nil {
		return st, err
	}
	err = tx.ForEach(bucketSegments, "", "", func(_ string, raw []byte) error {
		var s Segment
		if err := json.Unmarshal(raw, &s); err != nil {
			return err
		}
		switch s.State {
		case StateCommitted:
			st.Committed++
		case StateConflict:
			st.Conflicts++
		default:
			st.Active++
		}
		return nil
	})
	return st, err
}

// CheckBucket reports configuration that would break the archive's
// guarantees: no versioning (exact versions are the commitment), or a
// lifecycle rule that expires current or noncurrent objects under the
// archive's prefix (deleting committed history outside Sentry's retention).
// Object Lock is compatible; it may block retention deletion, which then
// stays pending.
func CheckBucket(rep objstore.BucketReport, prefix string) []string {
	var problems []string
	if rep.Versioning != "Enabled" {
		problems = append(problems, "bucket versioning is "+rep.Versioning+" (it must be Enabled)")
	}
	if !rep.LifecycleKnown {
		problems = append(problems, "the bucket lifecycle configuration could not be read")
	}
	for _, r := range rep.Lifecycle {
		overlaps := strings.HasPrefix(prefix, r.Prefix) || strings.HasPrefix(r.Prefix, prefix)
		if overlaps && (r.ExpirationDays > 0 || r.NoncurrentDays > 0) {
			problems = append(problems, fmt.Sprintf("lifecycle rule %q expires objects under %q", r.ID, r.Prefix))
		}
	}
	return problems
}
