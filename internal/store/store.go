// Package store is the platform's single-owner catalog and encrypted
// evidence store: a transactional catalog (internal/catalog: bbolt in the
// local profile, PostgreSQL in the engineering profile) plus a directory of
// sealed blob files on the platform host, both owned by exactly one
// sentry-platform process (bbolt holds an exclusive file lock; PostgreSQL an
// owner lease and generation fence).
//
// Durability meaning:
//
//   - A blob is staged only after its sealed file is fsync'd, renamed into
//     place and its directory fsync'd. Staged blobs are invisible to readers.
//   - A record is local_durable when the catalog transaction that publishes
//     it is durable (bbolt fsyncs on commit: fdatasync on Linux, File.Sync,
//     i.e. F_FULLFSYNC, on macOS; PostgreSQL per its commit configuration).
//     The same transaction appends the journal event, so the live stream
//     never shows uncommitted state.
//   - Blob files live on the platform host. A PostgreSQL catalog does not
//     replicate them; nothing survives loss of the host's disk unless an
//     archive committed it (docs/e03-custody-contract.md).
//
// The Tx type gives other platform packages (auth, detect, action)
// transactional access to named buckets so each state change and its journal
// event commit atomically, on any backend.
package store

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"runtime/pprof"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/drost-ai/sentry/internal/catalog"
	"github.com/drost-ai/sentry/internal/catalog/boltcat"
	"github.com/drost-ai/sentry/internal/catalog/writerdiag"
	"github.com/drost-ai/sentry/internal/contract"
	"github.com/drost-ai/sentry/internal/seal"
)

// Bucket names owned by this package. Other packages use their own names
// through Tx.
const (
	bucketMeta         = "meta"
	bucketJournal      = "journal"
	bucketCheckpoints  = "checkpoints"
	bucketAudit        = "audit"
	bucketRecords      = "records"
	bucketObservations = "observations"
	bucketObsTime      = "obs_by_time"
	bucketStaged       = "staged_blobs"
	bucketBlobs        = "blobs"
	// bucketBodies holds small bodies stored in the catalog instead of a
	// file: blob ID -> the same sealed bytes a blob file would hold.
	bucketBodies = "blob_bodies"
	bucketEpochs = "producer_epochs"
)

// SchemaVersion of the catalog layout. Open refuses unknown versions and
// converts version 1 (E01/E02) once (docs/e03-custody-contract.md section
// 14.4). Version 3 (KS-19 Q-01) keeps new records' sealed envelopes apart
// from their rows (layout.go); a version-2 catalog opens as version 3 with
// its rows as they are, and MigrateRecordLayout moves their envelopes. A
// binary of version 2 refuses a version-3 catalog. Version 4 fences writers
// that do not enforce producer replay floors and settlement key history.
// Version 5 retains terminal producer identity and metadata reference indexes.
// Version 6 fences writers that do not maintain bounded journal accounting.
// Version 7 requires local state-directory ownership and drained shutdown.
// Version 8 preserves explicit bounded-settlement receipt format on every writer.
// Version 9 fences writers that cannot read compact catalog deletion pairs.
// Version 10 fences writers that cannot retire direct receipt references.
// Version 11 fences writers that cannot resolve lifecycle-cohort record rows.
// Version 12 fences writers that do not understand per-phase cohort compaction.
// Version13 supports sensor archive-state links to authoritative custody.
// Version14 fences writers that cannot discover indexed-only archive work.
// Version15 fences writers that cannot read shared local envelope files.
// Version16 fences writers that forget retired executor lineages.
// Version19 fences protected archive replacement publication and immutable membership.
// Version20 requires archive resource reference/horizon accounting on every writer.
// Version21 requires authenticated archive member classification for indexed segments.
// Schema22 fences writers that cannot preserve operator-renewed, bounded
// protected-copy budgets during custody updates.
// Schema23 fences writers that do not maintain native allocation accounting.
// Schema24 fences writers that do not track native record-key membership.
// Schema26 fences pending range writers; Schema25 fences custody-key membership mutations.
// Schema29 retains authenticated unfinished native assignments even when every
// member has materialized, preventing old writers from collecting their proof.
// Schema30 fences writers that would rewrite an incident head without its
// close and claim-release state (docs/incident-protection-lifecycle.md).
// Schema31 fences binaries that do not know HTTP evidence groups
// (docs/e11-http-evidence-groups.md): they would treat a grouped HTTP member
// as a sensor record or retire its group without its ordinary rows. The step
// is unconditional; the admission switch being off protects nothing already
// written, and an older binary cannot be made to check a marker.
const SchemaVersion = 31

// Options configure Open.
type Options struct {
	// Dir holds the blob directory and, for the local profile, catalog.db.
	Dir string
	// Catalog is an opened catalog backend; nil opens bbolt at
	// Dir/catalog.db. The store owns it and closes it on Close.
	Catalog catalog.Backend
	// CatalogFactory defers database ownership until the local directory is locked.
	// It is mutually exclusive with Catalog; a successful nil result selects bbolt.
	// Ownership transfers only on success. A failing factory cleans up its own
	// partial resources; its returned backend must not be used or closed.
	CatalogFactory       func() (catalog.Backend, error)
	DirectoryReservation *DirectoryReservation
	KeyFile              string
	Installation         string
	// BootstrapCatalogID binds initial identity to durable installer intent.
	BootstrapCatalogID string
	Clock              func() time.Time
	JournalRetention   uint64 // 0 keeps every event
	JournalLimits      JournalLimits
	// ProtectedConsumers name the checkpoints the journal floor never
	// passes: pruning stops at the lowest of them (a consumer with no
	// checkpoint yet holds everything). docs/metadata-lifecycle.md
	// section 3.
	ProtectedConsumers []string
	Faults             *Faults
	// ExperimentalSharedPayloads enables envelope file admission.
	// Existing shared files remain readable when later disabled.
	ExperimentalSharedPayloads bool
	// ExperimentalScopedNativeReads registers exact native reader lifetimes.
	// It must be selected at Open; changing admission on a live Store is forbidden.
	// Physical collection retains its conservative gate until separately enabled.
	ExperimentalScopedNativeReads bool
	// ExperimentalGroupedHTTP admits qualifying HTTP exchanges into native
	// evidence groups (docs/e11-http-evidence-groups.md). Default off; a
	// prototype under measurement, not a supported layout. It takes effect
	// only while group retention is configured.
	ExperimentalGroupedHTTP bool
}

// Faults are test-only hooks at durability boundaries. A hook returning an
// error aborts the operation at that point; a hook may also terminate the
// process to simulate a crash.
type Faults struct {
	BeforeGroupPhysical        func(string) error
	AfterEvidenceGroupPhysical func(EvidenceGroupPhysical)
	BeforeSharedRebind         func() error
	AfterSharedUnlink          func() error
	AfterBlobSync              func() error
	AfterBlobRename            func() error
	BeforeSensorSeal           func() error // before immutable sensor encryption, outside the writer
	BeforeRecordCommit         func() error
	AfterRecordCommit          func()
}

// RecoveryReport describes what Open repaired.
type RecoveryReport struct {
	RemovedTempFiles   int    `json:"removed_temp_files"`
	RemovedOrphanBlobs int    `json:"removed_orphan_blobs"`
	PendingStaged      int    `json:"pending_staged_blobs"`
	Records            int    `json:"records"`
	JournalHead        uint64 `json:"journal_head"`
	JournalFloor       uint64 `json:"journal_floor"`
	// UpgradedFrom is the schema version converted at this open (0: none).
	UpgradedFrom int `json:"upgraded_from_schema,omitempty"`
}

// Store is the open catalog.
type Store struct {
	archiveSegmentClassifier                          atomic.Pointer[archiveSegmentClassifier]
	structuralCustody                                 atomic.Bool
	groupSummaryEncodes                               atomic.Uint64
	keyFilters                                        atomic.Pointer[keyFilterRuntime]
	multiGroupPrefetch                                atomic.Bool
	groupReadRequests, groupWriteRequests, groupDrops atomic.Uint64
	groupPhysicalNanos                                atomic.Int64
	groupRawRetired                                   []func(*Tx, *EvidenceGroup) error
	groupRawPrepare                                   []func(*Tx, *EvidenceGroup, []GroupException) (bool, error)
	archiveOrphanWork                                 []func(*Tx, string) error
	groupExceptionCopied                              []func(*Tx, string) error
	groupExceptionBytes                               []func(*Tx, string) int64
	httpGroupRetired                                  []func(*Tx, string, uint64, uint64) error
	protectionReleased                                []func(*Tx, string) error
	groupExceptionMaterialize                         []func(*Tx, string) (bool, error)
	groupPayloadWork                                  []func(*Tx, string) error
	groupRetention                                    *GroupRetention
	hasGroups                                         bool
	lifeMu                                            sync.Mutex
	lifeCond                                          *sync.Cond
	activeOps                                         int
	closing                                           bool
	closeOnce                                         sync.Once
	closeErr                                          error
	releaseDirectory                                  func() error
	// commits counts committed write transactions, views read-only
	// transactions, and backendReads the read requests sent to the
	// backend: point reads, batched reads and scans; backendWrites the keys
	// and counters committed write transactions changed, and writerNanos
	// how long they held the writer (capacity diagnostics).
	commits        atomic.Uint64
	views          atomic.Uint64
	backendReads   atomic.Uint64
	backendWrites  atomic.Uint64
	writerNanos    atomic.Int64
	db             catalog.Backend
	dir            string
	sharedPayloads bool
	// groupedHTTP is fixed at Open (Options.ExperimentalGroupedHTTP).
	groupedHTTP bool
	// Admission counters of producer records since Open: all of them, those
	// whose kind and shape the grouped path admits, and those it took.
	// eligible minus grouped is what fell back to the ordinary layout.
	producerRecords, groupedEligibleRecords, groupedHTTPRecords, groupedHTTPFullRecords atomic.Uint64
	// groupSearches counts lookups that had to search the live groups.
	groupSearches atomic.Uint64
	// readRestarts counts reads started over (View).
	readRestarts atomic.Uint64
	// httpGroups: this catalog is durably marked as one that may hold HTTP
	// evidence groups (set at the first open with admission on, never
	// cleared). Fixed for the life of the Store.
	httpGroups     bool
	key            *seal.Key
	mac            []byte
	inst           string
	clock          func() time.Time
	retention      uint64
	journal        JournalLimits
	journalRefusal atomic.Pointer[journalAdmissionRefusal]
	protected      []string
	faults         *Faults
	recovery       RecoveryReport

	notifyMu sync.Mutex
	notifyCh chan struct{}

	nested atomic.Pointer[func(stack string)]
	txMu   sync.Mutex
	inTx   map[uint64]int

	catalogID          string
	bootstrapCatalogID string
	openGen            uint64
	ownerPending       bool
	sharedIndexes      sharedIndexCache
	sharedCollectMu    sync.Mutex
	sharedFileWork     []func(*Tx, string, bool) error
	payloads           payloadScope
	nativeReaders      nativeReaderScope
	scopedNative       bool
	scopedPhysical     bool
	leases             blobLeases
	groups             [catalog.LaneCount]grouper
	writerLanes        int
	// prefetchers read, at the start of a record batch's transaction, the
	// rows their projections will read for those records (AddPrefetcher).
	prefetchers []func(*Tx, []string)
	// targetPrefetchers do the same per target (AddTargetPrefetcher).
	targetPrefetchers []func(*Tx, []string)
	cold              ColdReader
	preserved         PreservedReader
	lineage           atomic.Pointer[[]string]
}

// ErrLocked is returned when another process owns the catalog.
var ErrLocked = catalog.ErrLocked

// Open opens or initializes the store in opts.Dir.
func Open(opts Options) (*Store, error) {
	if opts.BootstrapCatalogID != "" && !contract.ValidID("ct", opts.BootstrapCatalogID) {
		return nil, errors.New("invalid bootstrap catalog identity")
	}
	if err := opts.JournalLimits.Validate(); err != nil {
		return nil, err
	}
	if opts.JournalLimits.HardCapBytes > 0 && opts.JournalLimits.RetainBytes == 0 && opts.JournalLimits.RetainSeconds == 0 && opts.JournalRetention == 0 {
		return nil, errors.New("journal admission cap requires a count, age or byte horizon")
	}
	if !contract.ValidName(opts.Installation) {
		return nil, errors.New("store: invalid installation name")
	}
	if err := os.MkdirAll(opts.Dir, 0o700); err != nil {
		return nil, err
	}
	if err := seal.CheckPrivateDir(opts.Dir); err != nil {
		return nil, err
	}
	key, err := seal.LoadKeyFile(opts.KeyFile)
	if err != nil {
		return nil, err
	}
	if opts.Catalog != nil && opts.CatalogFactory != nil {
		return nil, errors.New("Catalog and CatalogFactory are mutually exclusive")
	}
	reservation := opts.DirectoryReservation
	if reservation == nil {
		reservation, err = ReserveStateDirectory(opts.Dir)
		if err != nil {
			return nil, err
		}
		defer reservation.Close()
	}
	releaseDirectory, err := reservation.attach(opts.Dir)
	if err != nil {
		return nil, err
	}
	opened := false
	defer func() {
		if !opened {
			releaseDirectory()
		}
	}()
	for _, sub := range []string{"blobs", filepath.Join("blobs", "staging")} {
		if err := os.MkdirAll(filepath.Join(opts.Dir, sub), 0o700); err != nil {
			return nil, err
		}
	}
	db := opts.Catalog
	if opts.CatalogFactory != nil {
		db, err = opts.CatalogFactory()
		if err != nil {
			return nil, err
		}
	}
	if db == nil {
		bdb, err := boltcat.Open(filepath.Join(opts.Dir, "catalog.db"))
		if err != nil {
			return nil, err
		}
		db = bdb
	}
	clock := opts.Clock
	if clock == nil {
		clock = func() time.Time { return time.Now().UTC() }
	}
	s := &Store{
		bootstrapCatalogID: opts.BootstrapCatalogID,
		db:                 db, dir: opts.Dir, key: key, mac: key.Subkey(seal.PurposeMAC), inst: opts.Installation, sharedPayloads: opts.ExperimentalSharedPayloads,
		clock: clock, retention: opts.JournalRetention, journal: opts.JournalLimits, protected: opts.ProtectedConsumers, faults: opts.Faults, notifyCh: make(chan struct{}),
	}
	s.writerLanes = 1
	if db.Describe().WriterLanes == 3 {
		s.writerLanes = 3
	}
	s.groupedHTTP = opts.ExperimentalGroupedHTTP
	if opts.ExperimentalScopedNativeReads {
		installer, ok := db.(catalog.GroupReadScopeInstaller)
		if !ok || s.writerLanes != 1 {
			db.Close()
			return nil, errors.New("scoped native reads require a supported single-writer backend")
		}
		if err := installer.InstallGroupReadScope(s.nativeReadContext); err != nil {
			db.Close()
			return nil, err
		}
		s.scopedNative = true
		// bbolt read snapshots hold the database-wide mmap lock. Preserve its
		// conservative physical gate; PostgreSQL can scope effects by binding.
		s.scopedPhysical = db.Describe().Kind == "postgresql"
	}
	s.lifeCond = sync.NewCond(&s.lifeMu)
	s.releaseDirectory = releaseDirectory
	if err := s.initMeta(); err != nil {
		db.Close()
		return nil, err
	}
	if err := s.db.View(context.Background(), func(raw catalog.Tx) error {
		v, err := raw.Get(bucketMeta, []byte("grouped_catalog_format"))
		if err != nil {
			return err
		}
		if len(v) > 0 && string(v) != "v1" {
			return ErrIntegrity
		}
		s.hasGroups = len(v) > 0
		marked, err := raw.Get(bucketMeta, []byte(metaHTTPGroups))
		if err != nil {
			return err
		}
		if len(marked) > 0 && string(marked) != "v1" {
			return ErrIntegrity
		}
		s.httpGroups = len(marked) > 0
		required, err := raw.Get(bucketMeta, []byte("sealed_custody_required"))
		if err != nil {
			return err
		}
		if required != nil && string(required) != "v1" {
			return ErrIntegrity
		}
		s.structuralCustody.Store(required != nil)
		cfg, err := raw.Get(evidenceGroupConfig, []byte("current"))
		if err != nil {
			return err
		}
		if len(cfg) > 0 {
			var c GroupRetention
			if err := json.Unmarshal(cfg, &c); err != nil {
				return err
			}
			if err := c.Validate(); err != nil {
				return err
			}
			if !s.hasGroups {
				return ErrIntegrity
			}
			s.groupRetention = &c
			if c.CustodyMode != "" {
				s.structuralCustody.Store(true)
			}
		}
		if s.hasGroups {
			if _, ok := raw.(catalog.GroupTx); !ok {
				return errors.New("catalog cannot read grouped data")
			}
		}
		return nil
	}); err != nil {
		db.Close()
		return nil, err
	}
	if s.groupRetention != nil {
		if err := s.EnableGroupedCatalog(s.groupRetention.Slots); err != nil {
			db.Close()
			return nil, err
		}
	}
	if err := s.recover(); err != nil {
		db.Close()
		return nil, err
	}
	opened = true
	return s, nil
}

func (s *Store) initMeta() error {
	// A new catalog must not adopt an existing blob directory (another
	// catalog's evidence), so look before creating anything.
	blobsEmpty, err := blobDirEmpty(filepath.Join(s.dir, "blobs"))
	if err != nil {
		return err
	}
	return s.update(func(tx *Tx) error {
		if expected := s.bootstrapCatalogID; expected != "" {
			if actual := tx.GetRaw(bucketMeta, "catalog_id"); actual != nil && string(actual) != expected {
				return errors.New("catalog differs from durable bootstrap identity")
			}
		}
		if v := tx.GetRaw(bucketMeta, "installation"); v != nil {
			if string(v) != s.inst {
				return fmt.Errorf("store belongs to installation %q, not %q", v, s.inst)
			}
		} else if err := tx.PutRaw(bucketMeta, "installation", []byte(s.inst)); err != nil {
			return err
		}
		if v := tx.GetRaw(bucketMeta, "key_id"); v != nil {
			if string(v) != s.key.ID() {
				return fmt.Errorf("store was created with key %s; the configured key is %s", v, s.key.ID())
			}
		} else if err := tx.PutRaw(bucketMeta, "key_id", []byte(s.key.ID())); err != nil {
			return err
		}
		oldSchema := tx.GetRaw(bucketMeta, "schema_version")
		switch v := oldSchema; {
		case v == nil:
			// New catalog.
			if !blobsEmpty {
				return fmt.Errorf("blob directory %s already holds evidence of another catalog; a new catalog never adopts it (restore or migrate instead)", filepath.Join(s.dir, "blobs"))
			}
			if err := s.newCatalogID(tx); err != nil {
				return err
			}
		case string(v) == "1":
			// E01/E02 catalog: its blob directory is its own (same state
			// directory). Convert once: record a catalog ID and mark the
			// blob directory for it.
			if err := s.newCatalogID(tx); err != nil {
				return err
			}
			s.recovery.UpgradedFrom = 1
		case string(v) == "2":
			// Its rows keep their embedded envelopes, readable as they are;
			// new records are written split.
			s.recovery.UpgradedFrom = 2
		case string(v) == "3":
			// Replay fences are already authoritative before any compaction.
			// Schema-3 writers must not reopen this state and erase/ignore them.
			s.recovery.UpgradedFrom = 3
		case string(v) == "4":
			s.recovery.UpgradedFrom = 4
		case string(v) == "5":
			s.recovery.UpgradedFrom = 5
		case string(v) == "6":
			s.recovery.UpgradedFrom = 6
		case string(v) == "7":
			s.recovery.UpgradedFrom = 7
		case string(v) == "8":
			s.recovery.UpgradedFrom = 8
		case string(v) == "9":
			s.recovery.UpgradedFrom = 9
		case string(v) == "10":
			s.recovery.UpgradedFrom = 10
		case string(v) == "11":
			s.recovery.UpgradedFrom = 11
		case string(v) == "12":
			s.recovery.UpgradedFrom = 12
		case string(v) == "13":
			s.recovery.UpgradedFrom = 13
		case string(v) == "14":
			s.recovery.UpgradedFrom = 14
		case string(v) == "15":
			s.recovery.UpgradedFrom = 15
		case string(v) == "16":
			s.recovery.UpgradedFrom = 16
		case string(v) == "17":
			s.recovery.UpgradedFrom = 17
		case string(v) == "18":
			s.recovery.UpgradedFrom = 18
		case string(v) == "19":
			s.recovery.UpgradedFrom = 19
		case string(v) == "20":
			s.recovery.UpgradedFrom = 20
		case string(v) == "21":
			s.recovery.UpgradedFrom = 21
		case string(v) == "22":
			s.recovery.UpgradedFrom = 22
		case string(v) == "23":
			s.recovery.UpgradedFrom = 23
		case string(v) == "26":
			s.recovery.UpgradedFrom = 26
		case string(v) == "25":
			s.recovery.UpgradedFrom = 25
		case string(v) == "24":
			s.recovery.UpgradedFrom = 24
		case string(v) == "27":
			s.recovery.UpgradedFrom = 27
		case string(v) == "28":
			s.recovery.UpgradedFrom = 28
		case string(v) == "29":
			// Schema 30 admits closed incidents and released incident
			// claims. A schema-29 binary would rewrite an incident head
			// without those fields, so it must not reopen this catalog.
			s.recovery.UpgradedFrom = 29
		case string(v) == "30":
			// Schema 31 admits HTTP evidence groups. A schema-30 binary has
			// no retirement fence for them and assumes every grouped record
			// is a sensor record, so it must not reopen this catalog.
			s.recovery.UpgradedFrom = 30
		case string(v) == fmt.Sprint(SchemaVersion):
		default:
			return fmt.Errorf("unsupported catalog schema version %s", v)
		}
		if err := tx.initGroupIdentityBoundary(string(oldSchema) == "28" || string(oldSchema) == "29" || string(oldSchema) == "30" || string(oldSchema) == fmt.Sprint(SchemaVersion)); err != nil {
			return err
		}
		if err := tx.PutRaw(bucketMeta, "schema_version", []byte(fmt.Sprint(SchemaVersion))); err != nil {
			return err
		}
		// Admission of HTTP groups marks the catalog before any is written:
		// from then on its HTTP namespaces are read as possibly grouped,
		// whether or not a later open still admits.
		if s.groupedHTTP && !s.httpGroups {
			if err := tx.PutRaw(bucketMeta, metaHTTPGroups, []byte("v1")); err != nil {
				return err
			}
			s.httpGroups = true
		}
		// Every open of the catalog is a new process generation: work
		// leases held by an earlier generation belong to a process that can
		// no longer commit (bbolt's file lock, the PostgreSQL owner fence),
		// so a new process takes them over at once.
		gen, err := tx.NextSequence("store_opens")
		if err != nil {
			return err
		}
		s.openGen = gen
		s.catalogID = string(tx.GetRaw(bucketMeta, "catalog_id"))
		if points, err := tx.RestorePoints(); err == nil {
			s.setLineage(points)
		}
		s.ownerPending = tx.GetRaw(bucketMeta, "blob_owner_pending") != nil
		return tx.initJournalLimits()
	})
}

func (s *Store) newCatalogID(tx *Tx) error {
	id := s.bootstrapCatalogID
	if id == "" {
		id = contract.NewID("ct")
	}
	if err := tx.PutRaw(bucketMeta, "catalog_id", []byte(id)); err != nil {
		return err
	}
	return tx.PutRaw(bucketMeta, "blob_owner_pending", []byte("1"))
}

// recover removes incomplete staging files and blob files that no catalog
// entry references (crash between rename and the staging transaction; such
// blobs were never acknowledged to the producer). It runs only on the blob
// directory this catalog owns.
func (s *Store) recover() error {
	if err := s.claimBlobDir(); err != nil {
		return err
	}
	staging := filepath.Join(s.dir, "blobs", "staging")
	entries, err := os.ReadDir(staging)
	if err != nil {
		return err
	}
	for _, e := range entries {
		if err := os.Remove(filepath.Join(staging, e.Name())); err != nil {
			return err
		}
		s.recovery.RemovedTempFiles++
	}
	known := map[string]bool{}
	err = s.View(func(tx *Tx) error {
		// A read is run again on a fresh snapshot if a group slot it had
		// not read yet was retired under it (Store.View): start over.
		clear(known)
		s.recovery.PendingStaged, s.recovery.Records = 0, 0
		// A file whose row says its local copy was evicted or expired is a
		// removal postponed past its transaction (CollectOrphans).
		if err := tx.ForEach(bucketBlobs, "", "", func(k string, raw []byte) error {
			var m blobMeta
			if err := json.Unmarshal(raw, &m); err != nil {
				return err
			}
			known[k] = m.State != "evicted" && m.State != "expired"
			return nil
		}); err != nil {
			return err
		}
		if err := tx.ForEach(bucketSharedFiles, "", "", func(k string, raw []byte) error {
			var row sharedFileRow
			if err := json.Unmarshal(raw, &row); err != nil {
				return err
			}
			if row.File.ID != k || !contract.ValidID("bl", k) {
				return ErrIntegrity
			}
			known[k] = true
			return nil
		}); err != nil {
			return err
		}
		if err := tx.ForEach(bucketStaged, "", "", func(string, []byte) error { s.recovery.PendingStaged++; return nil }); err != nil {
			return err
		}
		if err := tx.ForEach(bucketRecords, "", "", func(string, []byte) error { s.recovery.Records++; return nil }); err != nil {
			return err
		}
		s.recovery.JournalHead, s.recovery.JournalFloor = tx.Head()
		return nil
	})
	if err != nil {
		return err
	}
	shards, err := os.ReadDir(filepath.Join(s.dir, "blobs"))
	if err != nil {
		return err
	}
	for _, shard := range shards {
		if !shard.IsDir() || shard.Name() == "staging" {
			continue
		}
		files, err := os.ReadDir(filepath.Join(s.dir, "blobs", shard.Name()))
		if err != nil {
			return err
		}
		for _, f := range files {
			id := strings.TrimSuffix(f.Name(), ".ssb")
			if !known[id] {
				if err := os.Remove(filepath.Join(s.dir, "blobs", shard.Name(), f.Name())); err != nil {
					return err
				}
				s.recovery.RemovedOrphanBlobs++
			}
		}
	}
	return nil
}

// Blob directory ownership (docs/e03-custody-contract.md section 7). The
// marker binds the blob directory to this catalog; a catalog never manages
// (stages into, collects orphans of, or deletes from) a directory it does
// not own.
const (
	ownerFile       = "OWNER.json"
	formatBlobOwner = "drost.sentry.blob-owner.v1"
)

type blobOwner struct {
	Format       string    `json:"format"`
	Installation string    `json:"installation"`
	CatalogID    string    `json:"catalog_id"`
	ClaimedAt    time.Time `json:"claimed_at"`
}

// blobDirEmpty reports whether dir holds no evidence: no owner marker and
// no blob file in any shard (staging leftovers do not count).
func blobDirEmpty(dir string) (bool, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return false, err
	}
	for _, e := range entries {
		switch {
		case e.Name() == "staging":
		case !e.IsDir():
			return false, nil
		default:
			files, err := os.ReadDir(filepath.Join(dir, e.Name()))
			if err != nil {
				return false, err
			}
			if len(files) > 0 {
				return false, nil
			}
		}
	}
	return true, nil
}

// claimBlobDir checks the blob directory's owner marker, writing it once
// for a new or converted catalog. The catalog records that a marker is due
// (blob_owner_pending) in the transaction that creates its ID, so a crash
// between the two writes is completed at the next open.
func (s *Store) claimBlobDir() error {
	dir := filepath.Join(s.dir, "blobs")
	path := filepath.Join(dir, ownerFile)
	data, err := os.ReadFile(path)
	switch {
	case err == nil:
		var o blobOwner
		if json.Unmarshal(data, &o) != nil || o.Format != formatBlobOwner {
			return fmt.Errorf("blob directory owner marker %s is not valid", path)
		}
		if o.Installation != s.inst || o.CatalogID != s.catalogID {
			return fmt.Errorf("blob directory %s belongs to catalog %s of installation %q, not to this catalog (%s); refusing to manage it", dir, o.CatalogID, o.Installation, s.catalogID)
		}
	case errors.Is(err, os.ErrNotExist):
		if !s.ownerPending {
			return fmt.Errorf("blob directory %s has no owner marker for catalog %s; refusing to manage it", dir, s.catalogID)
		}
		marker, _ := json.Marshal(blobOwner{Format: formatBlobOwner, Installation: s.inst, CatalogID: s.catalogID, ClaimedAt: s.clock()})
		tmp := filepath.Join(dir, "staging", ownerFile+".tmp")
		if err := os.WriteFile(tmp, append(marker, '\n'), 0o600); err != nil {
			return err
		}
		f, err := os.Open(tmp)
		if err != nil {
			return err
		}
		serr := f.Sync()
		f.Close()
		if serr != nil {
			return serr
		}
		if err := os.Rename(tmp, path); err != nil {
			return err
		}
		if err := syncDir(dir); err != nil {
			return err
		}
	default:
		return err
	}
	if s.ownerPending {
		if err := s.update(func(tx *Tx) error { return tx.Delete(bucketMeta, "blob_owner_pending") }); err != nil {
			return err
		}
		s.ownerPending = false
	}
	return nil
}

// OpenGeneration increases with every open of the catalog (each platform
// process start).
func (s *Store) OpenGeneration() uint64 { return s.openGen }

// CatalogID is the random identity of this catalog (bound to its blob
// directory and recorded in backups and migrations).
func (s *Store) CatalogID() string { return s.catalogID }

// Catalog describes the catalog backend.
func (s *Store) Catalog() catalog.Description { return s.db.Describe() }

// CatalogSize reports the catalog's footprint when the backend can.
func (s *Store) CatalogSize(ctx context.Context) (catalog.Size, bool, error) {
	sz, ok := s.db.(catalog.Sizer)
	if !ok {
		return catalog.Size{}, false, nil
	}
	size, err := sz.Size(ctx)
	return size, err == nil, err
}

// Close stops the group committer (after the calls already queued) and
// releases the catalog lock.
func (s *Store) Close() error {
	s.closeOnce.Do(func() {
		s.lifeMu.Lock()
		s.closing = true
		for s.activeOps > 0 {
			s.lifeCond.Wait()
		}
		s.lifeMu.Unlock()
		s.stopGrouper()
		s.closeErr = errors.Join(s.sharedIndexes.close(), s.db.Close(), s.releaseDirectory())
	})
	return s.closeErr
}

// Recovery returns what Open repaired.
func (s *Store) Recovery() RecoveryReport { return s.recovery }

// Installation returns the installation name.
func (s *Store) Installation() string { return s.inst }

// Key returns the platform master key (for derived subkeys).
func (s *Store) Key() *seal.Key { return s.key }

// Now returns the store clock.
func (s *Store) Now() time.Time { return s.clock() }

// Dir returns the state directory.
func (s *Store) Dir() string { return s.dir }

// MAC returns a keyed digest used for catalog comparisons that must not
// expose plaintext digests (for example duplicate detection).
func (s *Store) MAC(parts ...[]byte) string {
	m := hmac.New(sha256.New, s.mac)
	for _, p := range parts {
		var n [8]byte
		binary.BigEndian.PutUint64(n[:], uint64(len(p)))
		m.Write(n[:])
		m.Write(p)
	}
	return hex.EncodeToString(m.Sum(nil))
}

// Update runs fn in a read-write transaction. Journal waiters are notified
// and OnCommit callbacks run after a successful commit. A backend that
// retries a serialization failure (PostgreSQL) runs fn again on a fresh
// Tx: fn must not have effects outside its transaction, and must assign
// (not accumulate into) any result variables it shares with its caller.
//
// Code running inside fn must use its Tx and never open another
// transaction: a nested Update deadlocks, and a nested View can wait behind
// a writer that is itself waiting for the outer read to finish (bbolt
// remaps the file under an exclusive lock when it grows).
func (s *Store) Update(fn func(*Tx) error) error { return s.UpdateLane(catalog.LaneControl, fn) }

// UpdateLane schedules a transaction on an explicit lane. Single-writer
// catalogs collapse all lanes; transaction rules and atomicity are unchanged.
func (s *Store) UpdateLane(lane catalog.WriteLane, fn func(*Tx) error) error {
	if !lane.Valid() {
		return errors.New("invalid catalog writer lane")
	}
	done, err := s.operation()
	if err != nil {
		return err
	}
	defer done()
	defer s.enterTx()()
	class := ""
	if writerdiag.Enabled() {
		class = writerdiag.Caller(1)
	}
	_, err = s.updateLane(lane, class, fn)
	return err
}

// Cost is what a committed write transaction cost: the keys and counters
// it changed, and how long it held the catalog's single writer (from its
// function's start to the end of the commit; a retried transaction counts
// its last attempt).
type Cost struct {
	NativeGroups catalog.GroupWork
	Reads        int
	Writes       int
	Hold         time.Duration
}

// UpdateCost is Update, reporting the transaction's cost.
func (s *Store) UpdateCost(fn func(*Tx) error) (Cost, error) {
	return s.UpdateCostLane(catalog.LaneControl, fn)
}
func (s *Store) UpdateCostLane(lane catalog.WriteLane, fn func(*Tx) error) (Cost, error) {
	if !lane.Valid() {
		return Cost{}, errors.New("invalid catalog writer lane")
	}
	done, err := s.operation()
	if err != nil {
		return Cost{}, err
	}
	defer done()
	defer s.enterTx()()
	class := ""
	if writerdiag.Enabled() {
		class = writerdiag.Caller(1)
	}
	return s.updateLane(lane, class, fn)
}

func (s *Store) update(fn func(*Tx) error) error {
	_, err := s.updateCost(fn)
	return err
}

func (s *Store) updateCost(fn func(*Tx) error) (Cost, error) {
	class := ""
	if writerdiag.Enabled() {
		class = writerdiag.Caller(1)
	}
	return s.updateAs(class, fn)
}

// updateClass is Update under an explicit diagnostics class ("": none).
func (s *Store) updateClass(class string, fn func(*Tx) error) error {
	defer s.enterTx()()
	_, err := s.updateAs(class, fn)
	return err
}

// updateAs runs fn in a write transaction; with a class (writer
// diagnostics on) it also records the flush and the transaction's reads
// and writes, and labels its CPU profile samples with the class.
func (s *Store) updateAs(class string, fn func(*Tx) error) (Cost, error) {
	return s.updateLane(catalog.LaneControl, class, fn)
}
func (s *Store) updateLane(lane catalog.WriteLane, class string, fn func(*Tx) error) (Cost, error) {
	return s.updateLaneContext(context.Background(), lane, class, fn)
}

func (s *Store) updateLaneContext(ctx context.Context, lane catalog.WriteLane, class string, fn func(*Tx) error) (Cost, error) {
	leavePayloads, scopeErr := s.payloads.shared(ctx, false)
	if scopeErr != nil {
		return Cost{}, scopeErr
	}
	defer leavePayloads()
	var last *Tx
	var start time.Time
	writes := 0
	ctx = catalog.WithWriteLane(ctx, lane)
	if class != "" {
		ctx = writerdiag.WithClass(ctx, class)
	}
	callback := func(btx catalog.Tx) error {
		start = time.Now()
		t := newTx(s, btx)
		last = t
		if err := fn(t); err != nil {
			if t.err != nil {
				return t.err
			}
			return err
		}
		writes = t.Writes()
		if class == "" {
			return t.flush()
		}
		writerdiag.Count(class, writerdiag.CountReads, uint64(t.breads))
		writerdiag.Count(class, writerdiag.CountWrites, uint64(writes))
		writerdiag.Count(class, writerdiag.CountWriteBytes, uint64(t.writeBytes()))
		flushed := time.Now()
		err := t.flush()
		writerdiag.Record(class, writerdiag.PhaseFlush, time.Since(flushed))
		return err
	}
	var err error
	if class == "" {
		err = s.db.Update(ctx, callback)
	} else {
		pprof.Do(ctx, pprof.Labels("writer_class", class), func(ctx context.Context) { err = s.db.Update(ctx, callback) })
	}
	// Commit callbacks may open another transaction; release before calling them.
	leavePayloads()
	cost := Cost{Writes: writes}
	if last != nil {
		cost.NativeGroups = last.NativeGroupWork()
		cost.Reads = last.breads
	}
	if !start.IsZero() {
		cost.Hold = time.Since(start)
	}
	if err == nil {
		s.commits.Add(1)
		s.backendWrites.Add(uint64(writes))
		s.writerNanos.Add(int64(cost.Hold))
		s.recordGroupWork(class, cost.NativeGroups)
	}
	if err == nil && last != nil {
		if audit := writerdiag.ActiveBucketAudit(); audit != nil {
			audit.RecordCommitted(class, last.committedBucketWrites())
		}
		if last.appended {
			s.notify()
		}
		for _, f := range last.onCommit {
			f()
		}
	}
	return cost, err
}

// Commits returns the number of write transactions committed since the
// store was opened.
func (s *Store) Commits() uint64 { return s.commits.Load() }

// Views returns the number of read-only transactions begun since the
// store was opened (on PostgreSQL each costs its own round trips).
func (s *Store) Views() uint64 { return s.views.Load() }

// BackendReads returns the number of read requests sent to the catalog
// backend since the store was opened: each point read, batched read and
// scan counts once (a PostgreSQL scan may page).
func (s *Store) BackendReads() uint64 { return s.backendReads.Load() }

// GroupSearches is how many lookups searched the live groups for keys whose
// placement was not known, since the store was opened.
func (s *Store) GroupSearches() uint64 { return s.groupSearches.Load() }

// BackendWrites returns the number of keys and counters committed write
// transactions changed since the store was opened.
func (s *Store) BackendWrites() uint64 { return s.backendWrites.Load() }

// WriterTime returns how long committed write transactions held the
// catalog's writer since the store was opened.
func (s *Store) WriterTime() time.Duration { return time.Duration(s.writerNanos.Load()) }

// View runs fn in a read-only transaction. The nesting rule of Update
// applies, and so does its rule for fn: fn may run more than once, each time
// on a fresh Tx, so it must have no effects outside its transaction and must
// assign (not accumulate into) any result variables it shares with its
// caller. A read is run again when a native group slot it had not read yet
// was retired after its snapshot began (IsReadSnapshotExpired): the snapshot
// still lists the slot, but its rows may already be gone, so the read is
// refused rather than answered from it. The next snapshot sees the slot
// retired. After maxReadAttempts refusals in a row the refusal is returned.
func (s *Store) View(fn func(*Tx) error) error {
	done, err := s.operation()
	if err != nil {
		return err
	}
	defer done()
	defer s.enterTx()()
	return s.view(fn)
}

func (s *Store) view(fn func(*Tx) error) error { return s.viewContext(context.Background(), fn) }

// maxReadAttempts bounds how many times one read is started over after its
// snapshot was refused a slot retired under it. Each refusal needs a slot
// retirement to fall inside the read; several in a row mean something else
// is wrong, and the refusal is reported.
const maxReadAttempts = 8

func (s *Store) viewContext(ctx context.Context, fn func(*Tx) error) error {
	release, err := s.payloads.shared(ctx, false)
	if err != nil {
		return err
	}
	defer release()
	for attempt := 1; ; attempt++ {
		err := s.viewSnapshot(ctx, fn)
		if !IsReadSnapshotExpired(err) || attempt == maxReadAttempts || ctx.Err() != nil {
			return err
		}
		s.readRestarts.Add(1)
	}
}

// viewOnce is View without starting over: for a reader whose fn has effects
// outside its transaction (a backup copying into its destination). Such a
// reader must hold the global native snapshot pin, which keeps every slot
// from being collected while it runs.
func (s *Store) viewOnce(fn func(*Tx) error) error {
	done, err := s.operation()
	if err != nil {
		return err
	}
	defer done()
	defer s.enterTx()()
	release, err := s.payloads.shared(context.Background(), false)
	if err != nil {
		return err
	}
	defer release()
	return s.viewSnapshot(context.Background(), fn)
}

// ReadRestarts is how many reads were started over on a fresh snapshot
// because a slot they had not read yet was retired under them.
func (s *Store) ReadRestarts() uint64 { return s.readRestarts.Load() }

// viewSnapshot requires the caller to hold the payload reader scope. Keeping
// its acquisition separate lets an archive reader retain that scope after its
// catalog snapshot has closed, without recursively entering the admission gate.
func (s *Store) viewSnapshot(ctx context.Context, fn func(*Tx) error) error {
	s.views.Add(1)
	return s.db.View(ctx, func(btx catalog.Tx) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		t := newTx(s, btx)
		err := fn(t)
		if t.err != nil {
			return t.err
		}
		if err != nil {
			return err
		}
		return ctx.Err()
	})
}

// DetectNestedTx installs fn to be called with the goroutine's stack when a
// transaction is opened on a goroutine that already holds one. Tests use it
// to prove no code path nests transactions; it costs a stack read per
// transaction, so production leaves it unset.
func (s *Store) DetectNestedTx(fn func(stack string)) { s.nested.Store(&fn) }

func (s *Store) enterTx() func() {
	hook := s.nested.Load()
	if hook == nil {
		return func() {}
	}
	var buf [64]byte
	n := runtime.Stack(buf[:], false)
	id, _ := strconv.ParseUint(strings.Fields(strings.TrimPrefix(string(buf[:n]), "goroutine "))[0], 10, 64)
	s.txMu.Lock()
	if s.inTx == nil {
		s.inTx = map[uint64]int{}
	}
	depth := s.inTx[id]
	s.inTx[id] = depth + 1
	s.txMu.Unlock()
	if depth > 0 {
		stack := make([]byte, 16<<10)
		(*hook)(string(stack[:runtime.Stack(stack, false)]))
	}
	return func() {
		s.txMu.Lock()
		if s.inTx[id]--; s.inTx[id] == 0 {
			delete(s.inTx, id)
		}
		s.txMu.Unlock()
	}
}

// Checkpoint returns a named consumer checkpoint.
func (t *Tx) Checkpoint(name string) uint64 {
	raw := t.GetRaw(bucketCheckpoints, name)
	if len(raw) != 8 {
		return 0
	}
	return binary.BigEndian.Uint64(raw)
}

// SetCheckpoint records a consumer checkpoint in the same transaction as the
// consumer's durable consequences.
func (t *Tx) SetCheckpoint(name string, seq uint64) error {
	var b [8]byte
	binary.BigEndian.PutUint64(b[:], seq)
	return t.PutRaw(bucketCheckpoints, name, b[:])
}

// Audit appends an audit entry.
func (t *Tx) Audit(entry contract.AuditEntry) error {
	_, err := t.AuditSeq(entry)
	return err
}

// AuditSeq appends an audit entry and returns its sequence.
func (t *Tx) AuditSeq(entry contract.AuditEntry) (uint64, error) {
	seq, err := t.NextSequence(bucketAudit)
	if err != nil {
		return 0, err
	}
	entry.Sequence = seq
	entry.RecordedAt = t.s.clock()
	return seq, t.Put(bucketAudit, seqKey(seq), entry)
}

// SealValue seals a small sensitive value with a fresh data key.
func (t *Tx) SealValue(context string, plaintext []byte) ([]byte, error) {
	return seal.SealBytes(t.s.key, "platform/value/"+context, plaintext)
}

// IsSealedValue reports whether b has the sealed-value header, without
// authenticating it (see seal.HasHeader).
func IsSealedValue(b []byte) bool { return seal.HasHeader(b) }

// OpenValue opens a value sealed by SealValue.
func (t *Tx) OpenValue(context string, sealed []byte, max int64) ([]byte, error) {
	return seal.OpenBytes(t.s.key, "platform/value/"+context, sealed, max)
}

func seqKey(seq uint64) string {
	var b [8]byte
	binary.BigEndian.PutUint64(b[:], seq)
	return string(b[:])
}

// SeqKey encodes a sequence as an order-preserving key.
func SeqKey(seq uint64) string { return seqKey(seq) }

// TimeKey encodes t as an order-preserving 16-hex-digit key component.
func TimeKey(t time.Time) string { return fmt.Sprintf("%016x", uint64(t.UnixNano())) }

// WriterLaneStats reports backend scheduling diagnostics, when implemented.
func (s *Store) WriterLaneStats() (catalog.WriterStats, bool) {
	if r, ok := s.db.(catalog.WriterReporter); ok {
		return r.WriterStats(), true
	}
	return catalog.WriterStats{}, false
}

// NativeGroupStatistics is separate from overlay-key accounting: a backend
// request can mutate a whole group. Physical time is included in WriterTime.
type NativeGroupStatistics struct {
	Reads, Writes, Drops uint64
	PhysicalNanos        int64
}

func (s *Store) NativeGroupStatistics() NativeGroupStatistics {
	return NativeGroupStatistics{Reads: s.groupReadRequests.Load(), Writes: s.groupWriteRequests.Load(), Drops: s.groupDrops.Load(), PhysicalNanos: s.groupPhysicalNanos.Load()}
}
func (s *Store) recordGroupWork(class string, w catalog.GroupWork) {
	s.groupReadRequests.Add(w.Reads)
	s.groupWriteRequests.Add(w.Writes)
	s.groupDrops.Add(w.PhysicalDrops)
	writerdiag.Count(class, writerdiag.CountNativeGroupReads, w.Reads)
	writerdiag.Count(class, writerdiag.CountNativeGroupWrites, w.Writes)
	writerdiag.Count(class, writerdiag.CountNativeGroupDrops, w.PhysicalDrops)
}
