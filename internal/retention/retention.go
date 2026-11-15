// Package retention implements scoped retention, holds and deletion
// intents (docs/e03-custody-contract.md section 10).
//
// Deletion is off until a custodian applies a policy revision for a target,
// citing a current dry-run plan of exactly that policy. The policy names
// its ownership scope (installation, catalog, archive bucket and prefix);
// only records, blob files and exact archived versions recorded in this
// catalog are ever deleted, so another installation's or a predecessor's
// data and foreign objects are never adopted.
//
// Every deletion is a durable intent that moves planned -> dispatched ->
// done (or blocked, with the provider's reason). Planning checks holds,
// preservation claims and pending archive state in one transaction; the
// dispatch transaction checks them again, together with the target's
// current policy (still enabled, and the record old enough under it), and
// commits the catalog tombstone with the dispatched state. A hold or a
// policy change committed before dispatch cancels the intent; a hold
// requested after it is answered too_late with the intent's true state,
// and a policy change no longer stops it. Only after dispatch are files
// and object versions removed; a reader holding a blob file postpones its
// removal, and a locked or denied object version leaves the intent blocked
// (retried), never reported done.
//
// Planning walks a target's observation time index with a cursor per
// policy revision. A record that arrives after a cursor passed its
// observation time (a delayed spool replay, a backfill) joins the deferred
// set at ingestion (Extend), so it is planned like any other.
package retention

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/drost-ai/sentry/internal/archive"
	"github.com/drost-ai/sentry/internal/archive/objstore"
	"github.com/drost-ai/sentry/internal/auth"
	"github.com/drost-ai/sentry/internal/catalog"
	"github.com/drost-ai/sentry/internal/contract"
	"github.com/drost-ai/sentry/internal/features"
	"github.com/drost-ai/sentry/internal/store"
	"github.com/drost-ai/sentry/internal/work"
)

// Catalog buckets, queue and lease.
const (
	bucketPolicies  = "retention_policies"         // target -> contract.RetentionPolicy (current)
	bucketRevisions = "retention_policy_revisions" // target \x00 %08d -> contract.RetentionPolicy
	bucketPlans     = "retention_plans"            // plan ID -> storedPlan
	bucketHolds     = "holds"                      // hold ID -> contract.Hold
	bucketHeld      = "held"                       // evidence ID \x00 hold ID -> nil
	bucketHoldKeys  = "hold_keys"                  // principal \x00 idempotency key -> hold ID
	bucketIntents   = "deletion_intents"           // intent ID -> Intent
	bucketIntentOf  = "deletion_intent_of"         // kind \x00 subject -> intent ID
	bucketCursors   = "retention_cursors"          // target \x00 phase \x00 revision -> index key
	bucketFrontier  = "retention_frontier"         // target \x00 phase -> furthest index key any cursor reached
	bucketDeferred  = "retention_deferred"         // target \x00 phase \x00 evidence ID -> nil
	bucketClaims    = "preservation_claims"        // evidence ID \x00 claim -> nil (SC-11)
	bucketMarks     = "preserved_marks"            // evidence ID -> nil (derived history kept)
	bucketActive    = "deletion_active"            // target \x00 kind \x00 intent ID -> nil (planned, dispatched, blocked)
	bucketCounts    = "deletion_counts"            // target \x00 state -> count
	SharedQueue     = "shared-file-collection"
	SharedLeaseName = "shared-file-collector"
	Queue           = "retention" // "t:" target and "s:" segment items (bulk lane)
	LeaseName       = "retention"
	planValidity    = time.Hour
	passBatch       = 256 // most records a retention transaction takes
	minBatch        = 16
	// Planning can expire a record and its derived indices in the same
	// transaction. Bound that per-record work independently of cheap
	// dispatch/bookkeeping updates on an aged catalog.
	selectionBatchLimit = passBatch
	// WriterBudget is the writer time a retention transaction aims to
	// stay under: past it the batch halves, well under it the batch grows
	// back (KS-19 Q-01: capture, actions and detection share the catalog's
	// single writer with bulk retention).
	WriterBudget    = 50 * time.Millisecond
	defaultInterval = time.Minute
)

// Intent kinds.
const (
	KindRaw     = "raw"
	KindDerived = "derived"
	KindSegment = "segment"
)

// Intent is one durable deletion step.
type Intent struct {
	ID        string    `json:"intent_id"`
	Kind      string    `json:"kind"`
	Target    string    `json:"target"`
	Subject   string    `json:"subject"` // evidence ID or segment ID
	State     string    `json:"state"`
	Reason    string    `json:"reason,omitempty"`
	Policy    int       `json:"policy_revision"`
	CreatedAt time.Time `json:"created_at"`
	UpdatedAt time.Time `json:"updated_at"`
	Attempts  int       `json:"attempts,omitempty"`
	// Blobs are the blob files a dispatched raw intent still has to
	// remove.
	Blobs []string `json:"blobs,omitempty"`
	// CatalogOnly marks a logical deletion with no standalone blob files.
	// Shared catalog payload pages have separate, visible resource collection;
	// the tombstone does not claim their bytes are physically reclaimed.
	CatalogOnly bool `json:"catalog_only,omitempty"`
}

type storedPlan struct {
	contract.RetentionPlan
	Principal string `json:"principal"`
}

// Archive is what retention needs of the archive: its scope, a role that
// can read bucket configuration (preflight) and the deleter role (nil when
// no deleter credentials are configured).
type Archive struct {
	Bucket  string
	Prefix  string
	Writer  objstore.Store
	Deleter objstore.Store
}

// Faults are test hooks at retention's crash windows.
type Faults struct {
	BeforeSharedComplete func() error
	// BeforePlan runs after a pass read its target's policy and before it
	// plans.
	BeforePlan func() error
	// BeforeDispatch runs after a pass planned its intents and before it
	// dispatches any.
	BeforeDispatch func() error
}

// catalogPairWriteMode is a build-time qualification switch only. Default
// releases keep individual outcomes until paired writes pass capacity gates.
// Reading/compacting existing schema-9 pairs is always supported.
var catalogPairWriteMode string
var lifecycleCohortWriteMode string

// ExpiryCommit is optional in-process qualification evidence, never authority.
// Its full span includes admission, commit, accounting and the normal yield.
type ExpiryCommit struct {
	Sequence    uint64
	StartedAt   time.Time
	CompletedAt time.Time
	Raw         uint64
	Derived     uint64
}

// Service runs retention for one installation.
type Service struct {
	expiryObserver            func(ExpiryCommit)
	expiryObservationSequence atomic.Uint64
	st                        *store.Store
	arch                      *Archive
	log                       *slog.Logger
	Interval                  time.Duration
	Faults                    *Faults
	wake                      func()
	catalogPairs              bool
	catalogCohorts            bool

	// Budget overrides WriterBudget (tests).
	Budget time.Duration

	mu             sync.Mutex
	stats          Stats
	batch          int    // records per dispatch transaction (0: passBatch)
	selectionBatch [2]int // raw/derived planning feedback; zero means selectionBatchLimit
}

// batchSize is the number of records the next retention transaction
// takes.
func (s *Service) batchSize() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.batch == 0 {
		return passBatch
	}
	return s.batch
}

func selectionMode(phase string) int {
	if phase == KindDerived {
		return 1
	}
	return 0
}

func (s *Service) selectionBatchSize(phase string) int {
	mode := selectionMode(phase)
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.selectionBatch[mode] == 0 {
		return selectionBatchLimit
	}
	return s.selectionBatch[mode]
}

// Stats count a service's retention work since it started (KS-19 Q-01):
// records whose raw and derived expiry completed (a record is counted
// once per stage, however many steps it took), the deletion intent rows
// and the transactions that took, the catalog keys those transactions
// wrote and how long they held the catalog's single writer.
type Stats struct {
	RawExpired     uint64        `json:"raw_expired"`
	DerivedExpired uint64        `json:"derived_expired"`
	IntentRows     uint64        `json:"intent_rows"`
	Transactions   uint64        `json:"transactions"`
	Writes         uint64        `json:"writes"`
	WriterTime     time.Duration `json:"writer_time"`
	MaxHold        time.Duration `json:"max_hold"`
	// Batch is the dispatch work bound; planning has independent feedback.
	Batch                 int `json:"batch"`
	SelectionBatch        int `json:"selection_batch"`
	DerivedSelectionBatch int `json:"derived_selection_batch"`
}

// Stats returns the service's counters.
func (s *Service) Stats() Stats {
	s.mu.Lock()
	defer s.mu.Unlock()
	st := s.stats
	st.Batch = s.batch
	if st.Batch == 0 {
		st.Batch = passBatch
	}
	st.SelectionBatch = s.selectionBatch[0]
	if st.SelectionBatch == 0 {
		st.SelectionBatch = selectionBatchLimit
	}
	st.DerivedSelectionBatch = s.selectionBatch[1]
	if st.DerivedSelectionBatch == 0 {
		st.DerivedSelectionBatch = selectionBatchLimit
	}
	return st
}

// SetExpiryObserver is for bounded in-process qualification. Install before
// serving; the observer must not call Store or alter retention state.
func (s *Service) SetExpiryObserver(fn func(ExpiryCommit)) { s.expiryObserver = fn }

// update counts only confirmed successful retirement transactions.
func (s *Service) update(fn func(*store.Tx) error) (result error) {
	return s.updateMode(fn, -1)
}

func (s *Service) updateSelection(phase string, fn func(*store.Tx) error) error {
	return s.updateMode(fn, selectionMode(phase))
}

func (s *Service) updateMode(fn func(*store.Tx) error, selection int) (result error) {
	observer := s.expiryObserver
	confirmed := false
	var began time.Time
	var sequence uint64
	if observer != nil {
		began = time.Now()
		sequence = s.expiryObservationSequence.Add(1)
	}
	var raw, derived, intents int
	if observer != nil {
		defer func() {
			if confirmed && result == nil && (raw > 0 || derived > 0) {
				observer(ExpiryCommit{Sequence: sequence, StartedAt: began, CompletedAt: time.Now(), Raw: uint64(raw), Derived: uint64(derived)})
			}
		}()
	}
	cost, err := s.st.UpdateCostLane(catalog.LaneRetention, func(tx *store.Tx) error {
		if err := fn(tx); err != nil {
			return err
		}
		raw, derived = tx.Expired()
		intents = tx.PutsIn(bucketIntents) + tx.PutsIn(catalogPairBucket)
		return nil
	})
	if err != nil {
		return err
	}
	confirmed = true
	budget := s.Budget
	if budget <= 0 {
		budget = WriterBudget
	}
	s.mu.Lock()
	st := &s.stats
	st.RawExpired += uint64(raw)
	st.DerivedExpired += uint64(derived)
	st.IntentRows += uint64(intents)
	st.Transactions++
	st.Writes += uint64(cost.Writes)
	st.WriterTime += cost.Hold
	st.MaxHold = max(st.MaxHold, cost.Hold)
	s.adjustBatchLocked(cost.Hold, budget, selection, raw+derived+intents > 0)
	s.mu.Unlock()
	// Yield the writer for a moment after a long transaction, so the
	// writes waiting behind bulk retention go first.
	if cost.Hold > budget/2 {
		time.Sleep(min(cost.Hold/4, 5*time.Millisecond))
	}
	return nil
}

// The caller holds mu. Work in one cost class must not erase another
// class's backoff: a cheap intent update says nothing about expiry I/O.
func (s *Service) adjustBatchLocked(held, budget time.Duration, selection int, productive bool) {
	batch, limit := &s.batch, passBatch
	if selection >= 0 {
		batch, limit = &s.selectionBatch[selection], selectionBatchLimit
	}
	if *batch == 0 {
		*batch = limit
	}
	switch {
	case held > budget:
		*batch = max(minBatch, *batch/2)
	case held < budget/2 && (selection < 0 || productive):
		*batch = min(limit, *batch+limit/8)
	}
}

// New creates the service; arch is nil without an archive.
func New(st *store.Store, arch *Archive, log *slog.Logger) *Service {
	if log == nil {
		log = slog.Default()
	}
	if catalogPairWriteMode != "" && catalogPairWriteMode != "paired" {
		panic("unsupported catalog outcome qualification mode")
	}
	if lifecycleCohortWriteMode != "" && lifecycleCohortWriteMode != "cohorts" {
		panic("unsupported lifecycle cohort qualification mode")
	}
	if lifecycleCohortWriteMode != "" && catalogPairWriteMode != "" {
		panic("conflicting lifecycle qualification modes")
	}
	svc := &Service{st: st, arch: arch, log: log, Interval: defaultInterval, catalogPairs: catalogPairWriteMode == "paired", catalogCohorts: lifecycleCohortWriteMode == "cohorts"}
	st.AddGroupExceptionCopied(revisitOrdinaryEvidence)
	// A retired HTTP group has no per-record deletion intents. Its members
	// are still completed deletions of the target's policy, so the status a
	// client reads counts them as it counts ordinary ones.
	st.AddHTTPGroupRetired(func(tx *store.Tx, target string, raw, derived uint64) error {
		if raw+derived == 0 {
			return nil
		}
		var done int
		if _, err := tx.Get(bucketCounts, target+"\x00"+contract.IntentDone, &done); err != nil {
			return err
		}
		return tx.Put(bucketCounts, target+"\x00"+contract.IntentDone, done+int(raw+derived))
	})
	st.AddProtectionReleased(revisitOrdinaryEvidence)
	st.AddArchiveOrphanWork(func(tx *store.Tx, id string) error {
		return work.Enqueue(tx, Queue, work.LaneBulk, "s:"+id, st.Now(), nil)
	})
	st.AddGroupPayloadWork(func(tx *store.Tx, group string) error {
		return work.Enqueue(tx, SharedQueue, work.LaneBulk, "g:"+group, st.Now(), nil)
	})
	st.AddSharedFileWork(func(tx *store.Tx, id string, created bool) error {
		// A newly published file contains no retired members. Its first
		// real retirement schedules collection atomically with that fact.
		// Orphan preparation recovery has its separate directory collector.
		if created {
			return nil
		}
		return work.Enqueue(tx, SharedQueue, work.LaneBulk, "f:"+id, st.Now(), nil)
	})
	return svc
}

// CatalogOutcomeEncoding reports the actual writer representation to diagnostic
// qualification tooling. It changes no lookup/read compatibility.
func (s *Service) CatalogOutcomeEncoding() string {
	if s.catalogCohorts {
		return "cohorts"
	}
	if s.catalogPairs {
		return "paired"
	}
	return "individual"
}

// Scope is this installation's ownership scope.
func (s *Service) Scope() contract.RetentionScope {
	sc := contract.RetentionScope{Installation: s.st.Installation(), CatalogID: s.st.CatalogID()}
	if s.arch != nil {
		sc.ArchiveBucket, sc.ArchivePrefix = s.arch.Bucket, s.arch.Prefix
	}
	return sc
}

// ScopeFor returns the installation's scope to a principal that
// administers retention for target: a policy must name it, so a custodian
// learns it here rather than from the operator.
func (s *Service) ScopeFor(p contract.Principal, target string) (contract.RetentionScope, error) {
	if err := s.st.View(func(tx *store.Tx) error { return s.require(tx, p, target, contract.CapRetentionAdminister) }); err != nil {
		return contract.RetentionScope{}, err
	}
	return s.Scope(), nil
}

// Classes declares every data class's retention dependency.
func Classes() []contract.RetentionClass {
	return []contract.RetentionClass{
		{Class: "raw", Location: "catalog record row, local blob files", Dependency: "routine raw period; held, preserved or archive-pending records wait; readers postpone file removal"},
		{Class: "archive", Location: "exact object versions of committed segments and manifests", Dependency: "deleted only when every record of the segment is raw-expired and none is held or preserved; locked or denied versions stay blocked"},
		{Class: "derived", Location: "catalog observations, time index, request features, transaction rows, custody rows", Dependency: "derived-history period, after raw expiry; a minimal tombstone remains"},
		{Class: "history", Location: "incidents, actions, assessments, audit, journal", Dependency: "not deleted by routine retention (the journal has its own retention floor)"},
		{Class: "spool", Location: "gateway spool", Dependency: "removed by the gateway after a durable receipt"},
		{Class: "caches", Location: "key cache, opened segment indexes", Dependency: "in memory, bounded time to live (keys.cache_ttl_s; one minute for segment indexes)"},
		{Class: "operator", Location: "backups, PostgreSQL WAL and free pages, bbolt free pages, filesystem and storage snapshots", Dependency: "operator-managed; deleting rows makes no erasure claim for them"},
	}
}

func digest(spec contract.RetentionPolicySpec) string {
	data, _ := json.Marshal(spec)
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func validate(spec contract.RetentionPolicySpec) *contract.APIError {
	if spec.Format != contract.FormatRetentionPolicy {
		return contract.Errorf(contract.ErrPolicyInvalid, "format must be %s", contract.FormatRetentionPolicy)
	}
	if spec.RawSeconds < contract.MinRetentionSeconds || spec.RawSeconds > contract.MaxRetentionSeconds || spec.DerivedSeconds < spec.RawSeconds || spec.DerivedSeconds > contract.MaxRetentionSeconds {
		return contract.Errorf(contract.ErrPolicyInvalid, "raw_seconds and derived_seconds must be within %d..%d and derived_seconds at least raw_seconds", contract.MinRetentionSeconds, contract.MaxRetentionSeconds)
	}
	return nil
}

// require checks the principal's capability on target.
func (s *Service) require(tx *store.Tx, p contract.Principal, target, capability string) error {
	scope, err := auth.LoadScope(tx, p, s.st.Now())
	if err != nil {
		return err
	}
	_, err = scope.RequireCapability(target, capability)
	return err
}

// Plan computes a dry-run plan of a policy and stores it.
func (s *Service) Plan(p contract.Principal, req contract.RetentionPlanRequest) (contract.RetentionPlan, error) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	spec := req.Policy
	if apiErr := validate(spec); apiErr != nil {
		return contract.RetentionPlan{}, apiErr
	}
	if err := s.st.View(func(tx *store.Tx) error { return s.require(tx, p, spec.Target, contract.CapRetentionAdminister) }); err != nil {
		return contract.RetentionPlan{}, err
	}
	now := s.st.Now()
	plan := contract.RetentionPlan{Format: contract.FormatRetentionPlan, PlanID: contract.NewID("rp"), Policy: spec, Digest: digest(spec), ComputedAt: now,
		ValidUntil: now.Add(planValidity), State: "applicable", Problems: []string{}, Warnings: []string{}, Classes: Classes()}
	if spec.Scope != s.Scope() {
		plan.Problems = append(plan.Problems, "scope does not match this installation's catalog and archive; another installation's or a predecessor's data is never adopted")
	}
	if s.arch != nil && spec.Enabled {
		rep, err := s.arch.Writer.Preflight(ctx)
		if err != nil {
			plan.Problems = append(plan.Problems, "archive bucket preflight failed: "+err.Error())
		} else {
			plan.Problems = append(plan.Problems, archive.CheckBucket(rep, s.arch.Prefix)...)
			if rep.ObjectLock {
				plan.Warnings = append(plan.Warnings, "Object Lock is enabled: versions under retention stay blocked until their lock passes")
			}
			for _, r := range rep.Lifecycle {
				days := r.ExpirationDays
				if r.NoncurrentDays > 0 && (days == 0 || r.NoncurrentDays < days) {
					days = r.NoncurrentDays
				}
				if days > 0 && int64(days)*86400 < spec.RawSeconds && (strings.HasPrefix(s.arch.Prefix, r.Prefix) || strings.HasPrefix(r.Prefix, s.arch.Prefix)) {
					plan.Problems = append(plan.Problems, fmt.Sprintf("lifecycle rule %s expires archive versions after %d days, earlier than the policy's raw period", r.ID, days))
				}
			}
		}
		if s.arch.Deleter == nil {
			plan.Warnings = append(plan.Warnings, "no retention deleter credentials are configured: archived versions are not deleted and their intents stay blocked")
		}
	}
	if s.st.GroupRetention() != nil {
		plan.Warnings = append(plan.Warnings, "Grouped sensor periods start after publication and sealing. Impact uses group summaries plus exceptions; raw byte estimates count sealed envelopes, not physical storage.")
	}
	if !spec.Enabled {
		plan.Warnings = append(plan.Warnings, "the policy disables deletion for the target")
	}
	if len(plan.Problems) > 0 {
		plan.State = "refused"
	}
	// Impact is advisory snapshot data. Computing it must not hold the
	// writer while every eligible record and protection is inspected.
	err := s.st.View(func(tx *store.Tx) error {
		if err := s.require(tx, p, spec.Target, contract.CapRetentionAdminister); err != nil {
			return err
		}
		now = s.st.Now()
		plan.ComputedAt, plan.ValidUntil = now, now.Add(planValidity)
		impact, err := s.impact(tx, spec, now)
		if err == nil {
			plan.Impact = impact
		}
		return err
	})
	if err != nil {
		return plan, err
	}
	err = s.st.Update(func(tx *store.Tx) error {
		// Authority may have changed during the read. Installing a policy
		// still requires Apply, and every deletion rechecks current guards.
		if err := s.require(tx, p, spec.Target, contract.CapRetentionAdminister); err != nil {
			return err
		}
		if !s.st.Now().Before(plan.ValidUntil) {
			return contract.Errorf(contract.ErrPreviewInvalid, "the preview expired while it was computed; plan again")
		}
		return tx.Put(bucketPlans, plan.PlanID, storedPlan{RetentionPlan: plan, Principal: p.PrincipalID})
	})
	return plan, err
}

// impact counts what spec would do now (bounded scan).
func (s *Service) impact(tx *store.Tx, spec contract.RetentionPolicySpec, now time.Time) (contract.RetentionImpact, error) {
	var im contract.RetentionImpact
	if !spec.Enabled {
		return im, nil
	}
	rawCut := now.Add(-time.Duration(spec.RawSeconds) * time.Second)
	derivedCut := now.Add(-time.Duration(spec.DerivedSeconds) * time.Second)
	held, err := evidenceSet(tx, bucketHeld)
	if err != nil {
		return im, err
	}
	claimed, err := evidenceSet(tx, bucketClaims)
	if err != nil {
		return im, err
	}
	protections := &protections{held: held, claimed: claimed}
	batch := make([]string, 0, 256)
	flush := func() error {
		if len(batch) == 0 {
			return nil
		}
		tx.DiscardReadCache()
		tx.PrefetchRecordFacts(batch)
		archive.PrefetchCustody(tx, batch)
		for _, id := range batch {
			f, err := tx.RecordFacts(id)
			if err != nil {
				return err
			}
			if !f.Found {
				continue
			}
			why, err := s.blockerIn(tx, protections, id, KindRaw)
			if err != nil {
				return err
			}
			switch why {
			case "held":
				im.Held++
				continue
			case "preserved":
				im.Preserved++
				continue
			case "archive_pending":
				im.ArchivePending++
				continue
			}
			if f.Tombstone == nil {
				im.RawEligible++
				im.RawBytes += f.Bytes
			}
			if !f.ObservedAt.After(derivedCut) {
				im.DerivedEligible++
			}
		}
		batch = batch[:0]
		return nil
	}
	for _, index := range recordIndexes {
		if im.Truncated {
			break
		}
		err = tx.RecordIndex(index, spec.Target, "", rawCut, func(_ string, id string) error {
			im.Scanned++
			if im.Scanned > 100000 {
				im.Truncated = true
				return store.ErrStop
			}
			batch = append(batch, id)
			if len(batch) == cap(batch) {
				return flush()
			}
			return nil
		})
		if err != nil {
			return im, err
		}
		if err = flush(); err != nil {
			return im, err
		}
	}
	grouped, err := tx.GroupRetentionImpact(spec.Target, spec.RawSeconds, spec.DerivedSeconds, now)
	if err != nil {
		return im, err
	}
	im.RawEligible += grouped.RawEligible
	im.RawBytes += grouped.RawBytes
	im.DerivedEligible += grouped.DerivedEligible
	im.Held += grouped.Held
	im.Preserved += grouped.Preserved
	im.ArchivePending += grouped.ArchivePending
	im.Scanned += grouped.Scanned
	return im, nil
}

// blocker says why a record must not be deleted now ("" when nothing
// stops it). A preserved record keeps its derived history (its raw
// routine copies may expire; the preserved copy serves reads).
func (s *Service) blocker(tx *store.Tx, evidenceID string) (string, error) {
	return s.blockerFor(tx, evidenceID, KindRaw)
}

func (s *Service) blockerFor(tx *store.Tx, evidenceID, phase string) (string, error) {
	return s.blockerIn(tx, nil, evidenceID, phase)
}

// blockerIn is blockerFor with a pass's protections (nil: each looked up).
func (s *Service) blockerIn(tx *store.Tx, p *protections, evidenceID, phase string) (string, error) {
	if phase == KindDerived {
		if protected, err := tx.GroupNeedsMetadata(evidenceID); err != nil {
			return "", err
		} else if protected {
			return "held", nil
		}
	}
	if phase == KindRaw {
		if raw, err := tx.GroupNeedsRaw(evidenceID); err != nil {
			return "", err
		} else if raw {
			return "held", nil
		}
	}
	if pending, err := tx.PendingConsumer(evidenceID); err != nil {
		return "", err
	} else if pending {
		return "consumer_pending", nil
	}
	if phase == KindDerived && tx.GetRaw(bucketMarks, evidenceID) != nil {
		return "preserved", nil
	}
	if held, err := p.has(tx, bucketHeld, evidenceID); err != nil {
		return "", err
	} else if held {
		return "held", nil
	}
	if claimed, err := p.has(tx, bucketClaims, evidenceID); err != nil {
		return "", err
	} else if claimed {
		return "preserved", nil
	}
	c, err := archive.GetCustody(tx, evidenceID)
	if err != nil {
		return "", err
	}
	if c != nil && (c.State == contract.ArchivePending || c.State == contract.ArchiveOverdue) {
		return "archive_pending", nil
	}
	return "", nil
}

// Apply applies a planned policy as the target's next revision.
func (s *Service) Apply(p contract.Principal, target string, req contract.ApplyRetentionRequest) (contract.RetentionPolicy, error) {
	var out contract.RetentionPolicy
	err := s.st.Update(func(tx *store.Tx) error {
		if err := s.require(tx, p, target, contract.CapRetentionAdminister); err != nil {
			return err
		}
		var plan storedPlan
		found, err := tx.Get(bucketPlans, req.PlanID, &plan)
		if err != nil {
			return err
		}
		now := s.st.Now()
		switch {
		case !found || plan.Policy.Target != target:
			return contract.Errorf(contract.ErrNotFound, "plan not found for this target")
		case plan.State != "applicable":
			return contract.Errorf(contract.ErrPolicyInvalid, "the plan was refused: %s", strings.Join(plan.Problems, "; "))
		case !now.Before(plan.ValidUntil):
			return contract.Errorf(contract.ErrPreviewInvalid, "the plan expired; plan the policy again")
		case plan.Digest != digest(plan.Policy) || plan.Policy.Scope != s.Scope():
			return contract.Errorf(contract.ErrPolicyInvalid, "the plan no longer matches this installation's scope")
		}
		var cur contract.RetentionPolicy
		if _, err := tx.Get(bucketPolicies, target, &cur); err != nil {
			return err
		}
		out = contract.RetentionPolicy{RetentionPolicySpec: plan.Policy, Revision: cur.Revision + 1, PlanID: plan.PlanID, AppliedBy: p.PrincipalID, AppliedAt: now}
		if err := tx.Put(bucketPolicies, target, out); err != nil {
			return err
		}
		if err := tx.WakeEvidenceGroups(target); err != nil {
			return err
		}
		if err := tx.Put(bucketRevisions, fmt.Sprintf("%s\x00%08d", target, out.Revision), out); err != nil {
			return err
		}
		if err := tx.Audit(contract.AuditEntry{Principal: p.PrincipalID, Operation: "retention.apply", Target: target, Subject: plan.PlanID, Outcome: "allowed", Reason: req.Reason}); err != nil {
			return err
		}
		if s.wake != nil {
			tx.OnCommit(s.wake)
		}
		return work.Enqueue(tx, Queue, work.LaneBulk, "t:"+target, now, nil)
	})
	if err != nil {
		return out, err
	}
	return s.Policy(p, target)
}

// Policy returns the target's current policy with its deletion status.
func (s *Service) Policy(p contract.Principal, target string) (contract.RetentionPolicy, error) {
	var out contract.RetentionPolicy
	err := s.st.View(func(tx *store.Tx) error {
		// A read is run again on a fresh snapshot if a group slot it had
		// not read yet was retired under it (Store.View): start over.
		out = contract.RetentionPolicy{}
		if err := s.require(tx, p, target, contract.CapRetentionAdminister); err != nil {
			return err
		}
		found, err := tx.Get(bucketPolicies, target, &out)
		if err != nil {
			return err
		}
		if !found {
			return contract.Errorf(contract.ErrNotFound, "no retention policy for this target (deletion is off)")
		}
		out.Status, err = status(tx, target)
		return err
	})
	return out, err
}

// status reports a target's intent counts and blocked reasons.
func status(tx *store.Tx, target string) (contract.RetentionStatus, error) {
	st := contract.RetentionStatus{Reasons: []string{}}
	for _, x := range []struct {
		state string
		n     *int
	}{{contract.IntentPlanned, &st.Planned}, {contract.IntentDispatched, &st.Dispatched}, {contract.IntentDone, &st.Done}, {contract.IntentBlocked, &st.Blocked}, {contract.IntentCancelled, &st.Cancelled}} {
		if _, err := tx.Get(bucketCounts, target+"\x00"+x.state, x.n); err != nil {
			return st, err
		}
	}
	if st.Blocked == 0 {
		return st, nil
	}
	err := tx.ForEach(bucketActive, target+"\x00", "", func(k string, _ []byte) error {
		var in Intent
		if _, err := tx.Get(bucketIntents, k[strings.LastIndexByte(k, 0)+1:], &in); err != nil {
			return err
		}
		if in.State == contract.IntentBlocked && !contains(st.Reasons, in.Reason) {
			st.Reasons = append(st.Reasons, in.Reason)
		}
		if len(st.Reasons) == 16 {
			return store.ErrStop
		}
		return nil
	})
	return st, err
}

func contains(list []string, v string) bool {
	for _, x := range list {
		if x == v {
			return true
		}
	}
	return false
}

// PlanByID returns a stored plan.
func (s *Service) PlanByID(p contract.Principal, id string) (contract.RetentionPlan, error) {
	var plan storedPlan
	err := s.st.View(func(tx *store.Tx) error {
		found, err := tx.Get(bucketPlans, id, &plan)
		if err != nil {
			return err
		}
		if !found {
			return contract.Errorf(contract.ErrNotFound, "plan not found")
		}
		if err := s.require(tx, p, plan.Policy.Target, contract.CapRetentionAdminister); err != nil {
			return contract.Errorf(contract.ErrNotFound, "plan not found")
		}
		return nil
	})
	return plan.RetentionPlan, err
}

func intentOf(tx *store.Tx, kind, subject string) (*Intent, error) {
	id := tx.GetRaw(bucketIntentOf, kind+"\x00"+subject)
	if id == nil {
		if kind != KindRaw && kind != KindDerived {
			return nil, nil
		}
		pair, err := readCatalogPair(tx, subject)
		if err != nil || pair == nil {
			return nil, err
		}
		if _, err := validatePairRecord(tx, pair); err != nil {
			return nil, err
		}
		return pair.intent(kind), nil
	}
	if kind == KindRaw || kind == KindDerived {
		if in, yes, err := readLifecycleIntent(tx, kind, subject, id); yes || err != nil {
			return in, err
		}
	}
	if _, ref, err := parseDoneReference(id); err != nil {
		return nil, err
	} else if ref {
		_, err := lookupDoneReference(tx, subject, kind, id)
		return nil, err
	}
	var in Intent
	found, err := tx.Get(bucketIntents, string(id), &in)
	if err != nil {
		return nil, err
	}
	if !found {
		return nil, errors.New("individual outcome alias has no matching row")
	}
	return &in, nil
}

// putIntent records an intent whose previous state was prev ("" for a new
// one), keeping the active index and the per-state counts.
func putIntent(tx *store.Tx, in *Intent, prev string) error {
	in.UpdatedAt = tx.Store().Now()
	if in.State == contract.IntentDone && (in.Kind == KindRaw || in.Kind == KindDerived) {
		if err := tx.Delete(bucketDeferred, in.Target+"\x00"+in.Kind+"\x00"+in.Subject); err != nil {
			return err
		}
	}
	if finished(in.State) && !finished(prev) {
		if err := changeOutcomeRefs(tx, in, 1); err != nil {
			return err
		}
	}
	key := in.ID
	if in.State == contract.IntentDone || in.State == contract.IntentCancelled {
		key = completedKey(in)
		if active(prev) {
			if err := tx.Delete(bucketIntents, in.ID); err != nil {
				return err
			}
		} else if finished(prev) {
			old := tx.GetRaw(bucketIntentOf, in.Kind+"\x00"+in.Subject)
			if old != nil && string(old) != key {
				var previous Intent
				if found, err := tx.Get(bucketIntents, string(old), &previous); err != nil {
					return err
				} else if found && previous.ID == in.ID {
					if err := tx.Delete(bucketIntents, string(old)); err != nil {
						return err
					}
				}
			}
		}
	}
	if err := tx.Put(bucketIntents, key, in); err != nil {
		return err
	}
	if err := tx.PutRaw(bucketIntentOf, in.Kind+"\x00"+in.Subject, []byte(key)); err != nil {
		return err
	}
	if err := scheduleResourceHistory(tx, in); err != nil {
		return err
	}
	if prev == in.State {
		return nil
	}
	for _, x := range []struct {
		state string
		delta int
	}{{prev, -1}, {in.State, 1}} {
		if x.state == "" {
			continue
		}
		key := in.Target + "\x00" + x.state
		var n int
		if _, err := tx.Get(bucketCounts, key, &n); err != nil {
			return err
		}
		if err := tx.Put(bucketCounts, key, max(0, n+x.delta)); err != nil {
			return err
		}
	}
	key = in.Target + "\x00" + in.Kind + "\x00" + in.ID
	if active(in.State) {
		return tx.PutRaw(bucketActive, key, nil)
	}
	if prev == "" {
		return nil // never active
	}
	return tx.Delete(bucketActive, key)
}

// cancelPlanned cancels a planned intent for a protection placed before
// its dispatch; the record joins the deferred set, so it is planned again
// once nothing protects it.
func cancelPlanned(tx *store.Tx, in *Intent, reason string) error {
	in.State, in.Reason = contract.IntentCancelled, reason
	if err := putIntent(tx, in, contract.IntentPlanned); err != nil {
		return err
	}
	return tx.PutRaw(bucketDeferred, in.Target+"\x00"+in.Kind+"\x00"+in.Subject, []byte(reason))
}

func active(state string) bool {
	return state == contract.IntentPlanned || state == contract.IntentDispatched || state == contract.IntentBlocked
}

// PlaceHold records a hold. For each record it either protects it
// (cancelling any planned deletion) or answers too_late with the deletion
// intent that had already started; it never reports absent bytes as held.
func (s *Service) PlaceHold(p contract.Principal, req contract.HoldRequest) (contract.Hold, error) {
	var out contract.Hold
	err := s.st.Update(func(tx *store.Tx) error {
		if err := s.require(tx, p, req.Target, contract.CapEvidenceHold); err != nil {
			return err
		}
		keyRow := p.PrincipalID + "\x00" + req.IdempotencyKey
		if id := tx.GetRaw(bucketHoldKeys, keyRow); id != nil {
			_, err := tx.Get(bucketHolds, string(id), &out)
			return err
		}
		now := s.st.Now()
		out = contract.Hold{Format: contract.FormatHold, HoldID: contract.NewID("hd"), Target: req.Target, Principal: p.PrincipalID, Reason: req.Reason, State: "active", CreatedAt: now}
		seen := map[string]bool{}
		for _, ev := range req.EvidenceIDs {
			if seen[ev] {
				continue
			}
			seen[ev] = true
			f, err := tx.RecordFacts(ev)
			if err != nil {
				return err
			}
			if !f.Found || f.Target != req.Target {
				return contract.Errorf(contract.ErrCitationInvalid, "not evidence of this target").WithDetail("evidence_id", ev)
			}
			outcome := contract.HoldOutcome{EvidenceID: ev, Outcome: "held"}
			for _, kind := range []string{KindRaw, KindDerived} {
				in, err := intentOf(tx, kind, ev)
				if err != nil {
					return err
				}
				if in == nil || in.State == contract.IntentCancelled {
					continue
				}
				if in.State == contract.IntentPlanned {
					if err := cancelPlanned(tx, in, "hold "+out.HoldID); err != nil {
						return err
					}
					continue
				}
				outcome = contract.HoldOutcome{EvidenceID: ev, Outcome: "too_late", IntentID: in.ID, IntentState: in.State}
				break
			}
			if outcome.Outcome == "held" && f.Tombstone != nil {
				outcome = contract.HoldOutcome{EvidenceID: ev, Outcome: "too_late", IntentState: contract.IntentDone}
			}
			if outcome.Outcome == "held" {
				if err := tx.ProtectGroupEvidence(ev, "hold", out.HoldID, true); err != nil {
					return err
				}
				if err := tx.PutRaw(bucketHeld, ev+"\x00"+out.HoldID, nil); err != nil {
					return err
				}
			}
			out.Records = append(out.Records, outcome)
		}
		if err := tx.Put(bucketHolds, out.HoldID, out); err != nil {
			return err
		}
		if err := tx.PutRaw(bucketHoldKeys, keyRow, []byte(out.HoldID)); err != nil {
			return err
		}
		return tx.Audit(contract.AuditEntry{Principal: p.PrincipalID, Operation: "evidence.hold", Target: req.Target, Subject: out.HoldID, Outcome: "allowed", Reason: req.Reason})
	})
	return out, err
}

// GetHold returns a hold to a principal that may hold on its target.
func (s *Service) GetHold(p contract.Principal, id string) (contract.Hold, error) {
	var out contract.Hold
	err := s.st.View(func(tx *store.Tx) error {
		found, err := tx.Get(bucketHolds, id, &out)
		if err != nil {
			return err
		}
		if !found || s.require(tx, p, out.Target, contract.CapEvidenceHold) != nil {
			return contract.Errorf(contract.ErrNotFound, "hold not found")
		}
		return nil
	})
	return out, err
}

// ReleaseHold ends a hold; its records become eligible again unless
// another hold or claim protects them.
func (s *Service) ReleaseHold(p contract.Principal, id string, req contract.ReleaseHoldRequest) (contract.Hold, error) {
	var out contract.Hold
	err := s.st.Update(func(tx *store.Tx) error {
		found, err := tx.Get(bucketHolds, id, &out)
		if err != nil {
			return err
		}
		if !found || s.require(tx, p, out.Target, contract.CapEvidenceHold) != nil {
			return contract.Errorf(contract.ErrNotFound, "hold not found")
		}
		if out.State == "released" {
			// A retry can also repair a copy stranded by an older writer.
			for _, r := range out.Records {
				if r.Outcome == "held" {
					if err := revisitOrdinaryEvidence(tx, r.EvidenceID); err != nil {
						return err
					}
				}
			}
			return nil
		}
		now := s.st.Now()
		out.State, out.ReleasedAt = "released", &now
		for _, r := range out.Records {
			if r.Outcome == "held" {
				if err := tx.ReleaseGroupEvidence(r.EvidenceID, "hold", id); err != nil {
					return err
				}
				if err := tx.Delete(bucketHeld, r.EvidenceID+"\x00"+id); err != nil {
					return err
				}
				if err := revisitOrdinaryEvidence(tx, r.EvidenceID); err != nil {
					return err
				}
			}
		}
		if err := tx.Put(bucketHolds, id, out); err != nil {
			return err
		}
		if err := tx.Audit(contract.AuditEntry{Principal: p.PrincipalID, Operation: "evidence.hold_release", Target: out.Target, Subject: id, Outcome: "allowed", Reason: req.Reason}); err != nil {
			return err
		}
		return work.Enqueue(tx, Queue, work.LaneBulk, "t:"+out.Target, now, nil)
	})
	return out, err
}

// Runner runs retention passes (bulk lane, its own lease).
func (s *Service) Runner() *work.Runner {
	r := &work.Runner{Store: s.st, Name: LeaseName, Owner: "retention/" + contract.NewID("wk"), Queue: Queue, Handle: s.Handle, Log: s.log}
	s.wake = r.Wake
	return r
}

// SharedFileRunner keeps physical file work independent of target expiry.
// Existing f: jobs in Queue still drain through Runner for compatibility.
func (s *Service) SharedFileRunner() *work.Runner {
	return &work.Runner{Store: s.st, Name: SharedLeaseName, Owner: "shared-collector/" + contract.NewID("wk"), Queue: SharedQueue, Handle: s.Handle, Log: s.log}
}

// Handle runs one retention item: a target pass ("t:") or a segment check
// ("s:").
func (s *Service) Handle(ctx context.Context, lease work.Lease, it work.Item) error {
	var more bool
	var err error
	switch {
	case strings.HasPrefix(it.Key, "t:"):
		more, err = s.pass(ctx, lease, strings.TrimPrefix(it.Key, "t:"))
	case strings.HasPrefix(it.Key, "g:"):
		return s.update(func(tx *store.Tx) error {
			if err := lease.Check(tx); err != nil {
				return err
			}
			current, err := work.Get(tx, it.Queue, it.Key)
			if err != nil {
				return err
			}
			if current == nil {
				return work.ErrItemChanged
			}
			if err := work.CheckItem(current, it); err != nil {
				return err
			}
			more, err := tx.WakeGroupSharedFiles(strings.TrimPrefix(it.Key, "g:"), 8)
			if err != nil {
				return err
			}
			if more {
				return work.Defer(tx, it, s.st.Now().Add(100*time.Millisecond), nil)
			}
			return complete(tx, it)
		})
	case strings.HasPrefix(it.Key, "f:"):
		done, report, err := s.st.CollectSharedFile(ctx, strings.TrimPrefix(it.Key, "f:"), func(tx *store.Tx) error {
			if err := lease.Check(tx); err != nil {
				return err
			}
			current, err := work.Get(tx, it.Queue, it.Key)
			if err != nil {
				return err
			}
			if current == nil {
				return work.ErrItemChanged
			}
			return work.CheckItem(current, it)
		})
		if err != nil {
			return err
		}
		if s.Faults != nil && s.Faults.BeforeSharedComplete != nil {
			if err := s.Faults.BeforeSharedComplete(); err != nil {
				return err
			}
		}
		return s.update(func(tx *store.Tx) error {
			if err := lease.Check(tx); err != nil {
				return err
			}
			if done || report.WaitingNative {
				if report.NoGarbage || report.WaitingNative {
					revision, found, err := tx.SharedFileRevision(strings.TrimPrefix(it.Key, "f:"))
					if err != nil {
						return err
					}
					if !found || revision != report.Revision {
						return work.ErrItemChanged
					}
				}
				return complete(tx, it)
			}
			return work.Defer(tx, it, s.st.Now().Add(100*time.Millisecond), nil)
		})
	case strings.HasPrefix(it.Key, "s:"):
		var done bool
		done, err = s.segment(ctx, lease, strings.TrimPrefix(it.Key, "s:"))
		if err == nil && done {
			return s.update(func(tx *store.Tx) error {
				if err := lease.Check(tx); err != nil {
					return err
				}
				return complete(tx, it)
			})
		}
	}
	if err != nil {
		return err
	}
	next := s.st.Now().Add(s.Interval)
	if more {
		next = s.st.Now()
	}
	return s.update(func(tx *store.Tx) error {
		if err := lease.Check(tx); err != nil {
			return err
		}
		cur, err := work.Get(tx, it.Queue, it.Key)
		if err != nil || cur == nil {
			return err
		}
		if !more && strings.HasPrefix(it.Key, "t:") {
			next, err = s.nextEligibility(tx, strings.TrimPrefix(it.Key, "t:"), next)
			if err != nil {
				return err
			}
		}
		return work.Defer(tx, *cur, next, nil)
	})
}

// nextEligibility avoids a full idle interval when a non-full pass caught
// up just before the next record becomes eligible. The persisted cursors
// bound each lookup; at most64 rows per index are inspected. One-second
// coalescing bounds wakeups on a continuously active target. Idle targets
// keep the ordinary interval, and every actual deletion still rechecks
// the policy and protections in its own transaction.
func (s *Service) nextEligibility(tx *store.Tx, target string, next time.Time) (time.Time, error) {
	pol, err := policyOf(tx, target)
	if err != nil || pol == nil || !pol.Enabled {
		return next, err
	}
	now := s.st.Now()
	for _, phase := range []string{KindRaw, KindDerived} {
		seconds := pol.RawSeconds
		if phase == KindDerived {
			seconds = pol.DerivedSeconds
		}
		period := time.Duration(seconds) * time.Second
		for _, index := range recordIndexes {
			ck := cursorKey(target, phase, pol.Revision) + indexSuffix(index)
			after := string(tx.GetRaw(bucketCursors, ck))
			scanned := 0
			err := tx.RecordIndex(index, target, after, next.Add(-period), func(_ string, id string) error {
				scanned++
				f, err := tx.RecordFacts(id)
				if err != nil {
					return err
				}
				expired := f.Tombstone != nil && (phase == KindRaw || f.Tombstone.DerivedExpiredAt != nil)
				if f.Found && !expired {
					at := f.ObservedAt.Add(period)
					if at.Before(now.Add(time.Second)) {
						at = now.Add(time.Second)
					}
					if at.Before(next) {
						next = at
					}
					return store.ErrStop
				}
				if scanned >= 64 {
					at := now.Add(time.Second)
					if at.Before(next) {
						next = at
					}
					return store.ErrStop
				}
				return nil
			})
			if err != nil {
				return next, err
			}
		}
	}
	return next, nil
}

func complete(tx *store.Tx, it work.Item) error {
	cur, err := work.Get(tx, it.Queue, it.Key)
	if err != nil || cur == nil {
		return err
	}
	return work.Complete(tx, *cur)
}

func policyOf(tx *store.Tx, target string) (*contract.RetentionPolicy, error) {
	var p contract.RetentionPolicy
	found, err := tx.Get(bucketPolicies, target, &p)
	if err != nil || !found {
		return nil, err
	}
	return &p, nil
}

// pass runs one bounded retention pass over a target: plan and dispatch
// raw expiry, revisit deferred records, then derived expiry. more reports
// that a batch filled and another pass should follow at once.
func (s *Service) pass(ctx context.Context, lease work.Lease, target string) (bool, error) {
	var pol *contract.RetentionPolicy
	if err := s.st.View(func(tx *store.Tx) error {
		var err error
		pol, err = policyOf(tx, target)
		return err
	}); err != nil {
		return false, err
	}
	if pol == nil {
		return false, nil
	}
	if !pol.Enabled {
		// Nothing new is planned. Planned intents are cancelled at their
		// dispatch check; deletions already dispatched finish.
		more := false
		for _, phase := range []string{KindRaw, KindDerived} {
			full, err := s.dispatchPlanned(ctx, lease, target, phase)
			if err != nil {
				return false, err
			}
			more = more || full
		}
		return more, nil
	}
	if s.Faults != nil && s.Faults.BeforePlan != nil {
		if err := s.Faults.BeforePlan(); err != nil {
			return false, err
		}
	}
	now := s.st.Now()
	more := false
	for _, phase := range []string{KindRaw, KindDerived} {
		cut := now.Add(-time.Duration(pol.RawSeconds) * time.Second)
		if phase == KindDerived {
			cut = now.Add(-time.Duration(pol.DerivedSeconds) * time.Second)
		}
		for _, index := range recordIndexes {
			full, err := s.planPhase(lease, pol, phase, index, cut)
			if err != nil {
				return false, err
			}
			more = more || full
		}
		if err := s.revisitDeferred(lease, pol, phase, cut); err != nil {
			return false, err
		}
		if s.Faults != nil && s.Faults.BeforeDispatch != nil {
			if err := s.Faults.BeforeDispatch(); err != nil {
				return false, err
			}
		}
		full, err := s.dispatchPlanned(ctx, lease, target, phase)
		if err != nil {
			return false, err
		}
		more = more || full
	}
	return more, nil
}

// recordIndexes are the record time indexes retention plans over: producer
// records' observations and (E05) sensor records. Each has its own cursor
// and frontier; the observation index keeps the E03 key names, so existing
// planning state stays valid.
var recordIndexes = []string{store.IndexObservations, store.IndexSensor}

func indexSuffix(index string) string {
	if index == store.IndexSensor {
		return "\x00sensor"
	}
	return ""
}

func cursorKey(target, phase string, revision int) string {
	return fmt.Sprintf("%s\x00%s\x00%08d", target, phase, revision)
}

// protectionScanLimit bounds the holds and preservation claims a pass reads
// whole; past it, each record's protection is looked up by itself.
const protectionScanLimit = 4096

// protections are the records a pass's transaction found held or claimed,
// read once per transaction (a pass never writes them; most installations
// hold few records). A nil set means its bucket was too large to read
// whole.
type protections struct {
	held, claimed map[string]bool
}

// has reports whether bucket holds a key of evidenceID.
func (p *protections) has(tx *store.Tx, bucket, evidenceID string) (bool, error) {
	if p != nil {
		set := p.held
		if bucket == bucketClaims {
			set = p.claimed
		}
		if set != nil {
			return set[evidenceID], nil
		}
	}
	found := false
	err := tx.ForEach(bucket, evidenceID+"\x00", "", func(string, []byte) error { found = true; return store.ErrStop })
	return found, err
}

// evidenceSet reads which evidence IDs bucket (keyed evidence ID \x00 ...)
// names, or nil when it holds more than protectionScanLimit keys.
func evidenceSet(tx *store.Tx, bucket string) (map[string]bool, error) {
	set, n := map[string]bool{}, 0
	err := tx.ForEach(bucket, "", "", func(k string, _ []byte) error {
		if n == protectionScanLimit {
			set = nil
			return store.ErrStop
		}
		n++
		if i := strings.IndexByte(k, 0); i >= 0 {
			set[k[:i]] = true
		}
		return nil
	})
	return set, err
}

// prefetch reads the rows a batch of records' planning or dispatch reads,
// one backend round trip per bucket where the backend can, so the records
// that follow one at a time read them from the transaction's cache. On
// PostgreSQL each row read singly was a round trip inside the catalog's
// single writer, about ten per record and phase, and retention fell far
// behind sensor ingest (KS-19, Q-01).
func prefetch(tx *store.Tx, phase string, ids []string) (*protections, error) {
	tx.PrefetchGroupProtection(ids)
	if len(ids) == 0 {
		return nil, nil
	}
	tx.Prefetch(outcomeRefs, ids)
	tx.PrefetchExpiry(ids, phase == KindDerived)
	archive.PrefetchCustody(tx, ids)
	prefetchIntents(tx, phase, ids)
	// Catalog-only raw expiry can finish derived deletion in this same
	// checked transaction, so ownership release must be prefetched here too.
	features.PrefetchHandleOwners(tx, ids, true)
	if phase == KindDerived {
		tx.Prefetch(bucketMarks, ids)
	}
	held, err := evidenceSet(tx, bucketHeld)
	if err != nil {
		return nil, err
	}
	claimed, err := evidenceSet(tx, bucketClaims)
	if err != nil {
		return nil, err
	}
	return &protections{held: held, claimed: claimed}, nil
}

// prefetchIntents reads the intents of kind for subjects (intentOf).
func prefetchIntents(tx *store.Tx, kind string, subjects []string) {
	if kind == KindRaw || kind == KindDerived {
		tx.Prefetch(catalogPairBucket, subjects)
	}
	keys := make([]string, len(subjects))
	for i, sub := range subjects {
		keys[i] = kind + "\x00" + sub
	}
	tx.Prefetch(bucketIntentOf, keys)
	var ids []string
	for _, k := range keys {
		if id := tx.GetRaw(bucketIntentOf, k); id != nil {
			if _, cohort, _ := store.ParseLifecycleReference(id); cohort {
				continue
			}
			if _, ref, _ := parseDoneReference(id); !ref {
				ids = append(ids, string(id))
			}
		}
	}
	tx.Prefetch(bucketIntents, ids)
}

// planPhase creates intents for the next batch of index entries up to cut,
// deferring records that something protects, in one transaction with the
// cursor.
func (s *Service) planPhase(lease work.Lease, pol *contract.RetentionPolicy, phase, index string, cut time.Time) (bool, error) {
	full, batch := false, s.selectionBatchSize(phase)
	err := s.updateSelection(phase, func(tx *store.Tx) error {
		full = false
		if err := lease.Check(tx); err != nil {
			return err
		}
		ck := cursorKey(pol.Target, phase, pol.Revision) + indexSuffix(index)
		after := string(tx.GetRaw(bucketCursors, ck))
		var keys, ids []string
		err := tx.RecordIndex(index, pol.Target, after, cut, func(key, id string) error {
			if len(ids) == batch {
				full = true
				return store.ErrStop
			}
			keys, ids = append(keys, key), append(ids, id)
			return nil
		})
		if err != nil || len(ids) == 0 {
			return err
		}
		p, err := prefetchPlan(tx, phase, ids)
		if err != nil {
			return err
		}
		live, err := s.live(tx, pol)
		if err != nil {
			return err
		}
		for _, id := range ids {
			if err := s.planRecord(tx, p, pol, live, phase, id); err != nil {
				return err
			}
		}
		if err := s.packLifecycle(tx, ids); err != nil {
			return err
		}
		last := keys[len(keys)-1]
		if err := tx.PutRaw(bucketCursors, ck, []byte(last)); err != nil {
			return err
		}
		fk := pol.Target + "\x00" + phase + indexSuffix(index)
		if last > string(tx.GetRaw(bucketFrontier, fk)) {
			return tx.PutRaw(bucketFrontier, fk, []byte(last))
		}
		return nil
	})
	return full, err
}

// Prefetch reads the frontier rows Extend reads for a record batch's
// targets in one round trip (Store.AddTargetPrefetcher).
func Prefetch(tx *store.Tx, targets []string) {
	keys := make([]string, 0, 4*len(targets))
	for _, t := range targets {
		for _, index := range recordIndexes {
			keys = append(keys, t+"\x00"+KindRaw+indexSuffix(index), t+"\x00"+KindDerived+indexSuffix(index))
		}
	}
	tx.Prefetch(bucketFrontier, keys)
}

// Extend is the ingest projection extender. A record whose observation
// time sorts at or before the furthest point any planning cursor reached
// for its target arrived late (a delayed spool replay, a backfill): no
// cursor will visit it, so it joins the phase's deferred set, which every
// pass revisits, and is planned once it is eligible and unprotected. A
// record behind the current revision's cursor is already eligible under
// that revision: the cursor only passes entries at or before its cut.
func Extend(tx *store.Tx, rec *contract.ProducerRecord, evidenceID string, _ contract.TargetConfig, _ *contract.Observation) error {
	return deferLate(tx, store.IndexObservations, rec.Identity.Target, rec.ObservedAt, evidenceID)
}

// ExtendSensor is Extend for sensor records (store.SensorHook).
func ExtendSensor(tx *store.Tx, rec *contract.SensorRecord, evidenceID string, _ *contract.SensorObservation) error {
	if grouped, err := tx.GroupedEvidence(evidenceID); err != nil {
		return err
	} else if grouped {
		return nil
	}
	return deferLate(tx, store.IndexSensor, rec.Identity.Target, rec.Times.ObservedAt, evidenceID)
}

func deferLate(tx *store.Tx, index, target string, observed time.Time, evidenceID string) error {
	key := target + "\x00" + store.TimeKey(observed) + "\x00" + evidenceID
	for _, phase := range []string{KindRaw, KindDerived} {
		fk := target + "\x00" + phase
		if f := tx.GetRaw(bucketFrontier, fk+indexSuffix(index)); f != nil && key <= string(f) {
			if err := tx.PutRaw(bucketDeferred, fk+"\x00"+evidenceID, []byte("late_arrival")); err != nil {
				return err
			}
		}
	}
	return nil
}

// revisitOrdinaryEvidence preserves discovery when group extraction or owner
// release happens behind the ordinary planner's exclusive cursor. Its markers
// and wake commit with the copy/release; deletion still rechecks every owner,
// current policy and custody fact. No ordinary group member is scanned.
func revisitOrdinaryEvidence(tx *store.Tx, evidenceID string) error {
	f, err := tx.RecordFacts(evidenceID)
	if err != nil || !f.Found || f.Group != "" {
		return err
	}
	sensor, err := tx.IsSensorRecord(evidenceID)
	if err != nil {
		return err
	}
	index := store.IndexObservations
	if sensor {
		index = store.IndexSensor
	}
	if err := deferLate(tx, index, f.Target, f.ObservedAt, evidenceID); err != nil {
		return err
	}
	return work.Enqueue(tx, Queue, work.LaneBulk, "t:"+f.Target, tx.Store().Now(), nil)
}

// prefetchPlan is prefetch for planning: raw planning may also expire
// derived data (expireNow, derivedNow).
func prefetchPlan(tx *store.Tx, phase string, ids []string) (*protections, error) {
	p, err := prefetch(tx, phase, ids)
	if err != nil || phase != KindRaw || len(ids) == 0 {
		return p, err
	}
	tx.Prefetch(bucketMarks, ids)
	prefetchIntents(tx, KindDerived, ids)
	return p, nil
}

// live reports whether pol is still its target's current, enabled policy
// in tx: only then does planning expire records outright (expireNow);
// under a superseded one it plans them, and dispatch checks them against
// the current policy.
func (s *Service) live(tx *store.Tx, pol *contract.RetentionPolicy) (bool, error) {
	cur, err := policyOf(tx, pol.Target)
	return err == nil && cur != nil && cur.Enabled && cur.Revision == pol.Revision, err
}

// planRecord plans one record's deletion step, expires it outright
// (expireNow), or defers it.
func (s *Service) planRecord(tx *store.Tx, p *protections, pol *contract.RetentionPolicy, live bool, phase, id string) error {
	f, err := tx.RecordFacts(id)
	if err != nil || !f.Found {
		return err
	}
	if f.Group != "" {
		return nil
	}
	if phase == KindRaw && f.Tombstone != nil || phase == KindDerived && f.Tombstone != nil && f.Tombstone.DerivedExpiredAt != nil {
		return nil
	}
	if in, err := intentOf(tx, phase, id); err != nil {
		return err
	} else if in != nil && in.State != contract.IntentCancelled {
		return nil
	}
	why, err := s.blockerIn(tx, p, id, phase)
	if err != nil {
		return err
	}
	if why == "" && phase == KindDerived && f.Tombstone == nil {
		why = "raw_pending"
	}
	if why != "" {
		return tx.PutRaw(bucketDeferred, pol.Target+"\x00"+phase+"\x00"+id, []byte(why))
	}
	if live {
		if done, err := s.expireNow(tx, p, pol, phase, id); err != nil || done {
			return err
		}
	}
	now := s.st.Now()
	return putIntent(tx, &Intent{ID: contract.NewID("dl"), Kind: phase, Target: pol.Target, Subject: id, State: contract.IntentPlanned, Policy: pol.Revision, CreatedAt: now}, "")
}

// expireNow expires a record outright in the transaction that selected it,
// when nothing outside the catalog is left to delete: derived data
// always; raw bytes with no blob file (sensor records, bodies the catalog
// holds). The caller checked in this transaction that the pass's policy
// is current and enabled, the record eligible under it and unprotected,
// so the tombstone and the done intent commit together, without planned
// or dispatched steps (KS-19 Q-01: those steps were most of the catalog
// writer's time). Records with blob files are planned and dispatched as
// before; done reports whether the record was expired here.
func (s *Service) expireNow(tx *store.Tx, p *protections, pol *contract.RetentionPolicy, phase, id string) (bool, error) {
	if phase == KindDerived {
		if err := expireDerived(tx, pol, id); err != nil {
			return false, err
		}
		return true, putIntent(tx, &Intent{ID: contract.NewID("dl"), Kind: KindDerived, Target: pol.Target, Subject: id, State: contract.IntentDone, Policy: pol.Revision,
			CreatedAt: s.st.Now(), CatalogOnly: true}, "")
	}
	if files, err := tx.RawFiles(id); err != nil || files > 0 {
		return false, err
	}
	if _, err := tx.ExpireRaw(id, fmt.Sprintf("retention policy %s revision %d", pol.Target, pol.Revision)); err != nil {
		return false, err
	}
	if err := s.custodyExpired(tx, id); err != nil {
		return false, err
	}
	raw := &Intent{ID: contract.NewID("dl"), Kind: KindRaw, Target: pol.Target, Subject: id, State: contract.IntentDone, Policy: pol.Revision, CreatedAt: s.st.Now(), CatalogOnly: true}
	derived, err := s.expireDerivedNow(tx, p, pol, id)
	if err != nil {
		return false, err
	}
	if derived != nil && s.catalogPairs {
		if paired, err := putCatalogPair(tx, raw, derived); err != nil || paired {
			return paired, err
		}
	}
	if err := putIntent(tx, raw, ""); err != nil {
		return false, err
	}
	if derived != nil {
		return true, putIntent(tx, derived, "")
	}
	return true, nil
}

// revisitDeferred plans deferred records whose protection ended.
func (s *Service) revisitDeferred(lease work.Lease, pol *contract.RetentionPolicy, phase string, cut time.Time) error {
	batch := s.selectionBatchSize(phase)
	return s.updateSelection(phase, func(tx *store.Tx) error {
		if err := lease.Check(tx); err != nil {
			return err
		}
		// A rotating cursor visits every deferred record over successive
		// passes, however many stay protected.
		prefix := pol.Target + "\x00" + phase + "\x00"
		ck := prefix + "deferred"
		after := string(tx.GetRaw(bucketCursors, ck))
		var ids []string
		if err := tx.ForEach(bucketDeferred, prefix, after, func(k string, _ []byte) error {
			if len(ids) == batch {
				return store.ErrStop
			}
			ids = append(ids, k[len(prefix):])
			return nil
		}); err != nil {
			return err
		}
		next := ""
		if len(ids) == batch {
			next = prefix + ids[len(ids)-1]
		}
		if err := tx.PutRaw(bucketCursors, ck, []byte(next)); err != nil {
			return err
		}
		p, err := prefetchPlan(tx, phase, ids)
		if err != nil {
			return err
		}
		live, err := s.live(tx, pol)
		if err != nil {
			return err
		}
		for _, id := range ids {
			why, err := s.blockerIn(tx, p, id, phase)
			if err != nil {
				return err
			}
			f, err := tx.RecordFacts(id)
			if err != nil {
				return err
			}
			if why == "" && phase == KindDerived && f.Found && f.Tombstone == nil {
				why = "raw_pending"
			}
			if why != "" && f.Found {
				continue
			}
			if err := tx.Delete(bucketDeferred, prefix+id); err != nil {
				return err
			}
			if f.Found && !f.ObservedAt.After(cut) {
				if err := s.planRecord(tx, p, pol, live, phase, id); err != nil {
					return err
				}
			}
		}
		return nil
	})
}

// dispatchPlanned dispatches the target's planned (and finishes its
// dispatched) intents of a phase, oldest first. full reports a full batch.
func (s *Service) dispatchPlanned(ctx context.Context, lease work.Lease, target, phase string) (bool, error) {
	var pending []Intent
	batch := s.batchSize()
	if err := s.st.View(func(tx *store.Tx) error {
		// A read is run again on a fresh snapshot if a group slot it had
		// not read yet was retired under it (Store.View): start over.
		pending = pending[:0]
		var ids []string
		if err := tx.ForEach(bucketActive, target+"\x00"+phase+"\x00", "", func(k string, _ []byte) error {
			ids = append(ids, k[strings.LastIndexByte(k, 0)+1:])
			if len(ids) == batch {
				return store.ErrStop
			}
			return nil
		}); err != nil {
			return err
		}
		tx.Prefetch(bucketIntents, ids)
		for _, id := range ids {
			var in Intent
			if _, err := tx.Get(bucketIntents, id, &in); err != nil {
				return err
			}
			pending = append(pending, in)
		}
		return nil
	}); err != nil {
		return false, err
	}
	sort.Slice(pending, func(i, j int) bool { return pending[i].CreatedAt.Before(pending[j].CreatedAt) })
	var err error
	if phase == KindRaw {
		err = s.dispatchRaw(lease, pending)
	} else {
		err = s.dispatchDerived(lease, pending)
	}
	if err != nil {
		return false, err
	}
	return len(pending) == batch, nil
}

var errCancelled = errors.New("intent cancelled")

// authorize revalidates a planned intent in the transaction that would
// dispatch it: the target's current policy must still enable deletion and
// the record must be old enough under that policy's period for the
// intent's phase. It returns the authorizing policy, or why the intent is
// stale. A stale intent's record is ahead of the current revision's
// cursor (it is not yet eligible, or a later revision starts its own
// cursor), so it is planned again once it becomes eligible.
func (s *Service) authorize(tx *store.Tx, in *Intent) (*contract.RetentionPolicy, string, error) {
	pol, err := policyOf(tx, in.Target)
	if err != nil {
		return nil, "", err
	}
	if pol == nil || !pol.Enabled {
		return nil, "retention was disabled before dispatch", nil
	}
	period := pol.RawSeconds
	if in.Kind == KindDerived {
		period = pol.DerivedSeconds
	}
	f, err := tx.RecordFacts(in.Subject)
	if err != nil {
		return nil, "", err
	}
	if !f.Found || f.ObservedAt.After(s.st.Now().Add(-time.Duration(period)*time.Second)) {
		return nil, fmt.Sprintf("not eligible under policy revision %d", pol.Revision), nil
	}
	return pol, "", nil
}

// cancelStale cancels a planned intent that its target's current policy
// no longer authorizes.
func cancelStale(tx *store.Tx, in *Intent, why string) error {
	in.State, in.Reason = contract.IntentCancelled, "superseded at dispatch: "+why
	return putIntent(tx, in, contract.IntentPlanned)
}

// dispatchRaw dispatches a pass's raw intents: one transaction commits
// each still-authorized, unprotected record's raw tombstone with its
// intent's next state (an intent its record no longer qualifies for is
// cancelled or deferred, as one at a time would be). A record with nothing
// outside the catalog to remove is done in that transaction, its derived
// data too when that is due (KS-19 Q-01: the per-record steps of
// retention bookkeeping were most of the catalog writer's time). For the
// others the intent is dispatched, the blob files are removed (readers
// postpone them) and one transaction marks the intents done. A pass's
// deletions share their commits instead of costing two each, which kept
// retention below sensor ingest rates (KS-19 Q-01).
func (s *Service) dispatchRaw(lease work.Lease, intents []Intent) error {
	if len(intents) == 0 {
		return nil
	}
	var dispatched []Intent
	err := s.update(func(tx *store.Tx) error {
		dispatched = dispatched[:0]
		if err := lease.Check(tx); err != nil {
			return err
		}
		var subjects []string
		for _, in := range intents {
			if in.State == contract.IntentPlanned {
				subjects = append(subjects, in.Subject)
			}
		}
		p, err := prefetch(tx, KindRaw, subjects)
		if err != nil {
			return err
		}
		// What derived expiry in the same transaction reads (derivedNow).
		tx.Prefetch(bucketMarks, subjects)
		prefetchIntents(tx, KindDerived, subjects)
		for _, in := range intents {
			switch in.State {
			case contract.IntentDispatched:
				dispatched = append(dispatched, in) // its files remain from an earlier pass
				continue
			case contract.IntentPlanned:
			default:
				continue
			}
			d, err := s.dispatchRawTx(tx, p, in)
			if errors.Is(err, errCancelled) {
				continue
			}
			if err != nil {
				return err
			}
			if d != nil {
				dispatched = append(dispatched, *d)
			}
		}
		return nil
	})
	if err != nil || len(dispatched) == 0 {
		return err
	}
	busy := map[string][]string{}
	for _, in := range dispatched {
		b, err := s.st.RemoveBlobFiles(in.Blobs)
		if err != nil {
			return err
		}
		busy[in.ID] = b
	}
	return s.update(func(tx *store.Tx) error {
		if err := lease.Check(tx); err != nil {
			return err
		}
		subjects := make([]string, len(dispatched))
		for i, in := range dispatched {
			subjects[i] = in.Subject
		}
		prefetchIntents(tx, KindRaw, subjects)
		p, err := prefetch(tx, KindDerived, subjects)
		if err != nil {
			return err
		}
		pol, err := policyOf(tx, dispatched[0].Target)
		if err != nil {
			return err
		}
		for _, in := range dispatched {
			cur, err := intentOf(tx, KindRaw, in.Subject)
			if err != nil {
				return err
			}
			if cur == nil || cur.ID != in.ID {
				continue
			}
			prev := cur.State
			cur.Blobs = busy[in.ID]
			if len(cur.Blobs) == 0 {
				cur.State, cur.Reason = contract.IntentDone, ""
			} else {
				cur.Reason = fmt.Sprintf("%d blob files are being read; removal postponed", len(cur.Blobs))
			}
			if err := putIntent(tx, cur, prev); err != nil {
				return err
			}
			// The derived data follows in the same transaction when the
			// current policy's derived period has passed too.
			if cur.State == contract.IntentDone && pol != nil && pol.Enabled {
				if err := s.derivedNow(tx, p, pol, in.Subject); err != nil {
					return err
				}
			}
		}
		return nil
	})
}

// dispatchRawTx dispatches one planned raw intent inside tx: it revalidates
// the intent against the current policy and the record's protections and
// commits the raw tombstone with the dispatched state. It returns the
// dispatched intent, nil when the intent was cancelled or deferred, or
// errCancelled when another pass changed it.
func (s *Service) dispatchRawTx(tx *store.Tx, p *protections, in Intent) (*Intent, error) {
	cur, err := intentOf(tx, KindRaw, in.Subject)
	if err != nil {
		return nil, err
	}
	if cur == nil || cur.ID != in.ID || cur.State != contract.IntentPlanned {
		return nil, errCancelled
	}
	pol, stale, err := s.authorize(tx, cur)
	if err != nil {
		return nil, err
	}
	if stale != "" {
		return nil, cancelStale(tx, cur, stale)
	}
	why, err := s.blockerIn(tx, p, in.Subject, KindRaw)
	if err != nil {
		return nil, err
	}
	if why != "" {
		cur.State, cur.Reason = contract.IntentCancelled, "protected at dispatch: "+why
		if err := putIntent(tx, cur, contract.IntentPlanned); err != nil {
			return nil, err
		}
		return nil, tx.PutRaw(bucketDeferred, in.Target+"\x00"+KindRaw+"\x00"+in.Subject, []byte(why))
	}
	blobs, err := tx.ExpireRaw(in.Subject, fmt.Sprintf("retention policy %s revision %d", pol.Target, pol.Revision))
	if err != nil {
		return nil, err
	}
	if err := s.custodyExpired(tx, in.Subject); err != nil {
		return nil, err
	}
	if len(blobs) == 0 {
		// Nothing outside the catalog to remove: the checked transaction
		// commits the tombstone and the completed outcome together.
		cur.State, cur.Reason, cur.Policy, cur.CatalogOnly = contract.IntentDone, "", pol.Revision, true
		if err := putIntent(tx, cur, contract.IntentPlanned); err != nil {
			return nil, err
		}
		return nil, s.derivedNow(tx, p, pol, in.Subject)
	}
	cur.State, cur.Blobs, cur.Policy = contract.IntentDispatched, blobs, pol.Revision
	return cur, putIntent(tx, cur, contract.IntentPlanned)
}

// derivedNow expires a record's derived data in the transaction that has
// just expired its raw bytes, when the policy's derived period has passed
// as well and nothing keeps it (a preserved record keeps its derived
// history; holds and claims keep both): the derived intent is created
// done under the same policy revision. Otherwise the derived phase plans
// it as before.
func (s *Service) derivedNow(tx *store.Tx, p *protections, pol *contract.RetentionPolicy, id string) error {
	in, err := s.expireDerivedNow(tx, p, pol, id)
	if err != nil || in == nil {
		return err
	}
	return putIntent(tx, in, "")
}

func (s *Service) expireDerivedNow(tx *store.Tx, p *protections, pol *contract.RetentionPolicy, id string) (*Intent, error) {
	f, err := tx.RecordFacts(id)
	if err != nil || !f.Found || f.ObservedAt.After(s.st.Now().Add(-time.Duration(pol.DerivedSeconds)*time.Second)) {
		return nil, err
	}
	if in, err := intentOf(tx, KindDerived, id); err != nil || in != nil && in.State != contract.IntentCancelled {
		return nil, err
	}
	if why, err := s.blockerIn(tx, p, id, KindDerived); err != nil || why != "" {
		return nil, err
	}
	if err := expireDerived(tx, pol, id); err != nil {
		return nil, err
	}
	return &Intent{ID: contract.NewID("dl"), Kind: KindDerived, Target: pol.Target, Subject: id, State: contract.IntentDone, Policy: pol.Revision, CreatedAt: s.st.Now(), CatalogOnly: true}, nil
}

// expireDerived removes a raw-expired record's derived data: its
// features, custody row and projections.
func expireDerived(tx *store.Tx, pol *contract.RetentionPolicy, id string) error {
	if err := features.Delete(tx, id); err != nil {
		return err
	}
	if err := archive.DeleteCustody(tx, id); err != nil {
		return err
	}
	if err := tx.ExpireDerived(id, fmt.Sprintf("retention policy %s revision %d", pol.Target, pol.Revision)); err != nil {
		return err
	}
	// Both phases are complete. Their obsolete waiting markers must disappear
	// with the terminal facts, not cause future passes to decode them again.
	for _, phase := range []string{KindRaw, KindDerived} {
		if err := tx.Delete(bucketDeferred, pol.Target+"\x00"+phase+"\x00"+id); err != nil {
			return err
		}
	}
	return nil
}

// custodyExpired appends the expired custody revision and queues the
// record's committed segment for a deletion check.
func (s *Service) custodyExpired(tx *store.Tx, evidenceID string) error {
	c, err := archive.GetCustody(tx, evidenceID)
	if err != nil || c == nil {
		return err
	}
	if err := archive.AppendRevision(tx, c, c.State, contract.CustodyExpired, c.SegmentID, store.HTTPRawExpiryReason); err != nil {
		return err
	}
	if c.SegmentID == "" || c.VersionID == "" {
		return nil
	}
	return work.Enqueue(tx, Queue, work.LaneBulk, "s:"+c.SegmentID, s.st.Now(), nil)
}

// dispatchDerived removes a pass's raw-expired records' projections in one
// transaction that also marks their intents done.
func (s *Service) dispatchDerived(lease work.Lease, intents []Intent) error {
	if len(intents) == 0 {
		return nil
	}
	return s.update(func(tx *store.Tx) error {
		if err := lease.Check(tx); err != nil {
			return err
		}
		subjects := make([]string, len(intents))
		for i, in := range intents {
			subjects[i] = in.Subject
		}
		p, err := prefetch(tx, KindDerived, subjects)
		if err != nil {
			return err
		}
		for _, in := range intents {
			if err := s.dispatchDerivedTx(tx, p, in); err != nil {
				return err
			}
		}
		return nil
	})
}

func (s *Service) dispatchDerivedTx(tx *store.Tx, p *protections, in Intent) error {
	cur, err := intentOf(tx, KindDerived, in.Subject)
	if err != nil || cur == nil || cur.ID != in.ID || cur.State != contract.IntentPlanned {
		return err
	}
	pol, stale, err := s.authorize(tx, cur)
	if err != nil {
		return err
	}
	if stale != "" {
		return cancelStale(tx, cur, stale)
	}
	why, err := s.blockerIn(tx, p, in.Subject, KindDerived)
	if err != nil {
		return err
	}
	if why != "" {
		cur.State, cur.Reason = contract.IntentCancelled, "protected at dispatch: "+why
		if err := putIntent(tx, cur, contract.IntentPlanned); err != nil {
			return err
		}
		return tx.PutRaw(bucketDeferred, in.Target+"\x00"+KindDerived+"\x00"+in.Subject, []byte(why))
	}
	if err := expireDerived(tx, pol, in.Subject); err != nil {
		return err
	}
	cur.State, cur.Policy, cur.CatalogOnly = contract.IntentDone, pol.Revision, true
	return putIntent(tx, cur, contract.IntentPlanned)
}

// segmentEligible checks only facts used by segment deletion. Projections,
// bodies, individual outcomes and compact pairs play no part in this decision.
// Read at most256 records at a time, stopping at the first blocker, while all
// checks stay in the same serializable transaction and retain their locks.
func (s *Service) segmentEligible(tx *store.Tx, ids []string, source *archive.Segment, legacyOnly bool) (bool, error) {
	if len(ids) == 0 {
		return true, nil
	}
	held, err := evidenceSet(tx, bucketHeld)
	if err != nil {
		return false, err
	}
	claimed, err := evidenceSet(tx, bucketClaims)
	if err != nil {
		return false, err
	}
	p := &protections{held: held, claimed: claimed}
	for offset := 0; offset < len(ids); offset += 256 {
		chunk := ids[offset:min(offset+256, len(ids))]
		tx.DiscardReadCache()
		if legacyOnly {
			if err := tx.KnownLegacyArchiveMembers(chunk); err != nil {
				return false, err
			}
		}
		tx.PrefetchGroupProtection(chunk)
		tx.PrefetchRecordFacts(chunk)
		archive.PrefetchCustody(tx, chunk)
		for _, id := range chunk {
			if source != nil {
				c, err := archive.GetCustody(tx, id)
				if err != nil {
					return false, err
				}
				if c != nil && c.State == contract.ArchiveCommitted && c.SegmentID != "" && c.SegmentID != source.ID {
					copy, err := archive.GetSegment(tx, c.SegmentID)
					if err != nil {
						return false, err
					}
					if copy != nil && copy.State == archive.StateCommitted && !copy.Unbound && copy.VersionID == c.VersionID && len(copy.Entries) == 1 && copy.Entries[0] == id && copy.ManifestVer != "" && copy.Target == source.Target {
						continue
					}
				}
			}
			f, err := tx.RecordFacts(id)
			if err != nil {
				return false, err
			}
			why, err := s.blockerIn(tx, p, id, KindRaw)
			if err != nil {
				return false, err
			}
			if f.Found && f.Tombstone == nil || why != "" {
				return false, nil
			}
		}
	}
	return true, nil
}

// segment deletes a committed segment's exact object and manifest versions
// once every record in it is raw-expired and none is held or preserved.
// A new segment deletion needs the target's policy to enable deletion
// (while it does not, the check waits); one already dispatched finishes.
// done reports that the item needs no further attempt.
func (s *Service) segment(ctx context.Context, lease work.Lease, segID string) (bool, error) {
	var seg *archive.Segment
	var in *Intent
	eligible, waiting := true, false
	err := s.update(func(tx *store.Tx) error {
		eligible, waiting = true, false
		if err := lease.Check(tx); err != nil {
			return err
		}
		var err error
		if seg, err = archive.GetSegment(tx, segID); err != nil || seg == nil {
			return err
		}
		if in, err = intentOf(tx, KindSegment, segID); err != nil {
			return err
		}
		if in != nil && in.State == contract.IntentDone {
			return nil
		}
		pol, err := policyOf(tx, seg.Target)
		if err != nil {
			return err
		}
		resume := in != nil && (in.State == contract.IntentDispatched || in.State == contract.IntentBlocked)
		if !resume && (pol == nil || !pol.Enabled) {
			eligible, waiting = false, true
			return nil
		}
		if seg.NativeOrphan != nil {
			if err := archive.ValidateNativeOrphan(tx, seg); err != nil {
				return err
			}
			count, _, _, err := tx.GroupSegmentEligibility(segID)
			if err != nil {
				return err
			}
			legacy, err := archive.LegacyReferences(tx, segID)
			if err != nil {
				return err
			}
			if count != 0 || legacy != 0 {
				return store.ErrIntegrity
			}
			// Exceptional work is at most one segment, not the ordinary path.
			// Any current custody still naming this object defeats deletion.
			archive.PrefetchCustody(tx, seg.Entries)
			for _, id := range seg.Entries {
				c, err := archive.GetCustody(tx, id)
				if err != nil {
					return err
				}
				if c != nil && c.SegmentID == seg.ID {
					return store.ErrIntegrity
				}
			}
		} else if seg.IsolatedCopy != nil && seg.Unbound {
			// This exact version was never published. It can never become a
			// custody source after this terminal state; a held original is safe.
			c, e := archive.GetCustody(tx, seg.IsolatedCopy.EvidenceID)
			if e != nil {
				return e
			}
			if c != nil && c.SegmentID == seg.ID {
				return store.ErrIntegrity
			}
		} else {
			count, groupReady, exceptions, groupErr := tx.GroupSegmentEligibility(segID)
			if groupErr != nil {
				return groupErr
			}
			if count > uint64(len(seg.Entries)) {
				return store.ErrIntegrity
			}
			if !groupReady {
				// Native membership is a sufficient blocker even for a mixed
				// segment. Its group's retirement will durably enqueue this
				// resource again; do not inspect ordinary members while waiting.
				eligible = false
				return nil
			}
			if seg.MemberIndex != 0 {
				if err := archive.ValidateMemberIndex(tx, seg); err != nil {
					return err
				}
				if count != seg.NativeMembers {
					return store.ErrIntegrity
				}
				members := append(append([]string(nil), seg.LegacyMembers...), exceptions...)
				eligible, err = s.segmentEligible(tx, members, seg, true)
			} else if count == uint64(len(seg.Entries)) && count > 0 {
				eligible = groupReady
				if eligible {
					eligible, err = s.segmentEligible(tx, exceptions, seg, true)
				}
			} else {
				eligible, err = s.segmentEligible(tx, seg.Entries, seg, false)
			}
		}
		if err != nil || !eligible {
			return err
		}

		prev := ""
		if !resume {
			in = &Intent{ID: contract.NewID("dl"), Kind: KindSegment, Target: seg.Target, Subject: segID, Policy: pol.Revision, CreatedAt: s.st.Now()}
		} else {
			prev = in.State
		}
		// The segment's deletion is dispatched before any version is
		// removed; from here a hold cannot report its bytes as protected.
		in.State = contract.IntentDispatched
		return putIntent(tx, in, prev)
	})
	if err != nil || waiting {
		return !waiting, err
	}
	if seg == nil || !eligible || in == nil || in.State == contract.IntentDone {
		return true, nil
	}
	reason := ""
	if s.arch == nil || s.arch.Deleter == nil {
		reason = "no retention deleter credentials are configured"
	} else {
		effect := func() error {
			for _, v := range []struct{ key, version string }{{seg.ObjectKey, seg.VersionID}, {seg.ManifestKey, seg.ManifestVer}} {
				if v.version == "" {
					continue
				}
				err := s.arch.Deleter.DeleteVersion(ctx, v.key, v.version)
				switch {
				case err == nil, errors.Is(err, objstore.ErrNotFound):
				case errors.Is(err, objstore.ErrLocked):
					reason = "version " + v.version + " of " + v.key + " is locked by retention"
				case errors.Is(err, objstore.ErrDenied):
					reason = "deletion of " + v.key + " was denied"
				default:
					reason = "deletion of " + v.key + " failed: " + err.Error()
				}
				if reason != "" {
					break
				}
			}
			if reason != "" {
				return errors.New(reason)
			}
			return nil
		}
		if s.st.GroupRetention() != nil {
			effectErr := s.st.CollectArchiveEffect(ctx, func(tx *store.Tx) error {
				if err := lease.Check(tx); err != nil {
					return err
				}
				cur, err := intentOf(tx, KindSegment, segID)
				if err != nil {
					return err
				}
				if cur == nil || cur.ID != in.ID || cur.State != contract.IntentDispatched && cur.State != contract.IntentBlocked {
					return store.ErrIntegrity
				}
				return nil
			}, effect)
			if effectErr != nil && reason == "" {
				return false, effectErr
			}
		} else {
			_ = effect()
		}

	}
	err = s.update(func(tx *store.Tx) error {
		if err := lease.Check(tx); err != nil {
			return err
		}
		cur, err := intentOf(tx, KindSegment, segID)
		if err != nil || cur == nil {
			return err
		}
		prev := cur.State
		if reason != "" {
			cur.State, cur.Reason = contract.IntentBlocked, truncate(reason, 256)
			cur.Attempts++
		} else {
			cur.State, cur.Reason = contract.IntentDone, ""
		}
		return putIntent(tx, cur, prev)
	})
	if err != nil {
		return false, err
	}
	if reason != "" {
		return false, errors.New(reason)
	}
	return true, nil
}

func truncate(s string, n int) string {
	if len(s) > n {
		return s[:n]
	}
	return s
}

// GetIntent returns a deletion intent (tests, operators).
func (s *Service) GetIntent(kind, subject string) (*Intent, error) {
	var in *Intent
	err := s.st.View(func(tx *store.Tx) error {
		var err error
		in, err = intentOf(tx, kind, subject)
		return err
	})
	return in, err
}

// Claim places job's preservation claim on a record in tx, cancelling any
// planned deletion. It reports false, with the reason, when the record's
// routine deletion was already dispatched or done: the claim would
// protect nothing.
func Claim(tx *store.Tx, evidenceID, jobID string) (bool, string, error) {
	f, err := tx.RecordFacts(evidenceID)
	if err != nil {
		return false, "", err
	}
	if !f.Found {
		return false, "the record does not exist", nil
	}
	if f.Tombstone != nil {
		return false, "its routine copies expired before preservation", nil
	}
	for _, kind := range []string{KindRaw, KindDerived} {
		in, err := intentOf(tx, kind, evidenceID)
		if err != nil {
			return false, "", err
		}
		switch {
		case in == nil || in.State == contract.IntentCancelled:
		case in.State == contract.IntentPlanned:
			if err := cancelPlanned(tx, in, "preservation "+jobID); err != nil {
				return false, "", err
			}
		default:
			return false, "routine deletion " + in.ID + " was already " + in.State, nil
		}
	}
	if err := tx.ProtectGroupEvidence(evidenceID, "preservation", jobID, true); err != nil {
		return false, "", err
	}
	return true, "", tx.PutRaw(bucketClaims, evidenceID+"\x00"+jobID, nil)
}

// ReleaseClaim ends job's claim on a record (its job reached a final
// state).
func ReleaseClaim(tx *store.Tx, evidenceID, jobID string) error {
	if err := tx.ReleaseGroupEvidence(evidenceID, "preservation", jobID); err != nil {
		return err
	}
	if err := tx.Delete(bucketClaims, evidenceID+"\x00"+jobID); err != nil {
		return err
	}
	return revisitOrdinaryEvidence(tx, evidenceID)
}

// MarkPreserved records that a record has a verified preserved copy: its
// derived history is kept, while its routine raw copies may expire.
func MarkPreserved(tx *store.Tx, evidenceID string) error {
	if err := tx.ProtectGroupEvidence(evidenceID, "preserved", "verified-copy", false); err != nil {
		return err
	}
	return tx.PutRaw(bucketMarks, evidenceID, nil)
}

// PolicyRevision is the target's current retention policy revision (0:
// none).
func PolicyRevision(tx *store.Tx, target string) int {
	p, err := policyOf(tx, target)
	if err != nil || p == nil {
		return 0
	}
	return p.Revision
}
