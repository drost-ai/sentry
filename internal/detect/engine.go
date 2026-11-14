package detect

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"sort"
	"strings"
	"sync/atomic"
	"time"

	"github.com/drost-ai/sentry/internal/catalog"
	"github.com/drost-ai/sentry/internal/contract"
	"github.com/drost-ai/sentry/internal/features"
	"github.com/drost-ai/sentry/internal/sensors"
	"github.com/drost-ai/sentry/internal/store"
	"github.com/drost-ai/sentry/internal/work"
)

// CheckpointName is the detector's journal checkpoint. The platform
// registers it as a protected consumer, so pruning never passes it.
const CheckpointName = checkpointName

const (
	checkpointName  = "detector"
	bucketHead      = "incident_head"
	bucketRevisions = "incident_revisions"
	bucketBySource  = "incident_by_source"
	bucketByTarget  = "incident_by_target"
	// bucketByEvidence maps an incident's bounded evidence references to
	// the incident, so custody changes find the incidents they affect.
	bucketByEvidence = "incident_by_evidence"
	// bucketProtectionDue: time key of the instant an incident's claims on
	// its cited evidence end \x00 incident ID -> empty.
	bucketProtectionDue = "incident_protection_due"
	// bucketProtectionState: "activation" -> when claim expiry first took
	// effect in this catalog; "backfill" -> the legacy indexing cursor, or
	// "complete".
	bucketProtectionState = "incident_protection_state"
	bucketSourceState     = "detector_source_state"
	bucketTxRules         = "detector_transaction_rules"
	incidentIdle          = 30 * time.Minute
	scanWindow            = 60 * time.Second
	scanThreshold         = 10
	maxIncidentEvents     = 64
	maxSignalEvidence     = 32
	maxRecentFailures     = 64
	batchSize             = 64
	// Custody-only notifications usually have no incident to revise. Keep
	// their scan bounded separately from payload preparation and mutations.
	eventBatchSize = 512
)

// UncertaintyEvidenceUnprotected is stated by an incident citing evidence
// whose protection claim the full protected-evidence budget refused.
const UncertaintyEvidenceUnprotected = "some_cited_evidence_not_protected_protection_budget_was_full"

// UncertaintyProtectionEnded is stated once the incident's claims on some of
// its citations have ended (horizon or close): those records follow ordinary
// retention and may no longer exist.
const UncertaintyProtectionEnded = "protection_of_earlier_cited_evidence_ended_ordinary_retention_applies"

// Uncertainties stated on every incident.
var baseUncertainties = []string{
	"no_process_flow_kernel_or_audit_evidence_in_this_profile",
	"rules_are_deterministic_signals_not_conclusions",
}

// sourceUncertainty states how an incident's source key was resolved: a
// qualified network source is never a person, and unresolved clients are
// grouped per connection rather than merged.
func sourceUncertainty(key string) string {
	switch {
	case strings.HasPrefix(key, "pod:"):
		return "workload_identity_from_container_and_pod_metadata"
	case strings.HasPrefix(key, "actor:"):
		return "api_identity_is_an_apiserver_assertion_not_proof_of_who_acted"
	case strings.HasPrefix(key, "node:"):
		return "node_activity_not_attributed_to_a_workload"
	case strings.HasPrefix(key, "client:"):
		return "source_identity_asserted_by_trusted_proxy_nat_or_shared_addresses_possible"
	case strings.HasPrefix(key, "unresolved:"):
		return "source_identity_unresolved_grouped_per_connection"
	}
	return "source_identity_is_direct_peer_only_nat_or_shared_addresses_possible"
}

// UnavailablePlanes lists evidence planes this profile does not collect.
var UnavailablePlanes = []string{"process", "network_flow", "kernel", "kubernetes_audit"}

type signalState struct {
	RuleID      string          `json:"rule_id"`
	RuleVersion int             `json:"rule_version"`
	Class       string          `json:"class"`
	Severity    string          `json:"severity"`
	Facts       []contract.Fact `json:"facts"`
	Evidence    []string        `json:"evidence"`
	Count       int             `json:"count"`
	FirstSeen   time.Time       `json:"first_seen"`
	LastSeen    time.Time       `json:"last_seen"`
}

type incidentState struct {
	IncidentID    string                  `json:"incident_id"`
	Target        string                  `json:"target"`
	SourceKey     string                  `json:"source_key"`
	Revision      int                     `json:"revision"`
	Envelope      int                     `json:"envelope"`
	Severity      string                  `json:"severity"`
	Classes       []string                `json:"classes"`
	Signals       map[string]*signalState `json:"signals"`
	Evidence      []string                `json:"evidence"`
	EvidenceCount int                     `json:"evidence_count"`
	FirstObserved time.Time               `json:"first_observed"`
	LastObserved  time.Time               `json:"last_observed"`
	LocalDurable  time.Time               `json:"local_durable"`
	ResponseGaps  bool                    `json:"response_gaps"`
	// PartialEvidence: some findings came from transactions still open.
	PartialEvidence bool `json:"partial_evidence,omitempty"`
	// Archive (E03) is the weakest archive assurance of the incident's
	// evidence references (empty: local_only, as every E01/E02 incident).
	Archive string `json:"archive,omitempty"`
	// E05: the rule set (empty: the HTTP rule set), whether some evidence
	// occurred long before collection, sensor-specific uncertainties, and
	// the target's coverage at the last update (Scoped: the target has
	// sensor sources and Unavailable lists its planes not currently
	// covered; otherwise the E01-E04 profile statement applies).
	RuleSet     string   `json:"rule_set,omitempty"`
	Historic    bool     `json:"historic,omitempty"`
	SensorUnc   []string `json:"sensor_uncertainties,omitempty"`
	Scoped      bool     `json:"coverage_scoped,omitempty"`
	Unavailable []string `json:"unavailable_planes,omitempty"`
	// Unprotected lists cited evidence whose protection claim was refused
	// because the protected-evidence budget was full when it was cited.
	// It follows ordinary retention; the incident states so and never
	// describes it as protected. A subset of Evidence.
	Unprotected []string `json:"unprotected_evidence,omitempty"`
	// Each citation's claim ends one horizon after its own time in
	// ProtectedAt (aligned with Evidence), never later because the incident
	// continued. ProtectionReleased counts the leading Evidence entries whose
	// claims have ended; ProtectionDue is the incident's key in the due
	// index for its earliest live claim (empty: none).
	ProtectedAt          []time.Time `json:"protected_at,omitempty"`
	ProtectionDue        string      `json:"protection_due,omitempty"`
	ProtectionReleased   int         `json:"protection_released,omitempty"`
	ProtectionReleasedAt *time.Time  `json:"protection_released_at,omitempty"`
	// A closed incident never gains evidence and is never reopened. The
	// revisions are those the closing request named (its precondition), kept
	// so a repeat of the committed close is recognised.
	ClosedAt       *time.Time `json:"closed_at,omitempty"`
	ClosedBy       string     `json:"closed_by,omitempty"`
	ClosedRevision int        `json:"closed_revision,omitempty"`
	ClosedEnvelope int        `json:"closed_envelope_revision,omitempty"`
}

type failure struct {
	PathHandle string    `json:"path_handle"`
	At         time.Time `json:"at"`
}

type sourceState struct {
	Recent []failure `json:"recent_failures"`
}

// Detector is the journal consumer. One detector is active at a time: it
// holds the "detector" lease, and every batch's consequences commit only
// while that lease is current (E03 SC-04), so a stalled or replaced
// detector can never commit incidents or escalations after a newer one
// took over.
type Detector struct {
	store *store.Store
	log   *slog.Logger
	now   func() time.Time
	// OnEscalation observes escalations (tests, metrics).
	OnEscalation func(contract.EscalationEventData)

	owner string
	lease *work.Lease

	// Test barrier around immutable evaluation, never an authority callback.
	beforeEvaluate func(string) error

	// Committed citations whose protection claim the budget refused, since
	// this process started, and when the last one committed (unix nanos).
	protectionRefused   atomic.Uint64
	protectionRefusedAt atomic.Int64

	// protectionHorizon is how long after its most recent protected citation
	// an incident keeps its claims (zero: until released otherwise).
	protectionHorizon time.Duration
	lastRelease       time.Time
	backfilled        bool
}

// SetProtectionHorizon must be called before Run. See
// docs/incident-protection-lifecycle.md.
func (d *Detector) SetProtectionHorizon(h time.Duration) { d.protectionHorizon = h }

// ErrIncidentChanged refuses a close whose named revisions are not the
// incident's current ones: the caller has not seen what arrived since.
type ErrIncidentChanged struct{ Revision, Envelope int }

func (e *ErrIncidentChanged) Error() string {
	return fmt.Sprintf("incident is at revision %d, envelope revision %d", e.Revision, e.Envelope)
}

// Close ends an incident in tx (docs/incident-protection-lifecycle.md). The
// caller has already authorised the principal for the incident's target in
// this transaction and records the audit entry. revision and envelope are
// the ones the caller read: a different current pair is refused, so nobody
// closes an incident without having seen evidence that arrived meanwhile.
//
// Closing ends only this incident's claims on its cited evidence, removes
// the source association if it still names this incident, and appends an
// incident event. Published revisions are not rewritten. It neither
// suppresses detection nor touches any action, hold, assessment or
// preservation job. The single writer orders it against detection: a citation
// committed before it belongs to the closed incident, and a finding committed
// after it opens a new one. A repeat of the committed close reports
// closed=false and changes nothing.
func (d *Detector) Close(tx *store.Tx, incidentID, principal string, revision, envelope int) (closed bool, target string, err error) {
	var inc incidentState
	found, err := tx.Get(bucketHead, incidentID, &inc)
	if err != nil {
		return false, "", err
	}
	if !found {
		return false, "", os.ErrNotExist
	}
	if inc.ClosedAt != nil {
		if revision == inc.ClosedRevision && envelope == inc.ClosedEnvelope {
			return false, inc.Target, nil
		}
		return false, inc.Target, &ErrIncidentChanged{Revision: inc.Revision, Envelope: inc.Envelope}
	}
	if revision != inc.Revision || envelope != inc.Envelope {
		return false, inc.Target, &ErrIncidentChanged{Revision: inc.Revision, Envelope: inc.Envelope}
	}
	now := d.now()
	for _, ev := range inc.Evidence[min(inc.ProtectionReleased, len(inc.Evidence)):] {
		if contains(inc.Unprotected, ev) {
			continue
		}
		if err := tx.ReleaseProtectedEvidence(ev, "incident", inc.IncidentID); err != nil {
			return false, inc.Target, err
		}
	}
	if inc.ProtectionDue != "" {
		if err := tx.Delete(bucketProtectionDue, inc.ProtectionDue); err != nil {
			return false, inc.Target, err
		}
	}
	if inc.ProtectionReleased < len(inc.Evidence) {
		inc.ProtectionReleasedAt = &now
	}
	inc.ProtectionDue, inc.ProtectionReleased = "", len(inc.Evidence)
	// A stale close must not detach a newer incident of the same source.
	sourceKey := inc.Target + "\x00" + inc.SourceKey
	if string(tx.GetRaw(bucketBySource, sourceKey)) == inc.IncidentID {
		if err := tx.Delete(bucketBySource, sourceKey); err != nil {
			return false, inc.Target, err
		}
	}
	inc.ClosedAt, inc.ClosedBy, inc.ClosedRevision, inc.ClosedEnvelope = &now, principal, revision, envelope
	inc.Envelope++
	if err := tx.Put(bucketHead, inc.IncidentID, inc); err != nil {
		return false, inc.Target, err
	}
	data, _ := json.Marshal(map[string]any{"incident_id": inc.IncidentID, "revision": inc.Revision, "envelope_revision": inc.Envelope, "material": false, "severity": inc.Severity, "lifecycle": "closed", "protection": "released"})
	if _, err := tx.AppendEvent(contract.Event{Type: contract.EventIncidentRevised, Target: inc.Target, Subject: contract.Subject{Kind: "incident", ID: inc.IncidentID, Revision: inc.Revision}, Data: data}); err != nil {
		return false, inc.Target, err
	}
	return true, inc.Target, nil
}

// protectionActivation returns the durable instant claim expiry first took
// effect in this catalog, recording it on first use. Claims that predate it
// run their horizon from it: a transition grace period, not a bound on their
// age since citation. Being durable, it cannot move with restarts, scheduling
// or repeated indexing.
func (d *Detector) protectionActivation(tx *store.Tx) (time.Time, error) {
	if raw := tx.GetRaw(bucketProtectionState, "activation"); raw != nil {
		at, err := time.Parse(time.RFC3339Nano, string(raw))
		if err != nil {
			return time.Time{}, store.ErrIntegrity
		}
		return at, nil
	}
	at := d.now().UTC()
	return at, tx.PutRaw(bucketProtectionState, "activation", []byte(at.Format(time.RFC3339Nano)))
}

// indexProtection gives every live claim of inc a start time and the incident
// its due entry. Claims without a recorded start predate expiry.
func (d *Detector) indexProtection(tx *store.Tx, inc *incidentState, legacyThrough int) error {
	if len(inc.ProtectedAt) < legacyThrough {
		activation, err := d.protectionActivation(tx)
		if err != nil {
			return err
		}
		for len(inc.ProtectedAt) < legacyThrough {
			inc.ProtectedAt = append(inc.ProtectedAt, activation)
		}
	}
	at := d.now()
	for len(inc.ProtectedAt) < len(inc.Evidence) {
		inc.ProtectedAt = append(inc.ProtectedAt, at)
	}
	if inc.ProtectionDue == "" && inc.ProtectionReleased < len(inc.Evidence) {
		inc.ProtectionDue = store.TimeKey(inc.ProtectedAt[inc.ProtectionReleased].Add(d.protectionHorizon)) + "\x00" + inc.IncidentID
		return tx.PutRaw(bucketProtectionDue, inc.ProtectionDue, nil)
	}
	return nil
}

// protectionBackfillBatch bounds the incidents one backfill transaction reads.
const protectionBackfillBatch = 64

// BackfillProtection indexes incidents written before claim expiry was set,
// at most protectionBackfillBatch per transaction under the detector's lease.
// It is resumable from a durable cursor and idempotent; it reports whether
// every incident has been indexed. Until an incident is indexed its claims
// are simply kept.
func (d *Detector) BackfillProtection() (bool, error) {
	if d.protectionHorizon <= 0 || d.store.GroupRetention() == nil {
		return true, nil
	}
	if err := d.holdLease(); err != nil {
		return false, err
	}
	lease := *d.lease
	done := false
	err := d.store.Update(func(tx *store.Tx) error {
		done = false
		if err := lease.Check(tx); err != nil {
			return err
		}
		cursor := string(tx.GetRaw(bucketProtectionState, "backfill"))
		if cursor == "complete" {
			done = true
			return nil
		}
		if _, err := d.protectionActivation(tx); err != nil {
			return err
		}
		var ids []string
		if err := tx.ForEach(bucketHead, "", cursor, func(k string, _ []byte) error {
			if len(ids) == protectionBackfillBatch {
				return store.ErrStop
			}
			ids = append(ids, k)
			return nil
		}); err != nil {
			return err
		}
		for _, id := range ids {
			var inc incidentState
			if found, err := tx.Get(bucketHead, id, &inc); err != nil {
				return err
			} else if !found || inc.ProtectionDue != "" || inc.ProtectionReleased >= len(inc.Evidence) || len(inc.ProtectedAt) >= len(inc.Evidence) {
				continue
			}
			if err := d.indexProtection(tx, &inc, len(inc.Evidence)); err != nil {
				return err
			}
			if err := tx.Put(bucketHead, id, inc); err != nil {
				return err
			}
		}
		if len(ids) < protectionBackfillBatch {
			done = true
			return tx.PutRaw(bucketProtectionState, "backfill", []byte("complete"))
		}
		return tx.PutRaw(bucketProtectionState, "backfill", []byte(ids[len(ids)-1]))
	})
	if errors.Is(err, work.ErrLeaseLost) {
		d.lease = nil
	}
	return done && err == nil, err
}

// protectionSweepClaims bounds the claims one release transaction ends, so a
// sweep of incidents with many citations cannot hold the writer for long.
const protectionSweepClaims = 64

// ReleaseDueProtection ends incident claims whose own horizon has passed, at
// most protectionSweepClaims in one transaction under the detector's lease,
// and returns how many claims it ended. Only the incident's own claim on a
// cited record ends: another owner keeps the record protected, and the budget
// returns with the last owner. Progress is recorded per incident, so a later
// call resumes where this one stopped. Published revisions are not rewritten;
// the same transaction updates the incident's current state and appends an
// incident event saying that protection of earlier citations has ended.
func (d *Detector) ReleaseDueProtection() (int, error) {
	if d.protectionHorizon <= 0 {
		return 0, nil
	}
	if err := d.holdLease(); err != nil {
		return 0, err
	}
	lease := *d.lease
	released := 0
	err := d.store.Update(func(tx *store.Tx) error {
		released = 0
		if err := lease.Check(tx); err != nil {
			return err
		}
		now := d.now()
		limit := store.TimeKey(now) + "\x01"
		var due []string
		if err := tx.ForEach(bucketProtectionDue, "", "", func(k string, _ []byte) error {
			if k > limit || len(due) == protectionSweepClaims {
				return store.ErrStop
			}
			due = append(due, k)
			return nil
		}); err != nil {
			return err
		}
		for _, key := range due {
			if released >= protectionSweepClaims {
				break
			}
			i := strings.IndexByte(key, 0)
			if i < 0 {
				return store.ErrIntegrity
			}
			if err := tx.Delete(bucketProtectionDue, key); err != nil {
				return err
			}
			var inc incidentState
			found, err := tx.Get(bucketHead, key[i+1:], &inc)
			if err != nil {
				return err
			}
			if !found || inc.ProtectionDue != key {
				continue // superseded entry
			}
			before := inc.ProtectionReleased
			for inc.ProtectionReleased < len(inc.Evidence) && released < protectionSweepClaims {
				n := inc.ProtectionReleased
				if n >= len(inc.ProtectedAt) || now.Before(inc.ProtectedAt[n].Add(d.protectionHorizon)) {
					break
				}
				if ev := inc.Evidence[n]; !contains(inc.Unprotected, ev) {
					if err := tx.ReleaseProtectedEvidence(ev, "incident", inc.IncidentID); err != nil {
						return err
					}
					released++
				}
				inc.ProtectionReleased++
			}
			inc.ProtectionDue = ""
			if n := inc.ProtectionReleased; n < len(inc.Evidence) && n < len(inc.ProtectedAt) {
				inc.ProtectionDue = store.TimeKey(inc.ProtectedAt[n].Add(d.protectionHorizon)) + "\x00" + inc.IncidentID
				if err := tx.PutRaw(bucketProtectionDue, inc.ProtectionDue, nil); err != nil {
					return err
				}
			}
			if inc.ProtectionReleased > before {
				inc.ProtectionReleasedAt = &now
				inc.Envelope++
			}
			if err := tx.Put(bucketHead, inc.IncidentID, inc); err != nil {
				return err
			}
			if inc.ProtectionReleased > before {
				data, _ := json.Marshal(map[string]any{"incident_id": inc.IncidentID, "revision": inc.Revision, "envelope_revision": inc.Envelope, "material": false, "severity": inc.Severity, "protection": "released", "protection_released": inc.ProtectionReleased})
				if _, err := tx.AppendEvent(contract.Event{Type: contract.EventIncidentRevised, Target: inc.Target, Subject: contract.Subject{Kind: "incident", ID: inc.IncidentID, Revision: inc.Revision}, Data: data}); err != nil {
					return err
				}
			}
		}
		return nil
	})
	if errors.Is(err, work.ErrLeaseLost) {
		d.lease = nil
	}
	if err != nil {
		return 0, err
	}
	return released, nil
}

// ProtectionRefusals reports how many cited evidence records this process
// committed without protection because the protected-evidence budget was
// full, and when the last one committed (zero: none).
func (d *Detector) ProtectionRefusals() (uint64, time.Time) {
	n, at := d.protectionRefused.Load(), d.protectionRefusedAt.Load()
	if at == 0 {
		return n, time.Time{}
	}
	return n, time.Unix(0, at)
}

// LeaseName is the detector's lease.
const LeaseName = "detector"

// LeaseTTL bounds how long a stalled detector keeps the role.
const LeaseTTL = 30 * time.Second

// New creates a detector.
func New(st *store.Store, log *slog.Logger) *Detector {
	if log == nil {
		log = slog.Default()
	}
	return &Detector{store: st, log: log, now: st.Now, owner: "detector/" + contract.NewID("wk")}
}

// holdLease acquires or renews the detector lease.
func (d *Detector) holdLease() error {
	if d.lease != nil && time.Until(d.lease.ExpiresAt) > LeaseTTL/2 && d.store.Now().Before(d.lease.ExpiresAt) {
		return nil
	}
	var l work.Lease
	var err error
	if d.lease != nil {
		l, err = work.Renew(d.store, *d.lease, LeaseTTL)
	} else {
		l, err = work.Acquire(d.store, LeaseName, d.owner, LeaseTTL)
	}
	if err != nil {
		d.lease = nil
		return err
	}
	d.lease = &l
	return nil
}

// Run processes observations until ctx ends.
func (d *Detector) Run(ctx context.Context) {
	for ctx.Err() == nil {
		if d.protectionHorizon > 0 && time.Since(d.lastRelease) >= 30*time.Second {
			d.lastRelease = time.Now()
			for !d.backfilled && ctx.Err() == nil {
				done, err := d.BackfillProtection()
				if err != nil {
					d.log.Error("incident protection backfill failed", "error_class", fmt.Sprintf("%T", err), "reason", failureReason(err))
					break
				}
				d.backfilled = done
			}
			for {
				n, err := d.ReleaseDueProtection()
				if err != nil {
					d.log.Error("incident protection release failed", "error_class", fmt.Sprintf("%T", err), "reason", failureReason(err))
				}
				if n < protectionSweepClaims || ctx.Err() != nil {
					break
				}
			}
		}
		changed := d.store.Changed()
		n, err := d.ProcessAvailable()
		if err != nil {
			d.log.Error("detector batch failed", "error_class", fmt.Sprintf("%T", err), "reason", failureReason(err), "stage", failureStage(err), "site", store.GroupChangedSite(err))
		}
		if n > 0 && err == nil {
			continue
		}
		select {
		case <-ctx.Done():
			return
		case <-changed:
		case <-time.After(2 * time.Second):
		}
	}
}

// Classify only known sentinels; error text can contain evidence values and
// must never enter logs. This gives runtime failures actionable safe metadata.
func failureReason(err error) string {
	switch {
	case errors.Is(err, store.ErrIntegrity):
		return "integrity"
	case errors.Is(err, catalog.ErrDuplicateGroupedKey):
		return "duplicate_grouped_key"
	case errors.Is(err, catalog.ErrGroupChanged):
		return "group_changed"
	case errors.Is(err, work.ErrLeaseLost):
		return "lease_lost"
	case errors.Is(err, store.ErrExpired):
		return "expired"
	case errors.Is(err, store.ErrEvicted):
		return "evicted"
	case errors.Is(err, store.ErrCursorExpired):
		return "cursor_expired"
	case store.IsProtectionCapacity(err):
		return store.ReasonProtectionCapacity
	case errors.Is(err, context.DeadlineExceeded):
		return "deadline"
	case errors.Is(err, context.Canceled):
		return "canceled"
	default:
		return "unclassified"
	}
}

// Lag returns how many journal events are not yet processed.
func (d *Detector) Lag() uint64 {
	var cp uint64
	d.store.View(func(tx *store.Tx) error { cp = tx.Checkpoint(checkpointName); return nil })
	head := d.store.JournalHead()
	if head < cp {
		return 0
	}
	return head - cp
}

// ProcessAvailable processes one batch; it returns the number of journal
// events consumed (including ones that needed no work).
type batchFailure struct {
	stage string
	err   error
}

func (e *batchFailure) Error() string { return "detector " + e.stage + " failed" }
func (e *batchFailure) Unwrap() error { return e.err }
func failureStage(err error) string {
	var failure *batchFailure
	if errors.As(err, &failure) {
		return failure.stage
	}
	return "unknown"
}

func (d *Detector) ProcessAvailable() (n int, err error) {
	stage := "lease"
	defer func() {
		if err != nil {
			err = &batchFailure{stage: stage, err: err}
		}
	}()

	if err := d.holdLease(); err != nil {
		return 0, err
	}
	lease := *d.lease
	var checkpoint uint64
	d.store.View(func(tx *store.Tx) error { checkpoint = tx.Checkpoint(checkpointName); return nil })
	stage = "journal"
	events, last, _, floor, err := d.store.ReadEvents(checkpoint, eventBatchSize, 4096, func(e *contract.Event) bool {
		switch e.Type {
		case contract.EventObservationRecorded, contract.EventCustodyChanged, contract.EventSensorCustody, contract.EventSensorCustodyBatch:
			return true
		case contract.EventSensorRecorded:
			// Kinds no rule evaluates (most of a node's records) are not
			// loaded at all; the event names the kind.
			var data contract.SensorEventData
			return json.Unmarshal(e.Data, &data) != nil || sensorKindEvaluated(data.Kind)
		}
		return false
	})
	if err == store.ErrCursorExpired {
		// Pruning passed the checkpoint while the detector was not a
		// protected consumer: resume at the floor and record the skipped
		// range durably (audit and health), never silently.
		d.log.Warn("detector checkpoint below journal floor; resuming at floor and recording the gap", "checkpoint", checkpoint, "floor", floor)
		return 1, d.store.Update(func(tx *store.Tx) error {
			if err := lease.Check(tx); err != nil {
				return err
			}
			return tx.RecordConsumerGap(checkpointName, checkpoint, floor)
		})
	}
	if err != nil {
		return 0, err
	}
	if last == checkpoint {
		return 0, nil
	}
	// Keep payload preparation bounded even when a page holds many custody
	// notifications. Stop before the first unprepared observation, never
	// advancing its checkpoint just because the journal scan reached it.
	observations := 0
	for i, ev := range events {
		if ev.Type == contract.EventCustodyChanged || ev.Type == contract.EventSensorCustody || ev.Type == contract.EventSensorCustodyBatch {
			continue
		}
		if observations == batchSize {
			last = ev.Sequence - 1
			events = events[:i]
			break
		}
		observations++
	}
	// Observations are evaluated by the rules; a custody change only
	// revises the assurance of incidents citing the record (it is never
	// evaluated as new evidence).
	type step struct {
		in           *Input
		custodyBatch []string
		custody      string
		outside      string // a record loaded outside the batch's transaction
		sequence     uint64
		expired      string
		rules        preparedRules
	}
	// The batch's records load in one read transaction, their rows read
	// together: one transaction per event, each with its round trips, left
	// the detector behind sensor ingest on PostgreSQL (KS-19, Q-01).
	var inputs []step
	stage = "load"
	err = d.store.View(func(tx *store.Tx) error {
		inputs = inputs[:0]
		var sensorIDs, recordIDs []string
		for _, ev := range events {
			switch ev.Type {
			case contract.EventCustodyChanged, contract.EventSensorCustody, contract.EventSensorCustodyBatch:
			case contract.EventSensorRecorded:
				sensorIDs = append(sensorIDs, ev.Subject.ID)
			default:
				recordIDs = append(recordIDs, ev.Subject.ID)
			}
		}
		tx.PrefetchDetection(sensorIDs, recordIDs)
		features.Prefetch(tx, recordIDs)
		for _, ev := range events {
			if ev.Type == contract.EventSensorCustodyBatch {
				var data contract.SensorCustodyBatchData
				if err := json.Unmarshal(ev.Data, &data); err != nil {
					return err
				}
				if data.Format != contract.FormatSensorCustodyBatch || len(data.Changes) == 0 || len(data.Changes) > contract.MaxSensorCustodyChanges {
					return store.ErrIntegrity
				}
				st := step{sequence: ev.Sequence}
				for _, change := range data.Changes {
					if !contract.ValidEvidenceID(change.EvidenceID) {
						return store.ErrIntegrity
					}
					st.custodyBatch = append(st.custodyBatch, change.EvidenceID)
				}
				inputs = append(inputs, st)
				continue
			}
			if ev.Type == contract.EventCustodyChanged || ev.Type == contract.EventSensorCustody || ev.Type == contract.EventSensorCustodyBatch {
				inputs = append(inputs, step{custody: ev.Subject.ID, sequence: ev.Sequence})
				continue
			}
			var in *Input
			var err error
			if ev.Type == contract.EventSensorRecorded {
				in, err = loadSensor(tx, ev.Subject.ID)
			} else {
				in, err = d.loadIn(tx, ev.Subject.ID)
			}
			if errors.Is(err, errLoadOutside) {
				inputs = append(inputs, step{outside: ev.Subject.ID, sequence: ev.Sequence})
				continue
			}
			if err != nil {
				return err
			}
			if in != nil {
				inputs = append(inputs, step{in: in, sequence: ev.Sequence})
			} else if ev.Type == contract.EventSensorRecorded {
				tomb, err := tx.RecordTombstone(ev.Subject.ID)
				if err != nil {
					return err
				}
				if tomb != nil && tomb.DerivedExpiredAt != nil {
					inputs = append(inputs, step{expired: ev.Subject.ID, sequence: ev.Sequence})
				}
			}
		}
		return nil
	})
	if err != nil {
		return 0, err
	}
	stage = "cold_load"
	for i, st := range inputs {
		if st.outside == "" {
			continue
		}
		// An evicted or expired record: the store reads its archived or
		// preserved copy.
		in, err := d.load(st.outside)
		if errors.Is(err, store.ErrExpired) {
			inputs[i] = step{expired: st.outside, sequence: st.sequence}
			continue
		}
		if err != nil {
			return 0, err
		}
		inputs[i] = step{in: in, sequence: st.sequence}
	}
	// Rules use only these decoded immutable inputs. Regex/body work does not
	// occupy the shared writer; every mutable consequence still runs below.
	stage = "rules"
	for i := range inputs {
		if inputs[i].in == nil {
			continue
		}
		if d.beforeEvaluate != nil {
			if err := d.beforeEvaluate(inputs[i].in.EvidenceID); err != nil {
				return 0, err
			}
		}
		inputs[i].rules = evaluatePrepared(inputs[i].in)
	}
	var escalations []contract.EscalationEventData
	var committedThrough uint64
	// Grouped with concurrent ingest commits: one catalog sync for both.
	stage = "commit"
	err = d.store.UpdateGrouped(func(tx *store.Tx) error {
		escalations = escalations[:0] // a retried transaction starts over
		committedThrough = last
		if err := lease.Check(tx); err != nil {
			return err
		}
		if tx.Checkpoint(checkpointName) != checkpoint {
			return fmt.Errorf("detector checkpoint moved concurrently")
		}
		// Custody changes arrive by the thousand when a segment commits:
		// read their incident links in one round trip (PostgreSQL).
		var custody []string
		for _, st := range inputs {
			custody = append(custody, st.custodyBatch...)
			if st.custody != "" {
				custody = append(custody, st.custody)
			}
		}
		tx.Prefetch(bucketByEvidence, custody)
		effects := 0
		for _, st := range inputs {
			if len(st.custodyBatch) > 0 {
				var relevant []string
				for _, id := range st.custodyBatch {
					if tx.GetRaw(bucketByEvidence, id) != nil {
						relevant = append(relevant, id)
					}
				}
				// A frame is indivisible at the consumer checkpoint. Repeating a frame
				// cannot permanently spend the batch budget on its first few members.
				if effects+len(relevant) > batchSize {
					committedThrough = st.sequence - 1
					break
				}
				for _, id := range relevant {
					if err := d.custodyChanged(tx, id); err != nil {
						return err
					}
				}
				effects += len(relevant)
				continue
			}
			// Check mutable links in the committing transaction. An earlier
			// observation in this batch may have created the link, and a
			// serialization retry may see a different set of links. Only
			// unlinked custody notifications are free of incident work.
			if st.custody != "" && tx.GetRaw(bucketByEvidence, st.custody) == nil {
				continue
			}
			if effects == batchSize {
				committedThrough = st.sequence - 1
				break
			}
			effects++
			if st.expired != "" {
				if err := tx.RecordConsumerInputGap(checkpointName, st.sequence, st.expired, "input_expired"); err != nil {
					return err
				}
				continue
			}
			if st.custody != "" {
				if err := d.custodyChanged(tx, st.custody); err != nil {
					return err
				}
				continue
			}
			if st.in == nil {
				continue
			}
			esc, err := d.apply(tx, st.in, st.rules)
			if err != nil {
				return err
			}
			if esc != nil {
				escalations = append(escalations, *esc)
			}
		}
		return tx.SetCheckpoint(checkpointName, committedThrough)
	})
	if errors.Is(err, work.ErrLeaseLost) {
		d.lease = nil
	}
	if err != nil {
		return 0, err
	}
	if d.OnEscalation != nil {
		for _, e := range escalations {
			d.OnEscalation(e)
		}
	}
	return int(committedThrough - checkpoint), nil
}

// sensorKindEvaluated reports whether a sensor rule evaluates records of
// kind.
func sensorKindEvaluated(kind string) bool {
	switch kind {
	case contract.SensorProcessExec, contract.SensorFileAccess, contract.SensorAudit:
		return true
	}
	return false
}

// loadSensor reads a sensor record's projection for the sensor rules.
// Kinds no rule evaluates produce no input.
func loadSensor(tx *store.Tx, evidenceID string) (*Input, error) {
	obs, found, err := tx.SensorObservation(evidenceID)
	if err != nil || !found {
		return nil, err
	}
	if !sensorKindEvaluated(obs.Kind) {
		return nil, nil
	}
	durable := obs.Times.SealedAt
	if obs.Durability.LocalDurable != nil {
		durable = *obs.Durability.LocalDurable
	}
	return &Input{EvidenceID: evidenceID, Target: obs.Target, SourceKey: SensorSourceKey(&obs), ObservedAt: obs.Times.ObservedAt, LocalDurableAt: durable,
		Sensor: &SensorInput{Obs: obs, LocalDurableAt: durable}}, nil
}

// coverage records the target's sensor coverage on the incident: with
// sensor sources, the planes not currently verified or available; without
// any, the E01-E04 profile statement.
func (d *Detector) coverage(tx *store.Tx, inc *incidentState) error {
	states, err := sensors.PlaneStates(tx, inc.Target, d.now())
	if err != nil {
		return err
	}
	if len(states) == 0 {
		inc.Scoped, inc.Unavailable = false, nil
		return nil
	}
	inc.Scoped, inc.Unavailable = true, []string{}
	for _, plane := range contract.SensorPlanes {
		covered := false
		for _, pc := range states[plane] {
			if pc.State == contract.CoverageVerified || pc.State == contract.CoverageAvailable {
				covered = true
			}
		}
		if !covered && len(inc.Unavailable) < 8 {
			inc.Unavailable = append(inc.Unavailable, plane)
		}
	}
	return nil
}

// load decrypts what rules need outside the write transaction. Probes and
// non-HTTP records produce no input. A stream segment within the inspected
// prefix is evaluated as its transaction's request head plus the committed
// body prefix, so body rules fire while the stream is still open.
// errLoadOutside means a record is read outside the batch's transaction,
// as before: the store's own read falls back to an archived or preserved
// copy (an evicted or expired record) or returns the error.
var errLoadOutside = errors.New("record read outside the batch")

// loadIn is load inside the batch's read transaction.
func (d *Detector) loadIn(tx *store.Tx, evidenceID string) (*Input, error) {
	rec, meta, err := tx.RawRecord(evidenceID)
	if err != nil {
		return nil, errLoadOutside
	}
	return d.input(evidenceID, rec, meta, recordReader{tx: tx, d: d})
}

func (d *Detector) load(evidenceID string) (*Input, error) {
	rec, meta, err := d.store.RawRecord(evidenceID)
	if err != nil {
		return nil, err
	}
	return d.input(evidenceID, rec, meta, recordReader{d: d})
}

// recordReader reads what an input needs beyond its record: in the batch's
// transaction, or (tx nil) each in its own.
type recordReader struct {
	tx *store.Tx
	d  *Detector
}

func (r recordReader) transaction(target, requestID string) (*store.TxEntry, error) {
	if r.tx != nil {
		return r.tx.Transaction(target, requestID)
	}
	return r.d.store.Transaction(target, requestID)
}

func (r recordReader) load(evidenceID string) (*Input, error) {
	if r.tx != nil {
		return r.d.loadIn(r.tx, evidenceID)
	}
	return r.d.load(evidenceID)
}

func (r recordReader) features(evidenceID string) (feats contract.RequestFeatures, found bool, err error) {
	if r.tx != nil {
		return features.Get(r.tx, evidenceID)
	}
	r.d.store.View(func(tx *store.Tx) error {
		feats, found, err = features.Get(tx, evidenceID)
		return err
	})
	return feats, found, err
}

func (r recordReader) bodyPrefix(evidenceID string, rec *contract.ProducerRecord, part string) ([]byte, error) {
	if r.tx != nil {
		return r.tx.RecordBodyPrefix(evidenceID, rec, part, features.BodyInspectBytes)
	}
	return r.d.store.RecordBodyPrefix(evidenceID, rec, part, features.BodyInspectBytes)
}

// input builds a producer record's rule input.
func (d *Detector) input(evidenceID string, rec *contract.ProducerRecord, meta store.RecordMeta, r recordReader) (*Input, error) {
	if rec.Kind == contract.KindStreamSegment {
		if rec.Segment.Offset >= features.BodyInspectBytes {
			return nil, nil
		}
		e, err := r.transaction(rec.Identity.Target, rec.Segment.RequestID)
		if err != nil || e == nil || e.OpenEvidenceID == "" {
			return nil, err
		}
		in, err := r.load(e.OpenEvidenceID)
		if err != nil || in == nil {
			return in, err
		}
		in.EvidenceID, in.LocalDurableAt, in.Partial = evidenceID, meta.LocalDurableAt, true
		return in, nil
	}
	if rec.HTTP == nil || rec.HTTP.Probe != nil {
		return nil, nil
	}
	h := rec.HTTP
	rawPath, rawQuery, _ := contract.RequestTargetPath(h.Request.RequestURI)
	path := contract.CanonicalPath(rawPath)
	in := &Input{
		EvidenceID: evidenceID, Target: rec.Identity.Target, SourceKey: contract.HTTPSourceKey(h), RequestID: h.RequestID,
		ObservedAt: rec.ObservedAt, LocalDurableAt: meta.LocalDurableAt, Method: h.Request.Method,
		RawPath: rawPath, DecodedPath: decodeOnce(rawPath), Canonical: path.Canonical, PathOK: path.Determinate,
		RequestURI: h.Request.RequestURI, Status: h.Response.Status, Origin: h.Response.Origin,
		Disposition: h.Decision.Disposition, ResponseIncomplete: !h.Response.Body.Complete, Partial: rec.Stage() == contract.StageOpen,
		Query: LenientQuery(rawQuery), QueryHandles: map[string]string{},
	}
	feats, found, err := r.features(evidenceID)
	if err != nil {
		return nil, err
	}
	if found {
		in.PathHandle = feats.Path.Handle
		for _, q := range feats.Query {
			if q.Name != "" && q.Repeated == 1 {
				in.QueryHandles[q.Name] = q.ValueHandle
			}
		}
	}
	// Bodies: the record's blobs, or a live transaction's committed
	// segments (the open-stage record reads what has arrived so far).
	if in.RequestBody, err = r.bodyPrefix(evidenceID, rec, contract.PartRequestBody); err != nil {
		return nil, err
	}
	if in.ResponseBody, err = r.bodyPrefix(evidenceID, rec, contract.PartResponseBody); err != nil {
		return nil, err
	}
	return in, nil
}

func decodeOnce(raw string) string {
	var b strings.Builder
	for i := 0; i < len(raw); i++ {
		if raw[i] == '%' && i+2 < len(raw) && isHex(raw[i+1]) && isHex(raw[i+2]) {
			b.WriteByte(unhex(raw[i+1])<<4 | unhex(raw[i+2]))
			i += 2
			continue
		}
		b.WriteByte(raw[i])
	}
	return b.String()
}

func isHex(c byte) bool {
	return c >= '0' && c <= '9' || c >= 'a' && c <= 'f' || c >= 'A' && c <= 'F'
}

func unhex(c byte) byte {
	switch {
	case c >= '0' && c <= '9':
		return c - '0'
	case c >= 'a' && c <= 'f':
		return c - 'a' + 10
	}
	return c - 'A' + 10
}

// apply folds one observation into incident state.
func (d *Detector) apply(tx *store.Tx, in *Input, prepared preparedRules) (*contract.EscalationEventData, error) {
	findings := prepared.forAttempt()
	ruleSet := prepared.ruleSet
	if in.Sensor == nil {
		if burst, ok, err := d.scannerBurst(tx, in); err != nil {
			return nil, err
		} else if ok {
			findings = append(findings, burst)
		}
	}
	// A transaction's stages (open, segments, final) each see the same
	// request: a rule counts once per transaction, so later stages revise
	// an incident instead of duplicating its findings.
	if in.RequestID != "" && len(findings) > 0 {
		key := in.Target + "\x00" + in.RequestID
		fired := map[string]bool{}
		if _, err := tx.Get(bucketTxRules, key, &fired); err != nil {
			return nil, err
		}
		kept := findings[:0]
		for _, f := range findings {
			if !fired[f.RuleID] {
				kept = append(kept, f)
				fired[f.RuleID] = true
			}
		}
		findings = kept
		if err := tx.Put(bucketTxRules, key, fired); err != nil {
			return nil, err
		}
	}
	if len(findings) == 0 {
		return nil, nil
	}
	sourceKey := in.Target + "\x00" + in.SourceKey
	var inc *incidentState
	if id := tx.GetRaw(bucketBySource, sourceKey); id != nil {
		var existing incidentState
		if _, err := tx.Get(bucketHead, string(id), &existing); err != nil {
			return nil, err
		}
		// A closed incident never gains evidence, even if an association to
		// it were ever left behind.
		if existing.ClosedAt == nil && in.ObservedAt.Sub(existing.LastObserved) <= incidentIdle {
			inc = &existing
		}
	}
	reason := ""
	if inc == nil && onlyReflection(findings) {
		// Reflected input is a false-positive control: it annotates an
		// existing incident but never opens one by itself.
		return nil, nil
	}
	if inc == nil {
		inc = &incidentState{
			IncidentID: contract.DerivedID("in", "drost.sentry.incident.v1", in.Target, in.SourceKey, ruleSet, in.EvidenceID),
			Target:     in.Target, SourceKey: in.SourceKey, Signals: map[string]*signalState{}, FirstObserved: in.ObservedAt,
			LocalDurable: in.LocalDurableAt,
		}
		if ruleSet != RuleSetVersion {
			inc.RuleSet = ruleSet
		}
		reason = "new_incident"
	}
	prevSeverity := inc.Severity
	for _, f := range findings {
		sig, exists := inc.Signals[f.RuleID]
		if !exists {
			sig = &signalState{RuleID: f.RuleID, RuleVersion: f.Version, Class: f.Class, Severity: f.Severity, FirstSeen: in.ObservedAt}
			inc.Signals[f.RuleID] = sig
			if reason == "" {
				reason = "new_rule"
				if f.Class == contract.ClassConsequence {
					reason = "new_consequence"
				}
			} else if reason == "new_rule" && f.Class == contract.ClassConsequence {
				reason = "new_consequence"
			}
		}
		if contract.SeverityRank(f.Severity) > contract.SeverityRank(sig.Severity) {
			sig.Severity = f.Severity
			sig.Class = f.Class
		}
		sig.Count++
		sig.LastSeen = in.ObservedAt
		sig.Facts = mergeFacts(sig.Facts, f.Facts)
		if len(sig.Evidence) < maxSignalEvidence && !contains(sig.Evidence, in.EvidenceID) {
			sig.Evidence = append(sig.Evidence, in.EvidenceID)
		}
	}
	if !contains(inc.Evidence, in.EvidenceID) {
		inc.EvidenceCount++
		if len(inc.Evidence) < maxIncidentEvents {
			inc.Evidence = append(inc.Evidence, in.EvidenceID)
			if err := tx.ProtectGroupEvidence(in.EvidenceID, "incident", inc.IncidentID, false); store.IsProtectionCapacity(err) {
				// A full budget must not stop detection (the refusal changed
				// nothing). The incident is recorded and escalated on time and
				// states that this citation is not protected.
				inc.Unprotected = append(inc.Unprotected, in.EvidenceID)
				at := d.now()
				tx.OnCommit(func() {
					d.protectionRefused.Add(1)
					d.protectionRefusedAt.Store(at.UnixNano())
				})
			} else if err != nil {
				return nil, err
			}
			if d.protectionHorizon > 0 && tx.Store().GroupRetention() != nil {
				// This citation's claim runs its own horizon from now; any
				// earlier citation without a start predates expiry.
				if err := d.indexProtection(tx, inc, len(inc.Evidence)-1); err != nil {
					return nil, err
				}
			}
			if err := tx.PutRaw(bucketByEvidence, in.EvidenceID, []byte(inc.IncidentID)); err != nil {
				return nil, err
			}
		}
	}
	archive, err := weakestArchive(tx, inc.Evidence)
	if err != nil {
		return nil, err
	}
	inc.Archive = archive
	if in.ObservedAt.After(inc.LastObserved) {
		inc.LastObserved = in.ObservedAt
	}
	if in.ResponseIncomplete {
		inc.ResponseGaps = true
	}
	if in.Partial {
		inc.PartialEvidence = true
	}
	if s := in.Sensor; s != nil {
		if historic(&s.Obs) {
			inc.Historic = true
		}
		for _, u := range s.Obs.Uncertainties {
			if !contains(inc.SensorUnc, u) && len(inc.SensorUnc) < 8 {
				inc.SensorUnc = append(inc.SensorUnc, u)
			}
		}
	}
	if err := d.coverage(tx, inc); err != nil {
		return nil, err
	}
	inc.Severity, inc.Classes = summarize(inc.Signals)
	if reason == "" && contract.SeverityRank(inc.Severity) > contract.SeverityRank(prevSeverity) {
		reason = "severity_increase"
	}
	inc.Envelope++
	material := reason != ""
	if material {
		inc.Revision++
	}
	rev := d.revision(inc)
	if err := tx.Put(bucketHead, inc.IncidentID, inc); err != nil {
		return nil, err
	}
	if err := tx.PutRaw(bucketBySource, sourceKey, []byte(inc.IncidentID)); err != nil {
		return nil, err
	}
	if err := tx.PutRaw(bucketByTarget, in.Target+"\x00"+inc.IncidentID, nil); err != nil {
		return nil, err
	}
	data, _ := json.Marshal(map[string]any{"incident_id": inc.IncidentID, "revision": inc.Revision, "envelope_revision": inc.Envelope, "material": material, "severity": inc.Severity})
	if _, err := tx.AppendEvent(contract.Event{Type: contract.EventIncidentRevised, Target: in.Target, Subject: contract.Subject{Kind: "incident", ID: inc.IncidentID, Revision: inc.Revision}, Data: data}); err != nil {
		return nil, err
	}
	if !material {
		return nil, nil
	}
	if err := tx.Put(bucketRevisions, revisionKey(inc.IncidentID, inc.Revision), rev); err != nil {
		return nil, err
	}
	now := d.now()
	esc := contract.EscalationEventData{
		IncidentID: inc.IncidentID, Revision: inc.Revision, Reason: reason, Severity: inc.Severity,
		SourceObservedAt: in.ObservedAt, LocalDurableAt: in.LocalDurableAt, EscalatedAt: now,
		ObservedToEscMS: nonNegative(now.Sub(in.ObservedAt).Milliseconds()), DurableToEscMS: nonNegative(now.Sub(in.LocalDurableAt).Milliseconds()),
		Archive: archiveOf(inc),
	}
	edata, _ := json.Marshal(esc)
	if _, err := tx.AppendEvent(contract.Event{Type: contract.EventEscalationRaised, Target: in.Target, Subject: contract.Subject{Kind: "incident", ID: inc.IncidentID, Revision: inc.Revision}, Data: edata}); err != nil {
		return nil, err
	}
	return &esc, nil
}

// archiveRank orders archive assurance from weakest to strongest.
var archiveRank = map[string]int{
	contract.ArchiveLost: 0, contract.ArchiveLocalOnly: 1, contract.ArchiveOverdue: 2,
	contract.ArchivePending: 3, contract.ArchiveCommitted: 4,
}

func archiveOf(inc *incidentState) string {
	if inc.Archive == "" {
		return contract.ArchiveLocalOnly
	}
	return inc.Archive
}

// weakestArchive is the weakest archive assurance among evidence.
func weakestArchive(tx *store.Tx, evidence []string) (string, error) {
	weakest := ""
	for _, id := range evidence {
		obs, found, err := tx.Observation(id)
		if err != nil {
			return "", err
		}
		archiveState := obs.Durability.Archive
		if !found {
			// A sensor record (E05) has its own projection.
			sobs, sfound, err := tx.SensorObservation(id)
			if err != nil {
				return "", err
			}
			if !sfound {
				continue // expired derived history: no assurance to weigh
			}
			archiveState = sobs.Durability.Archive
		}
		state := contract.ArchiveLocalOnly
		if archiveState != "" {
			state = archiveState
		}
		if r, ok := archiveRank[state]; ok && (weakest == "" || r < archiveRank[weakest]) {
			weakest = state
		}
	}
	if weakest == "" {
		weakest = contract.ArchiveLocalOnly
	}
	return weakest, nil
}

// custodyChanged revises the archive assurance of the incident citing a
// record whose custody changed. It is an envelope revision (no new
// material revision, no escalation, no re-evaluation of the record).
func (d *Detector) custodyChanged(tx *store.Tx, evidenceID string) error {
	id := tx.GetRaw(bucketByEvidence, evidenceID)
	if id == nil {
		return nil
	}
	var inc incidentState
	found, err := tx.Get(bucketHead, string(id), &inc)
	if err != nil || !found {
		return err
	}
	archive, err := weakestArchive(tx, inc.Evidence)
	if err != nil {
		return err
	}
	if archive == archiveOf(&inc) {
		return nil
	}
	inc.Archive = archive
	inc.Envelope++
	if err := tx.Put(bucketHead, inc.IncidentID, inc); err != nil {
		return err
	}
	data, _ := json.Marshal(map[string]any{"incident_id": inc.IncidentID, "revision": inc.Revision, "envelope_revision": inc.Envelope, "material": false, "severity": inc.Severity, "archive": archive})
	_, err = tx.AppendEvent(contract.Event{Type: contract.EventIncidentRevised, Target: inc.Target, Subject: contract.Subject{Kind: "incident", ID: inc.IncidentID, Revision: inc.Revision}, Data: data})
	return err
}

func onlyReflection(findings []Finding) bool {
	for _, f := range findings {
		if f.Class != contract.ClassReflection {
			return false
		}
	}
	return true
}

func nonNegative(n int64) int64 {
	if n < 0 {
		return 0
	}
	return n
}

// scannerBurst tracks distinct not-found/forbidden upstream answers per
// source and fires once a source reaches the threshold within the window.
func (d *Detector) scannerBurst(tx *store.Tx, in *Input) (Finding, bool, error) {
	if in.Origin != contract.OriginUpstream || (in.Status != 404 && in.Status != 403 && in.Status != 405) {
		return Finding{}, false, nil
	}
	key := in.Target + "\x00" + in.SourceKey
	var st sourceState
	if _, err := tx.Get(bucketSourceState, key, &st); err != nil {
		return Finding{}, false, err
	}
	kept := st.Recent[:0]
	for _, f := range st.Recent {
		if in.ObservedAt.Sub(f.At) <= scanWindow {
			kept = append(kept, f)
		}
	}
	st.Recent = append(kept, failure{PathHandle: in.PathHandle, At: in.ObservedAt})
	if len(st.Recent) > maxRecentFailures {
		st.Recent = st.Recent[len(st.Recent)-maxRecentFailures:]
	}
	if err := tx.Put(bucketSourceState, key, st); err != nil {
		return Finding{}, false, err
	}
	distinct := map[string]bool{}
	for _, f := range st.Recent {
		distinct[f.PathHandle] = true
	}
	if len(distinct) < scanThreshold {
		return Finding{}, false, nil
	}
	return Finding{RuleID: "http.scanner_burst", Version: 1, Class: contract.ClassReconnaissance, Severity: "low",
		Facts: []contract.Fact{{Name: "distinct_failed_paths", Value: itoa(len(distinct))}, {Name: "window_seconds", Value: itoa(int(scanWindow.Seconds()))}}}, true, nil
}

func summarize(signals map[string]*signalState) (string, []string) {
	severity := "info"
	classes := map[string]bool{}
	for _, s := range signals {
		if contract.SeverityRank(s.Severity) > contract.SeverityRank(severity) {
			severity = s.Severity
		}
		classes[s.Class] = true
	}
	var out []string
	for _, c := range []string{contract.ClassAttempt, contract.ClassReconnaissance, contract.ClassConsequence, contract.ClassReflection} {
		if classes[c] {
			out = append(out, c)
		}
	}
	return severity, out
}

// revision renders the incident as an immutable revision document. Its
// digest covers semantic content only (not processing time), so the same
// input and rule set always produce the same digest.
func (d *Detector) revision(inc *incidentState) contract.IncidentRevision {
	ids := make([]string, 0, len(inc.Signals))
	for id := range inc.Signals {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	signals := make([]contract.Signal, 0, len(ids))
	for _, id := range ids {
		s := inc.Signals[id]
		signals = append(signals, contract.Signal{RuleID: s.RuleID, RuleVersion: s.RuleVersion, Class: s.Class, Severity: s.Severity, Facts: s.Facts, Evidence: s.Evidence, Count: s.Count, FirstSeen: s.FirstSeen, LastSeen: s.LastSeen})
	}
	uncertainties := []string{sourceUncertainty(inc.SourceKey)}
	if len(inc.Unprotected) > 0 {
		// Stated first so the bound below can never drop it.
		uncertainties = append(uncertainties, UncertaintyEvidenceUnprotected)
	}
	if inc.ProtectionReleased > 0 {
		uncertainties = append(uncertainties, UncertaintyProtectionEnded)
	}
	unavailable := UnavailablePlanes
	if inc.Scoped {
		// The target has sensor sources: coverage is stated per plane from
		// its sources' committed heartbeats and gaps, not as a profile
		// constant.
		uncertainties = append(uncertainties, "sensor_coverage_is_scoped_per_node_and_plane", "rules_are_deterministic_signals_not_conclusions")
		unavailable = inc.Unavailable
		if unavailable == nil {
			unavailable = []string{}
		}
	} else {
		uncertainties = append(uncertainties, baseUncertainties...)
	}
	if inc.Historic {
		uncertainties = append(uncertainties, "some_evidence_occurred_well_before_collection_or_has_no_source_time")
	}
	uncertainties = append(uncertainties, inc.SensorUnc...)
	if inc.ResponseGaps {
		uncertainties = append(uncertainties, "some_response_bodies_incomplete")
	}
	if inc.PartialEvidence {
		// Signals evaluated while a transaction was open saw only the
		// request head and the body bytes that had arrived.
		uncertainties = append(uncertainties, "some_signals_from_transactions_still_open_partial_bodies")
	}
	for _, c := range inc.Classes {
		// An HTTP consequence is inferred from response content; a sensor
		// consequence is a kernel-observed event and says so itself.
		if c == contract.ClassConsequence && inc.RuleSet != SensorRuleSetVersion {
			uncertainties = append(uncertainties, "consequence_inferred_from_response_content_not_proof_of_execution")
		}
	}
	if len(uncertainties) > 16 {
		uncertainties = uncertainties[:16]
	}
	ruleSet := RuleSetVersion
	if inc.RuleSet != "" {
		ruleSet = inc.RuleSet
	}
	rev := contract.IncidentRevision{
		Format: contract.FormatIncidentRevision, IncidentID: inc.IncidentID, Target: inc.Target, Revision: inc.Revision,
		EnvelopeRevision: inc.Envelope, RuleSetVersion: ruleSet, SourceKey: inc.SourceKey, Severity: inc.Severity,
		Classes: inc.Classes, Signals: signals, Evidence: append([]string{}, inc.Evidence...), EvidenceCount: inc.EvidenceCount,
		Uncertainties: uncertainties, UnavailablePlane: unavailable,
		Timing:  contract.IncidentTiming{FirstObservedAt: inc.FirstObserved, LastObservedAt: inc.LastObserved, LocalDurableAt: inc.LocalDurable, RevisedAt: d.now()},
		Archive: archiveOf(inc),
	}
	semantic := rev
	semantic.Timing.RevisedAt = time.Time{}
	data, _ := json.Marshal(semantic)
	sum := sha256.Sum256(data)
	rev.Digest = hex.EncodeToString(sum[:])
	return rev
}

func revisionKey(id string, revision int) string { return fmt.Sprintf("%s\x00%08d", id, revision) }

func mergeFacts(existing, add []contract.Fact) []contract.Fact {
	for _, f := range add {
		if len(existing) >= 16 {
			break
		}
		dup := false
		for _, e := range existing {
			if e == f {
				dup = true
				break
			}
		}
		if !dup {
			existing = append(existing, f)
		}
	}
	return existing
}

func contains(list []string, v string) bool {
	for _, x := range list {
		if x == v {
			return true
		}
	}
	return false
}

// Current returns the head revision of an incident (including envelope
// updates since the last material revision).
func Current(tx *store.Tx, d *Detector, incidentID string) (contract.IncidentRevision, bool, error) {
	var inc incidentState
	found, err := tx.Get(bucketHead, incidentID, &inc)
	if err != nil || !found {
		return contract.IncidentRevision{}, false, err
	}
	return d.revision(&inc), true, nil
}

// Lifecycle returns the incident's current lifecycle.
func Lifecycle(tx *store.Tx, incidentID string) (contract.IncidentLifecycle, bool, error) {
	var inc incidentState
	found, err := tx.Get(bucketHead, incidentID, &inc)
	if err != nil || !found {
		return contract.IncidentLifecycle{}, false, err
	}
	return lifecycleOf(&inc), true, nil
}

// lifecycleOf is the incident's current lifecycle.
func lifecycleOf(inc *incidentState) contract.IncidentLifecycle {
	released := min(inc.ProtectionReleased, len(inc.Evidence))
	live, never := 0, 0
	for i, ev := range inc.Evidence {
		switch {
		case contains(inc.Unprotected, ev):
			never++
		case i >= released:
			live++
		}
	}
	l := contract.IncidentLifecycle{Format: contract.FormatIncidentLifecycle, IncidentID: inc.IncidentID, Target: inc.Target, Revision: inc.Revision, EnvelopeRevision: inc.Envelope,
		State: "open", ClosedAt: inc.ClosedAt, ProtectionReleasedAt: inc.ProtectionReleasedAt}
	if inc.ClosedAt != nil {
		l.State = "closed"
	}
	switch {
	case live == len(inc.Evidence):
		l.Protection = "active"
	case live > 0:
		l.Protection = "partly_released"
	case never == len(inc.Evidence) && never > 0:
		l.Protection = "unprotected"
	default:
		l.Protection = "released"
	}
	return l
}

// Revision returns an exact stored material revision.
func Revision(tx *store.Tx, incidentID string, revision int) (contract.IncidentRevision, bool, error) {
	var rev contract.IncidentRevision
	found, err := tx.Get(bucketRevisions, revisionKey(incidentID, revision), &rev)
	return rev, found, err
}

// CurrentRevision returns the current material revision number.
func CurrentRevision(tx *store.Tx, incidentID string) (int, string, bool, error) {
	var inc incidentState
	found, err := tx.Get(bucketHead, incidentID, &inc)
	return inc.Revision, inc.Target, found, err
}

// List returns current incident pointers for target, most recently updated
// first, bounded by limit.
func List(tx *store.Tx, target string, limit int) ([]contract.IncidentSummary, error) {
	var all []contract.IncidentSummary
	err := tx.ForEach(bucketByTarget, target+"\x00", "", func(k string, _ []byte) error {
		var inc incidentState
		if _, err := tx.Get(bucketHead, k[len(target)+1:], &inc); err != nil {
			return err
		}
		all = append(all, contract.IncidentSummary{IncidentID: inc.IncidentID, Target: inc.Target, CurrentRevision: inc.Revision, EnvelopeRevision: inc.Envelope, Severity: inc.Severity, Classes: inc.Classes, SourceKey: inc.SourceKey, UpdatedAt: inc.LastObserved})
		return nil
	})
	sort.Slice(all, func(i, j int) bool { return all[i].UpdatedAt.After(all[j].UpdatedAt) })
	if len(all) > limit {
		all = all[:limit]
	}
	if all == nil {
		all = []contract.IncidentSummary{}
	}
	return all, err
}

// EvidenceInIncident reports whether evidenceID belongs to the incident's
// recorded evidence.
func EvidenceInIncident(rev contract.IncidentRevision, evidenceID string) bool {
	return contains(rev.Evidence, evidenceID)
}
