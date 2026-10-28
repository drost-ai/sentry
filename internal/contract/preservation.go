package contract

import "time"

// Preservation (E03, docs/e03-custody-contract.md section 10.3). A job
// snapshots an exact selection, protects it from routine retention, copies
// every selected record's verified bytes into class "preserved" under
// fresh payload keys wrapped by a separate preservation key, and releases
// the routine-deletion dependency only once the preserved copy is proven.

// FormatPreservationJob identifies preservation job documents.
const FormatPreservationJob = "drost.sentry.preservation-job.v1"

// Preservation job states.
const (
	PreservationRunning    = "running"
	PreservationComplete   = "complete"
	PreservationIncomplete = "incomplete"
)

// Preserved record states.
const (
	PreservedPending = "pending"
	PreservedDone    = "preserved"
	PreservedMissing = "missing"
	PreservedCorrupt = "unpreservable"
)

// PreservationRequest selects evidence to preserve: explicit evidence IDs,
// the evidence of an exact incident revision, or an action's citations.
type PreservationRequest struct {
	Target           string   `json:"target" schema:"pattern=^[a-z0-9][a-z0-9-]{0,62}$"`
	EvidenceIDs      []string `json:"evidence_ids,omitempty" schema:"maxItems=256;itemPattern=^ev1_[0-9a-f]{32}$"`
	IncidentID       string   `json:"incident_id,omitempty" schema:"pattern=^in_[a-z2-7]{26}$"`
	IncidentRevision int      `json:"incident_revision,omitempty" schema:"min=1"`
	ActionID         string   `json:"action_id,omitempty" schema:"pattern=^ac_[a-z2-7]{26}$"`
	Reason           string   `json:"reason" schema:"minLength=1;maxLength=256"`
	IdempotencyKey   string   `json:"idempotency_key" schema:"pattern=^[A-Za-z0-9._-]{8,128}$"`
}

// PreservationJob is a preservation job and its per-record outcome.
type PreservationJob struct {
	Format    string `json:"format" schema:"enum=drost.sentry.preservation-job.v1"`
	JobID     string `json:"job_id" schema:"pattern=^pv_[a-z2-7]{26}$"`
	Target    string `json:"target" schema:"pattern=^[a-z0-9][a-z0-9-]{0,62}$"`
	Requester string `json:"requester" schema:"pattern=^pr_[a-z2-7]{26}$"`
	Reason    string `json:"reason" schema:"maxLength=256"`
	// Selection is what the request named; Records is the snapshot taken
	// when the job was created.
	IncidentID       string `json:"incident_id,omitempty" schema:"pattern=^in_[a-z2-7]{26}$"`
	IncidentRevision int    `json:"incident_revision,omitempty" schema:"min=0"`
	ActionID         string `json:"action_id,omitempty" schema:"pattern=^ac_[a-z2-7]{26}$"`
	// PolicyRevision is the target's retention policy revision when the
	// job was created (0: no policy).
	PolicyRevision int `json:"policy_revision" schema:"min=0"`
	// OpenTransactions counts selected records of transactions still open
	// at the snapshot: only their committed records are preserved.
	OpenTransactions int               `json:"open_transactions" schema:"min=0"`
	State            string            `json:"state" schema:"enum=running|complete|incomplete"`
	CreatedAt        time.Time         `json:"created_at"`
	CompletedAt      *time.Time        `json:"completed_at,omitempty"`
	Records          []PreservedRecord `json:"records" schema:"maxItems=256"`
}

// PreservedRecord is one selected record's preservation outcome.
type PreservedRecord struct {
	EvidenceID string `json:"evidence_id" schema:"pattern=^ev1_[0-9a-f]{32}$"`
	State      string `json:"state" schema:"enum=pending|preserved|missing|unpreservable"`
	// Source is where the verified bytes were read from.
	Source    string `json:"source,omitempty" schema:"enum=local|archive|preserved"`
	SegmentID string `json:"segment_id,omitempty" schema:"pattern=^sg_[a-z2-7]{26}$"`
	Reason    string `json:"reason,omitempty" schema:"maxLength=256"`
}
