package contract

import "time"

// Retention and holds (E03, docs/e03-custody-contract.md section 10).
// Deletion is off until a custodian applies a reviewed policy revision for a
// target after a dry-run plan; holds and preservation claims committed
// before an irreversible deletion step cancel it.

// Formats.
const (
	FormatRetentionPolicy = "drost.sentry.retention-policy.v1"
	FormatRetentionPlan   = "drost.sentry.retention-plan.v1"
	FormatHold            = "drost.sentry.hold.v1"
)

// RoleCustodian administers retention policies and holds. Its scope comes
// from grants that may carry only the custodian capabilities.
const RoleCustodian = "custodian"

// Custodian capabilities.
const (
	// CapRetentionAdminister plans and applies retention policies.
	CapRetentionAdminister = "retention.administer"
	// CapEvidenceHold places and releases holds.
	CapEvidenceHold = "evidence.hold"
)

// Retention bounds (seconds).
const (
	MinRetentionSeconds = 60
	MaxRetentionSeconds = 10 * 365 * 24 * 3600
)

// RetentionScope names what a policy may delete: this installation's
// catalog and blob directory, and its archive bucket and prefix. Anything
// outside it (another installation's or a predecessor's data, foreign
// objects) is never adopted or deleted.
type RetentionScope struct {
	Installation  string `json:"installation" schema:"pattern=^[a-z0-9][a-z0-9-]{0,62}$"`
	CatalogID     string `json:"catalog_id" schema:"maxLength=64"`
	ArchiveBucket string `json:"archive_bucket,omitempty" schema:"maxLength=255"`
	ArchivePrefix string `json:"archive_prefix,omitempty" schema:"maxLength=1024"`
}

// RetentionPolicySpec is a proposed policy for one target.
type RetentionPolicySpec struct {
	Format string `json:"format" schema:"enum=drost.sentry.retention-policy.v1"`
	Target string `json:"target" schema:"pattern=^[a-z0-9][a-z0-9-]{0,62}$"`
	// Enabled false stops all deletion for the target.
	Enabled bool `json:"enabled"`
	// RawSeconds is the routine raw period: envelopes, bodies and their
	// archived copies expire after it.
	RawSeconds int64 `json:"raw_seconds" schema:"min=60;max=315360000"`
	// DerivedSeconds is the derived-history period (projections, features,
	// transaction rows); at least RawSeconds.
	DerivedSeconds int64          `json:"derived_seconds" schema:"min=60;max=315360000"`
	Scope          RetentionScope `json:"scope"`
	Note           string         `json:"note,omitempty" schema:"maxLength=256"`
}

// RetentionPlanRequest asks for a dry-run plan of a policy.
type RetentionPlanRequest struct {
	Policy RetentionPolicySpec `json:"policy"`
}

// RetentionPlan is the dry-run impact of a policy at a time; applying the
// policy must cite a current plan of the same specification.
type RetentionPlan struct {
	Format     string              `json:"format" schema:"enum=drost.sentry.retention-plan.v1"`
	PlanID     string              `json:"plan_id" schema:"pattern=^rp_[a-z2-7]{26}$"`
	Policy     RetentionPolicySpec `json:"policy"`
	Digest     string              `json:"policy_digest" schema:"pattern=^[0-9a-f]{64}$"`
	ComputedAt time.Time           `json:"computed_at"`
	ValidUntil time.Time           `json:"valid_until"`
	// State is applicable, or refused with Problems (scope mismatch,
	// incompatible bucket configuration).
	State    string          `json:"state" schema:"enum=applicable|refused"`
	Problems []string        `json:"problems" schema:"maxItems=16;itemMaxLength=256"`
	Warnings []string        `json:"warnings" schema:"maxItems=16;itemMaxLength=256"`
	Impact   RetentionImpact `json:"impact"`
	// Classes declares each data class's retention dependency.
	Classes []RetentionClass `json:"classes" schema:"maxItems=16"`
}

// RetentionImpact counts what the policy would do now (bounded scan).
type RetentionImpact struct {
	RawEligible     int   `json:"raw_eligible"`
	RawBytes        int64 `json:"raw_bytes"`
	DerivedEligible int   `json:"derived_eligible"`
	Held            int   `json:"held"`
	ArchivePending  int   `json:"archive_pending"`
	Preserved       int   `json:"preserved"`
	Scanned         int   `json:"scanned"`
	Truncated       bool  `json:"truncated"`
}

// RetentionClass states how one data class is retained.
type RetentionClass struct {
	Class      string `json:"class" schema:"maxLength=64"`
	Location   string `json:"location" schema:"maxLength=128"`
	Dependency string `json:"dependency" schema:"maxLength=512"`
}

// ApplyRetentionRequest applies a planned policy.
type ApplyRetentionRequest struct {
	PlanID string `json:"plan_id" schema:"pattern=^rp_[a-z2-7]{26}$"`
	Reason string `json:"reason" schema:"maxLength=256"`
}

// RetentionPolicy is an applied policy revision with its deletion status.
type RetentionPolicy struct {
	RetentionPolicySpec
	Revision  int             `json:"revision" schema:"min=1"`
	PlanID    string          `json:"plan_id" schema:"pattern=^rp_[a-z2-7]{26}$"`
	AppliedBy string          `json:"applied_by" schema:"pattern=^pr_[a-z2-7]{26}$"`
	AppliedAt time.Time       `json:"applied_at"`
	Status    RetentionStatus `json:"status"`
}

// RetentionStatus counts deletion intents by state.
type RetentionStatus struct {
	Planned    int      `json:"planned"`
	Dispatched int      `json:"dispatched"`
	Done       int      `json:"done"`
	Blocked    int      `json:"blocked"`
	Cancelled  int      `json:"cancelled"`
	Reasons    []string `json:"blocked_reasons" schema:"maxItems=16;itemMaxLength=256"`
}

// Deletion intent states.
const (
	IntentPlanned    = "planned"
	IntentDispatched = "dispatched"
	IntentDone       = "done"
	IntentBlocked    = "blocked"
	IntentCancelled  = "cancelled"
)

// HoldRequest protects evidence from retention.
type HoldRequest struct {
	Target      string   `json:"target" schema:"pattern=^[a-z0-9][a-z0-9-]{0,62}$"`
	EvidenceIDs []string `json:"evidence_ids" schema:"minItems=1;maxItems=256;itemPattern=^ev1_[0-9a-f]{32}$"`
	Reason      string   `json:"reason" schema:"minLength=1;maxLength=256"`
	// IdempotencyKey makes a retried request return the same hold.
	IdempotencyKey string `json:"idempotency_key" schema:"pattern=^[A-Za-z0-9._-]{8,128}$"`
}

// Hold is a recorded hold and its per-record outcome.
type Hold struct {
	Format     string        `json:"format" schema:"enum=drost.sentry.hold.v1"`
	HoldID     string        `json:"hold_id" schema:"pattern=^hd_[a-z2-7]{26}$"`
	Target     string        `json:"target" schema:"pattern=^[a-z0-9][a-z0-9-]{0,62}$"`
	Principal  string        `json:"principal" schema:"pattern=^pr_[a-z2-7]{26}$"`
	Reason     string        `json:"reason" schema:"maxLength=256"`
	State      string        `json:"state" schema:"enum=active|released"`
	CreatedAt  time.Time     `json:"created_at"`
	ReleasedAt *time.Time    `json:"released_at,omitempty"`
	Records    []HoldOutcome `json:"records" schema:"maxItems=256"`
}

// HoldOutcome is what a hold achieved for one record: held (protected;
// any planned deletion was cancelled), or too_late (an irreversible
// deletion step had started or finished; IntentState says which, and the
// bytes are not reported as protected).
type HoldOutcome struct {
	EvidenceID  string `json:"evidence_id" schema:"pattern=^ev1_[0-9a-f]{32}$"`
	Outcome     string `json:"outcome" schema:"enum=held|too_late"`
	IntentID    string `json:"intent_id,omitempty" schema:"pattern=^dl_[a-z2-7]{26}$"`
	IntentState string `json:"intent_state,omitempty" schema:"enum=dispatched|done|blocked"`
}

// ReleaseHoldRequest ends a hold.
type ReleaseHoldRequest struct {
	Reason string `json:"reason" schema:"maxLength=256"`
}
