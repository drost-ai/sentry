package contract

import (
	"errors"
	"time"
)

// Query bounds. Requests above a maximum are rejected with query_too_large;
// they are never silently truncated.
const (
	MaxQueryLimit       = 200
	DefaultQueryLimit   = 50
	MaxQueryWindow      = 7 * 24 * time.Hour
	MaxEventBatch       = 500
	DefaultEventBatch   = 100
	MaxEventWait        = 30 * time.Second
	MaxFeatureEvidence  = 50
	MaxJSONRequestBytes = 1 << 20
)

// ObservationQuery is a bounded target/time query, independent of whether any
// detector rule produced an incident.
type ObservationQuery struct {
	Target        string     `json:"target" schema:"pattern=^[a-z0-9][a-z0-9-]{0,62}$"`
	Since         *time.Time `json:"since,omitempty"`
	Until         *time.Time `json:"until,omitempty"`
	Kinds         []string   `json:"kinds,omitempty" schema:"maxItems=2;itemPattern=^(http_transaction|capture_gap)$"`
	Methods       []string   `json:"methods,omitempty" schema:"maxItems=8;itemPattern=^[A-Z]{1,16}$"`
	RouteIDs      []string   `json:"route_ids,omitempty" schema:"maxItems=8;itemPattern=^[a-z0-9][a-z0-9-]{0,62}$"`
	StatusMin     int        `json:"status_min,omitempty" schema:"min=0;max=999"`
	StatusMax     int        `json:"status_max,omitempty" schema:"min=0;max=999"`
	SourceKey     string     `json:"source_key,omitempty" schema:"maxLength=64"`
	Disposition   string     `json:"disposition,omitempty" schema:"enum=forwarded|denied|verification_probe|capture_unavailable_rejected|upstream_error|protocol_refused|probe_rejected|origin_rejected"`
	IncludeProbes bool       `json:"include_probes,omitempty"`
	Limit         int        `json:"limit,omitempty" schema:"min=1"`
	After         string     `json:"after,omitempty" schema:"maxLength=512"`
}

// Validate applies window and limit bounds. now is the server clock.
func (q *ObservationQuery) Validate() error {
	if q.Limit > MaxQueryLimit {
		return Errorf(ErrQueryTooLarge, "limit %d exceeds maximum %d", q.Limit, MaxQueryLimit)
	}
	if q.Since != nil && q.Until != nil {
		if q.Until.Before(*q.Since) {
			return errors.New("until must not be before since")
		}
		if q.Until.Sub(*q.Since) > MaxQueryWindow {
			return Errorf(ErrQueryTooLarge, "time window exceeds %s", MaxQueryWindow)
		}
	}
	if q.StatusMax != 0 && q.StatusMin > q.StatusMax {
		return errors.New("status_min must not exceed status_max")
	}
	return nil
}

// ObservationPage is one page of projected observations, newest last.
type ObservationPage struct {
	Observations []Observation `json:"observations" schema:"maxItems=200"`
	Next         string        `json:"next,omitempty" schema:"maxLength=512"`
	Scanned      int           `json:"scanned"`
	Limit        int           `json:"limit"`
}

// FeatureQuery requests projected match features for specific evidence.
type FeatureQuery struct {
	Target      string   `json:"target" schema:"pattern=^[a-z0-9][a-z0-9-]{0,62}$"`
	EvidenceIDs []string `json:"evidence_ids" schema:"minItems=1;itemPattern=^ev1_[0-9a-f]{32}$"`
}

// Validate bounds the request size.
func (q *FeatureQuery) Validate() error {
	if len(q.EvidenceIDs) > MaxFeatureEvidence {
		return Errorf(ErrQueryTooLarge, "at most %d evidence IDs per feature query", MaxFeatureEvidence)
	}
	return uniqueStrings("evidence_ids", q.EvidenceIDs)
}

// FeaturePage carries projected features.
type FeaturePage struct {
	Features []RequestFeatures `json:"features" schema:"maxItems=50"`
}

// IncidentList is a bounded list of current incident pointers.
type IncidentList struct {
	Incidents []IncidentSummary `json:"incidents" schema:"maxItems=200"`
}

// GrantList carries grants.
type GrantList struct {
	Grants []Grant `json:"grants" schema:"maxItems=200"`
}

// PrincipalList carries principals.
type PrincipalList struct {
	Principals []Principal `json:"principals" schema:"maxItems=200"`
}

// RawAccessRequest records why a raw read is needed; the reason is audited.
type RawAccessRequest struct {
	Reason                   string `json:"reason" schema:"minLength=1;maxLength=256"`
	IncludeTLSChannelBinding bool   `json:"include_tls_channel_binding,omitempty"`
}

// AuditEntry is one audited privileged operation or denial.
type AuditEntry struct {
	Sequence   uint64    `json:"sequence"`
	RecordedAt time.Time `json:"recorded_at"`
	Principal  string    `json:"principal" schema:"maxLength=64"`
	Operation  string    `json:"operation" schema:"maxLength=64"`
	Target     string    `json:"target,omitempty" schema:"maxLength=64"`
	Subject    string    `json:"subject,omitempty" schema:"maxLength=64"`
	// Outcome failed (E03) records a raw read that was allowed but could
	// not be served (Code says why).
	Outcome string `json:"outcome" schema:"enum=allowed|denied|failed"`
	Code    string `json:"code,omitempty" schema:"maxLength=64"`
	Reason  string `json:"reason,omitempty" schema:"maxLength=256"`
	// Source (E03) is where a raw read's bytes come from.
	Source string `json:"source,omitempty" schema:"enum=local|archive|preserved"`
}

// AuditPage is a bounded audit read.
type AuditPage struct {
	Entries []AuditEntry `json:"entries" schema:"maxItems=500"`
	Next    uint64       `json:"next"`
}

// RecoveryRequest is an operator recovery command.
type RecoveryRequest struct {
	Target      string `json:"target" schema:"pattern=^[a-z0-9][a-z0-9-]{0,62}$"`
	Reason      string `json:"reason" schema:"minLength=1;maxLength=256"`
	SetRevision uint64 `json:"set_revision,omitempty"`
}

// RecoveryResult reports what a recovery command changed.
type RecoveryResult struct {
	Target            string   `json:"target" schema:"maxLength=64"`
	Operation         string   `json:"operation" schema:"enum=stop_new_actions|resume_actions|revoke_controls|restore_policy_set"`
	NewActionsBlocked bool     `json:"new_actions_suspended"`
	ActionsChanged    []string `json:"actions_changed" schema:"maxItems=256"`
	SetRevision       uint64   `json:"set_revision"`
	Remaining         []string `json:"remaining_active_actions" schema:"maxItems=256"`
}

// ProducerEpochRequest registers a new producer epoch.
type ProducerEpochRequest struct {
	Epoch string `json:"epoch" schema:"pattern=^[0-9a-z]{16,32}$"`
}

// ProducerEpoch is the platform's record of an epoch.
type ProducerEpoch struct {
	Producer       string     `json:"producer" schema:"maxLength=64"`
	Target         string     `json:"target" schema:"maxLength=64"`
	Epoch          string     `json:"epoch" schema:"pattern=^[0-9a-z]{16,32}$"`
	Ordinal        int        `json:"ordinal" schema:"min=1"`
	RegisteredAt   time.Time  `json:"registered_at"`
	LastSequence   uint64     `json:"last_committed_sequence"`
	CommittedCount uint64     `json:"committed_records"`
	LastCommitAt   *time.Time `json:"last_commit_at,omitempty"`
	Current        bool       `json:"current"`
	// ReplayFloor (E03 #1257) is the epoch's verified settled prefix,
	// absent until its producer settles it (ProducerSettlement).
	ReplayFloor uint64 `json:"replay_floor,omitempty"`
}

// ProducerState lists a producer's epochs for outbox reconciliation.
type ProducerState struct {
	// SettlementFormats names accepted protocols; absence means legacy v1 only.
	SettlementFormats []string        `json:"settlement_formats,omitempty" schema:"maxItems=2"`
	Producer          string          `json:"producer" schema:"maxLength=64"`
	Target            string          `json:"target" schema:"maxLength=64"`
	Epochs            []ProducerEpoch `json:"epochs" schema:"maxItems=64"`
	// RestoreIncarnation (E03 #1257) names the platform's recovery
	// history (the restore ID of its latest restore, absent before any): a
	// settlement must name it.
	RestoreIncarnation string `json:"restore_incarnation,omitempty" schema:"maxLength=64"`
}

// BlobReceipt acknowledges a verified, staged blob upload.
type BlobReceipt struct {
	BlobID   string `json:"blob_id" schema:"pattern=^bl_[a-z2-7]{26}$"`
	Part     string `json:"part" schema:"maxLength=64"`
	SHA256   string `json:"sha256" schema:"pattern=^[0-9a-f]{64}$"`
	Size     int64  `json:"size"`
	Existing bool   `json:"existing"`
}

// RecordReceipt acknowledges a committed (local-durable) record.
type RecordReceipt struct {
	EvidenceID     string    `json:"evidence_id" schema:"pattern=^ev1_[0-9a-f]{32}$"`
	JournalSeq     uint64    `json:"journal_sequence"`
	LocalDurableAt time.Time `json:"local_durable_at"`
	Archive        string    `json:"archive" schema:"enum=local_only|pending|remote_committed|overdue|confirmed_lost"`
	Duplicate      bool      `json:"duplicate"`
	// Domain (E03) names what made the record durable, for example
	// "catalog=postgresql;blobs=platform-host" (a PostgreSQL commit does
	// not replicate the platform host's blob files).
	Domain string `json:"durability_domain,omitempty" schema:"maxLength=128"`
}

// Producer batches (E03, docs/e03-custody-contract.md section 4.2).
const (
	FormatProducerBatch        = "drost.sentry.producer-batch.v1"
	FormatProducerBatchReceipt = "drost.sentry.producer-batch-receipt.v1"
	// MaxBatchRecords and MaxBatchBytes bound one batch request.
	MaxBatchRecords = 256
	MaxBatchBytes   = 8 << 20
	// MaxInlineBlobBytes bounds one body sent inside a batch; larger bodies
	// are staged with PUT /v1/producer/blobs.
	MaxInlineBlobBytes = 64 << 10
)

// Batch result statuses.
const (
	BatchCommitted = "committed"
	BatchDuplicate = "duplicate"
	BatchRejected  = "rejected"
)

// ProducerBatch commits many producer records in one request. Each record
// is applied, in order, under its own savepoint of one catalog
// transaction, and the response is sent only after that transaction is
// durable.
type ProducerBatch struct {
	Format  string           `json:"format" schema:"enum=drost.sentry.producer-batch.v1"`
	Records []ProducerRecord `json:"records" schema:"minItems=1;maxItems=256"`
	// Blobs carries small bodies of the batch's records inline (each at
	// most 64 KiB), staged together before the records commit, with the
	// same digest check and durability as an uploaded blob.
	Blobs []InlineBlob `json:"blobs,omitempty" schema:"maxItems=1024"`
}

// InlineBlob is the bytes of one blob part of the batch record at Record.
type InlineBlob struct {
	Record int    `json:"record" schema:"min=0;max=255"`
	Part   string `json:"part" schema:"enum=request_body|response_body|upgrade_client_to_server|upgrade_server_to_client"`
	Data   []byte `json:"data" schema:"maxLength=87384"`
}

// BatchResult is one record's outcome. committed and duplicate carry a
// durable receipt; rejected carries the reason, which is permanent for
// that exact content unless its code is retryable (see the contract).
type BatchResult struct {
	Index      int            `json:"index" schema:"min=0;max=499"`
	EvidenceID string         `json:"evidence_id,omitempty" schema:"pattern=^ev1_[0-9a-f]{32}$"`
	Status     string         `json:"status" schema:"enum=committed|duplicate|rejected"`
	Receipt    *RecordReceipt `json:"receipt,omitempty"`
	Error      *RecordError   `json:"error,omitempty"`
}

// RecordError is why one record of a batch was rejected (the request's own
// request ID is in the response header and the audit log).
type RecordError struct {
	Code       ErrorCode         `json:"code" schema:"pattern=^[a-z_]{3,64}$"`
	Message    string            `json:"message" schema:"maxLength=512"`
	Violations []FieldViolation  `json:"violations,omitempty" schema:"maxItems=16"`
	Details    map[string]string `json:"details,omitempty" schema:"maxProperties=16;itemMaxLength=256"`
}

// ProducerBatchReceipt answers a ProducerBatch, one result per record in
// request order.
type ProducerBatchReceipt struct {
	Format string `json:"format" schema:"enum=drost.sentry.producer-batch-receipt.v1"`
	// Results holds one result per record of the batch: up to 256 for a
	// producer batch, 500 for a sensor batch (MaxSensorBatchRecords).
	Results []BatchResult `json:"results" schema:"maxItems=500"`
}

// Health is the platform's view of component health and coverage.
type Health struct {
	Status     string            `json:"status" schema:"enum=ok|degraded"`
	ServerTime time.Time         `json:"server_time"`
	Components []ComponentHealth `json:"components" schema:"maxItems=32"`
}

// ProtectionBudget shows the current admission limits and reservation.
// ReservedBytes includes GrownBytes, which can exceed the original
// reservation when already protected custody history grows.
type ProtectionBudget struct {
	Records       int   `json:"records" schema:"min=0"`
	MaxRecords    int   `json:"max_records" schema:"min=0"`
	ReservedBytes int64 `json:"reserved_bytes" schema:"min=0"`
	MaxBytes      int64 `json:"max_bytes" schema:"min=0"`
	GrownBytes    int64 `json:"grown_bytes" schema:"min=0"`
}

// ComponentHealth is one component's observed state.
type ComponentHealth struct {
	Component        string            `json:"component" schema:"maxLength=64"`
	Status           string            `json:"status" schema:"enum=ok|degraded|unknown|unavailable"`
	LastSeen         *time.Time        `json:"last_seen,omitempty"`
	Detail           string            `json:"detail,omitempty" schema:"maxLength=256"`
	ProtectionBudget *ProtectionBudget `json:"protection_budget,omitempty"`
}
