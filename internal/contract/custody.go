package contract

import "time"

// FormatCustodyStatus is the custody status document (E03).
const FormatCustodyStatus = "drost.sentry.custody-status.v1"

// Availability states of a record's bytes.
const (
	AvailabilityAvailable = "available"
	AvailabilityMissing   = "missing"
	AvailabilityExpired   = "expired"
)

// Byte sources of a raw read.
const (
	SourceLocal     = "local"
	SourceArchive   = "archive"
	SourcePreserved = "preserved"
)

// CustodyStatus reports a record's four separate custody facts (capture
// completeness, local durability, archive assurance, availability) and its
// appended custody history (docs/e03-custody-contract.md sections 2 and
// 8.4). Any principal that can read the observation can read it.
type CustodyStatus struct {
	Format       string              `json:"format" schema:"enum=drost.sentry.custody-status.v1"`
	EvidenceID   string              `json:"evidence_id" schema:"pattern=^ev1_[0-9a-f]{32}$"`
	Target       string              `json:"target" schema:"pattern=^[a-z0-9][a-z0-9-]{0,62}$"`
	Identity     EvidenceIdentity    `json:"identity"`
	Capture      Completeness        `json:"capture"`
	Durability   Durability          `json:"durability"`
	Domain       string              `json:"durability_domain" schema:"maxLength=128"`
	Archive      CustodyArchive      `json:"archive"`
	Availability CustodyAvailability `json:"availability"`
	History      []CustodyRevision   `json:"history" schema:"maxItems=256"`
	ReportedAt   time.Time           `json:"reported_at"`
}

// CustodyArchive is a record's archive assurance.
type CustodyArchive struct {
	State string `json:"state" schema:"enum=local_only|pending|remote_committed|overdue|confirmed_lost"`
	Class string `json:"class,omitempty" schema:"maxLength=32"`
	// QueuedAt is when the record was (last) queued for archival.
	QueuedAt *time.Time `json:"queued_at,omitempty"`
	// PendingSeconds is how long a pending or overdue record has waited.
	PendingSeconds int64      `json:"pending_seconds,omitempty" schema:"min=0"`
	CommittedAt    *time.Time `json:"committed_at,omitempty"`
	SegmentID      string     `json:"segment_id,omitempty" schema:"pattern=^sg_[a-z2-7]{26}$"`
	VersionID      string     `json:"object_version_id,omitempty" schema:"maxLength=1024"`
}

// CustodyAvailability says whether an authorized caller can retrieve the
// record's bytes now, and from where.
type CustodyAvailability struct {
	State   string   `json:"state" schema:"enum=available|missing|expired"`
	Sources []string `json:"sources" schema:"maxItems=3;itemEnum=local|archive|preserved"`
	// LocalCopy is false once the local bytes were evicted after archival.
	LocalCopy      bool       `json:"local_copy"`
	LocalEvictedAt *time.Time `json:"local_evicted_at,omitempty"`
	// ExpiredAt is when retention expired the raw bytes.
	ExpiredAt *time.Time `json:"expired_at,omitempty"`
}

// CustodyPage is a bounded list of records in an exceptional custody
// state (overdue or confirmed_lost), for clients reconciling missed
// custody.changed notifications from catalog state.
type CustodyPage struct {
	Records []CustodyStatus `json:"records" schema:"maxItems=200"`
	Next    string          `json:"next,omitempty" schema:"maxLength=128"`
}
