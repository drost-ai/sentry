package contract

import (
	"errors"
	"time"
)

// Formats for findings, features and assessments.
const (
	FormatIncidentRevision = "drost.sentry.incident-revision.v1"
	FormatRequestFeatures  = "drost.sentry.request-features.v1"
	FormatAssessment       = "drost.sentry.assessment.v1"
)

// Signal classes keep ordinary activity, attempted behavior and observed
// consequences distinct. "reflection" marks response content that merely
// echoes request input and is therefore not evidence of a server effect.
const (
	ClassAttempt        = "attempt"
	ClassReconnaissance = "reconnaissance"
	ClassConsequence    = "consequence"
	ClassReflection     = "reflection"
)

// Severities in ascending order.
var Severities = []string{"info", "low", "medium", "high", "critical"}

// SeverityRank returns the index of s in Severities, or -1.
func SeverityRank(s string) int {
	for i, v := range Severities {
		if v == s {
			return i
		}
	}
	return -1
}

// Fact is a bounded, secret-free statement supporting a signal.
type Fact struct {
	Name  string `json:"name" schema:"pattern=^[a-z][a-z0-9_]{0,63}$"`
	Value string `json:"value" schema:"pattern=^[A-Za-z0-9_.:/-]{0,128}$"`
}

// Signal is one deterministic rule result.
type Signal struct {
	RuleID      string    `json:"rule_id" schema:"pattern=^[a-z][a-z0-9_.]{2,63}$"`
	RuleVersion int       `json:"rule_version" schema:"min=1"`
	Class       string    `json:"class" schema:"enum=attempt|reconnaissance|consequence|reflection"`
	Severity    string    `json:"severity" schema:"enum=info|low|medium|high|critical"`
	Facts       []Fact    `json:"facts" schema:"maxItems=16"`
	Evidence    []string  `json:"evidence" schema:"maxItems=32;itemPattern=^ev1_[0-9a-f]{32}$"`
	Count       int       `json:"count" schema:"min=1"`
	FirstSeen   time.Time `json:"first_seen"`
	LastSeen    time.Time `json:"last_seen"`
}

// IncidentTiming records the live-path clocks for the incident.
type IncidentTiming struct {
	FirstObservedAt time.Time `json:"first_observed_at"`
	LastObservedAt  time.Time `json:"last_observed_at"`
	LocalDurableAt  time.Time `json:"local_durable_at"`
	RevisedAt       time.Time `json:"revised_at"`
}

// IncidentRevision is an immutable revision of a deterministic incident.
// Revision increments on material change (new rule, new class, severity
// increase); envelope_revision increments on every evidence update. A client
// citing a revision cites exactly this content.
type IncidentRevision struct {
	Format           string         `json:"format" schema:"enum=drost.sentry.incident-revision.v1"`
	IncidentID       string         `json:"incident_id" schema:"pattern=^in_[a-z2-7]{26}$"`
	Target           string         `json:"target" schema:"pattern=^[a-z0-9][a-z0-9-]{0,62}$"`
	Revision         int            `json:"revision" schema:"min=1"`
	EnvelopeRevision int            `json:"envelope_revision" schema:"min=1"`
	RuleSetVersion   string         `json:"rule_set_version" schema:"maxLength=64"`
	SourceKey        string         `json:"source_key" schema:"maxLength=64"`
	Severity         string         `json:"severity" schema:"enum=info|low|medium|high|critical"`
	Classes          []string       `json:"classes" schema:"maxItems=4;itemPattern=^(attempt|reconnaissance|consequence|reflection)$"`
	Signals          []Signal       `json:"signals" schema:"maxItems=32"`
	Evidence         []string       `json:"evidence" schema:"maxItems=64;itemPattern=^ev1_[0-9a-f]{32}$"`
	EvidenceCount    int            `json:"evidence_count" schema:"min=0"`
	Uncertainties    []string       `json:"uncertainties" schema:"maxItems=16;itemMaxLength=96"`
	UnavailablePlane []string       `json:"unavailable_planes" schema:"maxItems=8;itemMaxLength=32"`
	Timing           IncidentTiming `json:"timing"`
	Archive          string         `json:"archive" schema:"enum=local_only|pending|remote_committed|overdue|confirmed_lost"`
	Digest           string         `json:"digest" schema:"pattern=^[0-9a-f]{64}$"`
}

// CapIncidentClose closes incidents of a target. It is its own capability:
// placing or releasing holds does not imply it.
const CapIncidentClose = "incident.close"

// FormatIncidentLifecycle is the incident lifecycle format.
const FormatIncidentLifecycle = "drost.sentry.incident-lifecycle.v1"

// IncidentLifecycle is whether an incident is closed and what protects the
// evidence it cites now. It is a document of its own: incident revisions and
// summaries keep their published shape, so a client that validates them
// strictly reads old and new incidents alike.
type IncidentLifecycle struct {
	Format           string     `json:"format" schema:"enum=drost.sentry.incident-lifecycle.v1"`
	IncidentID       string     `json:"incident_id" schema:"pattern=^in_[a-z2-7]{26}$"`
	Target           string     `json:"target" schema:"pattern=^[a-z0-9][a-z0-9-]{0,62}$"`
	Revision         int        `json:"revision" schema:"min=1"`
	EnvelopeRevision int        `json:"envelope_revision" schema:"min=1"`
	State            string     `json:"state" schema:"enum=open|closed"`
	ClosedAt         *time.Time `json:"closed_at,omitempty"`
	// Protection: active (every citation protected), partly_released (some
	// claims ended or were never taken, some remain), released (no claim
	// remains), unprotected (none was ever taken: the budget was full).
	Protection           string     `json:"protection" schema:"enum=active|partly_released|released|unprotected"`
	ProtectionReleasedAt *time.Time `json:"protection_released_at,omitempty"`
}

// CloseIncidentRequest closes an incident. Revision and EnvelopeRevision are
// the ones the caller read; a close that names others is refused.
type CloseIncidentRequest struct {
	Reason           string `json:"reason" schema:"minLength=1;maxLength=256"`
	Revision         int    `json:"revision" schema:"min=1"`
	EnvelopeRevision int    `json:"envelope_revision" schema:"min=1"`
}

// IncidentSummary is the current pointer to an incident.
type IncidentSummary struct {
	IncidentID       string    `json:"incident_id" schema:"pattern=^in_[a-z2-7]{26}$"`
	Target           string    `json:"target" schema:"pattern=^[a-z0-9][a-z0-9-]{0,62}$"`
	CurrentRevision  int       `json:"current_revision" schema:"min=1"`
	EnvelopeRevision int       `json:"envelope_revision" schema:"min=1"`
	Severity         string    `json:"severity" schema:"enum=info|low|medium|high|critical"`
	Classes          []string  `json:"classes" schema:"maxItems=4"`
	SourceKey        string    `json:"source_key" schema:"maxLength=64"`
	UpdatedAt        time.Time `json:"updated_at"`
}

// ValueShape describes a sensitive value without disclosing it.
type ValueShape struct {
	Length         int    `json:"length" schema:"min=0"`
	Class          string `json:"class" schema:"enum=empty|digits|hex|alpha|alnum|base64url|printable|binary"`
	ShellMeta      bool   `json:"shell_metacharacters"`
	PathTraversal  bool   `json:"path_traversal"`
	SQLMeta        bool   `json:"sql_metacharacters"`
	MarkupMeta     bool   `json:"markup_metacharacters"`
	PercentEncoded bool   `json:"percent_encoded"`
}

// FieldFeature is one header or query parameter in projected form. Names are
// disclosed only when they match the token grammar; values are disclosed only
// for allowlisted fields whose value matches a strict grammar. Every other
// value is an opaque, target-scoped handle plus its shape.
type FieldFeature struct {
	Name        string     `json:"name,omitempty" schema:"pattern=^[A-Za-z0-9!#$%&'*+.^_|~\\[\\]-]{1,64}$"`
	NameHandle  string     `json:"name_handle,omitempty" schema:"pattern=^mh_[a-z2-7]{26}$"`
	Value       string     `json:"value,omitempty" schema:"pattern=^[A-Za-z0-9 ._/+:;=,()*-]{0,128}$"`
	ValueHandle string     `json:"value_handle" schema:"pattern=^mh_[a-z2-7]{26}$"`
	Shape       ValueShape `json:"shape"`
	Repeated    int        `json:"occurrence" schema:"min=1"`
}

// PathFeature describes the request path without disclosing it.
type PathFeature struct {
	Handle        string     `json:"handle,omitempty" schema:"pattern=^mh_[a-z2-7]{26}$"`
	Determinate   bool       `json:"determinate"`
	Indeterminate string     `json:"indeterminate_reason,omitempty" schema:"maxLength=64"`
	Notes         []string   `json:"notes,omitempty" schema:"maxItems=8;itemMaxLength=64"`
	Segments      int        `json:"segments" schema:"min=0"`
	RouteIDs      []string   `json:"route_ids" schema:"maxItems=32;itemPattern=^[a-z0-9][a-z0-9-]{0,62}$"`
	Shape         ValueShape `json:"shape"`
	Extension     string     `json:"extension,omitempty" schema:"pattern=^[a-z0-9]{1,8}$"`
}

// BodyFeature describes the request body at the metadata level only.
type BodyFeature struct {
	ContentType string `json:"content_type,omitempty" schema:"pattern=^[a-z0-9.+-]{1,64}/[a-z0-9.+-]{1,64}$"`
	Received    int64  `json:"received_bytes" schema:"min=0"`
	Complete    bool   `json:"complete"`
	Inspected   int64  `json:"inspected_bytes" schema:"min=0"`
	Class       string `json:"class" schema:"enum=empty|digits|hex|alpha|alnum|base64url|printable|binary"`
	ShellMeta   bool   `json:"shell_metacharacters"`
	SQLMeta     bool   `json:"sql_metacharacters"`
	Traversal   bool   `json:"path_traversal"`
	// E02 additions: the representation the traits describe, the declared
	// content encoding (only identity is inspected), opaque handles of the
	// substrings that triggered trait detectors and of form field values,
	// and whether the body was still arriving (open evidence).
	Representation string         `json:"representation,omitempty" schema:"enum=payload_bytes.v1"`
	Encoding       string         `json:"content_encoding,omitempty" schema:"maxLength=64"`
	Fragments      []BodyFragment `json:"fragments,omitempty" schema:"maxItems=16"`
	FormFields     []FieldFeature `json:"form_fields,omitempty" schema:"maxItems=64"`
	FormTruncated  bool           `json:"form_fields_truncated,omitempty"`
	Partial        bool           `json:"partial,omitempty"`
}

// BodyFragment is an opaque, target-scoped handle for a body substring a
// trait detector matched, usable as a body predicate literal without raw
// access. Offset is within the inspected prefix.
type BodyFragment struct {
	Handle string `json:"handle" schema:"pattern=^mh_[a-z2-7]{26}$"`
	Trait  string `json:"trait" schema:"enum=shell_metacharacters|sql_metacharacters|path_traversal|markup_metacharacters"`
	Offset int64  `json:"offset" schema:"min=0"`
	Length int    `json:"length" schema:"min=1;max=256"`
}

// SourceFeature is the projected client identity of a request (E02).
type SourceFeature struct {
	Resolution    string `json:"resolution" schema:"enum=resolved|unresolved"`
	Method        string `json:"method" schema:"enum=direct|proxy_protocol_v2|trusted_l7_header|none"`
	ClientIP      string `json:"client_ip,omitempty" schema:"maxLength=45"`
	TrustRule     string `json:"trust_rule" schema:"pattern=^[a-z0-9][a-z0-9-]{0,62}$"`
	TrustRevision int    `json:"trust_revision" schema:"min=1"`
	Reason        string `json:"unresolved_reason,omitempty" schema:"maxLength=64"`
}

// RequestFeatures is the projected match-feature view of one request. It is
// derived deterministically from raw evidence with recorded parser versions.
type RequestFeatures struct {
	Format           string         `json:"format" schema:"enum=drost.sentry.request-features.v1"`
	EvidenceID       string         `json:"evidence_id" schema:"pattern=^ev1_[0-9a-f]{32}$"`
	Target           string         `json:"target" schema:"pattern=^[a-z0-9][a-z0-9-]{0,62}$"`
	ObservedAt       time.Time      `json:"observed_at"`
	Canonicalization string         `json:"canonicalization" schema:"enum=drost.sentry.http-canon.v1"`
	FeatureVersion   int            `json:"feature_version" schema:"min=1"`
	Method           string         `json:"method" schema:"pattern=^([A-Z]{1,16}|NONSTANDARD)$"`
	Path             PathFeature    `json:"path"`
	QueryDeterminate bool           `json:"query_determinate"`
	Query            []FieldFeature `json:"query" schema:"maxItems=64"`
	QueryTruncated   bool           `json:"query_truncated"`
	Headers          []FieldFeature `json:"headers" schema:"maxItems=64"`
	HeadersTruncated bool           `json:"headers_truncated"`
	Body             BodyFeature    `json:"body"`
	Status           int            `json:"status" schema:"min=0;max=999"`
	ResponseOrigin   string         `json:"response_origin" schema:"enum=upstream|sentry"`
	SourceKey        string         `json:"source_key" schema:"maxLength=64"`
	Probe            bool           `json:"verification_probe"`
	Source           *SourceFeature `json:"source,omitempty"`
	RequestID        string         `json:"request_id,omitempty" schema:"pattern=^rq_[a-z2-7]{26}$"`
	Stage            string         `json:"stage,omitempty" schema:"enum=open|final|abandoned"`
}

// Assessment verdicts. A verdict is the submitting agent's claim; the
// platform validates its citations, not its truth.
const (
	VerdictMalicious = "malicious"
	VerdictBenign    = "benign"
	VerdictUncertain = "uncertain"
)

// AssessmentRequest submits an attributed assessment of an exact incident
// revision (or of observations alone, when no incident exists).
type AssessmentRequest struct {
	Target           string   `json:"target" schema:"pattern=^[a-z0-9][a-z0-9-]{0,62}$"`
	IncidentID       string   `json:"incident_id,omitempty" schema:"pattern=^in_[a-z2-7]{26}$"`
	IncidentRevision int      `json:"incident_revision,omitempty" schema:"min=1"`
	Citations        []string `json:"citations" schema:"minItems=1;maxItems=32;itemPattern=^ev1_[0-9a-f]{32}$"`
	Verdict          string   `json:"verdict" schema:"enum=malicious|benign|uncertain"`
	Confidence       string   `json:"confidence" schema:"enum=low|medium|high"`
	Summary          string   `json:"summary" schema:"minLength=1;maxLength=4096"`
	AgentName        string   `json:"agent_name" schema:"pattern=^[A-Za-z0-9._ -]{1,64}$"`
	AgentVersion     string   `json:"agent_version" schema:"pattern=^[A-Za-z0-9._+-]{1,32}$"`
	IdempotencyKey   string   `json:"idempotency_key" schema:"pattern=^[A-Za-z0-9._:-]{8,128}$"`
}

// Validate performs cross-field checks.
func (r *AssessmentRequest) Validate() error {
	if (r.IncidentID == "") != (r.IncidentRevision == 0) {
		return errors.New("incident_id and incident_revision must be given together")
	}
	seen := map[string]bool{}
	for _, c := range r.Citations {
		if seen[c] {
			return errors.New("citations must be unique")
		}
		seen[c] = true
	}
	return nil
}

// Assessment is the recorded, attributed assessment.
type Assessment struct {
	Format           string    `json:"format" schema:"enum=drost.sentry.assessment.v1"`
	AssessmentID     string    `json:"assessment_id" schema:"pattern=^as_[a-z2-7]{26}$"`
	Target           string    `json:"target" schema:"pattern=^[a-z0-9][a-z0-9-]{0,62}$"`
	Principal        string    `json:"principal" schema:"pattern=^pr_[a-z2-7]{26}$"`
	GrantID          string    `json:"grant_id" schema:"pattern=^gr_[a-z2-7]{26}$"`
	GrantRevision    int       `json:"grant_revision" schema:"min=1"`
	IncidentID       string    `json:"incident_id,omitempty" schema:"pattern=^in_[a-z2-7]{26}$"`
	IncidentRevision int       `json:"incident_revision,omitempty" schema:"min=1"`
	Citations        []string  `json:"citations" schema:"maxItems=32"`
	Verdict          string    `json:"verdict" schema:"enum=malicious|benign|uncertain"`
	Confidence       string    `json:"confidence" schema:"enum=low|medium|high"`
	Summary          string    `json:"summary" schema:"maxLength=4096"`
	AgentName        string    `json:"agent_name" schema:"maxLength=64"`
	AgentVersion     string    `json:"agent_version" schema:"maxLength=32"`
	ArchiveAtSubmit  string    `json:"archive_state_at_submission" schema:"enum=local_only|pending|remote_committed|overdue|confirmed_lost"`
	RecordedAt       time.Time `json:"recorded_at"`
	ClaimNotice      string    `json:"claim_notice" schema:"maxLength=256"`
}

// AssessmentClaimNotice is attached to every assessment.
const AssessmentClaimNotice = "Citations were validated against platform evidence; the verdict and summary are the submitting agent's claim and were not verified."
