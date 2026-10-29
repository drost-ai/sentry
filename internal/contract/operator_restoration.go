package contract

import "time"

// Operator restoration reconciliation (E04 CP-11). In the customer preview
// the operator opens the restoration path with their own key at an
// independent front door, without the platform: the platform may be the
// component that failed. The front door records what happened in its own
// signed, hash-chained audit log (drost.sentry.frontdoor-audit.v1). When
// the platform is available again the operator imports that log; the
// platform verifies every entry against the front door receipt key
// recorded at installation (its configuration, not the request), records
// each restoration as lost coverage, and marks it restored only when the
// log carries a closure whose receipt verifies. Traffic on the restoration
// path never becomes evidence: the platform stores counts and intervals,
// not requests.

// Formats.
const (
	FormatOperatorRestoration     = "drost.sentry.operator-restoration.v1"
	FormatFrontDoorReconciliation = "drost.sentry.frontdoor-reconciliation.v1"
)

// MaxFrontDoorAuditLines bounds one import request.
const MaxFrontDoorAuditLines = 500

// FrontDoorAuditImport carries consecutive lines of one front door audit
// log, byte-exact as the front door serves them. LogID names the log: the
// SHA-256 of its first line, so a log that restarted (its state was lost)
// is a different log, never mistaken for the one already reconciled. The
// first line is the log's first line or continues the platform's head; a
// request that starts at or before the head must include the head line,
// which is compared by its chain hash and skipped with everything before
// it, so a request repeated after a lost response changes nothing.
type FrontDoorAuditImport struct {
	LogID string   `json:"log_id" schema:"pattern=^[0-9a-f]{64}$"`
	Lines []string `json:"lines" schema:"minItems=1;maxItems=500;itemMinLength=2;itemMaxLength=4096"`
}

// OperatorRestorationClosure is a closure whose front door receipt the
// platform verified.
type OperatorRestorationClosure struct {
	Cause               string    `json:"cause" schema:"enum=retired|expired"`
	ClosedAt            time.Time `json:"closed_at"`
	ConnectionsClosed   int       `json:"connections_closed" schema:"min=0"`
	ExpiredWhileStopped bool      `json:"expired_while_stopped,omitempty"`
	Receipt             string    `json:"receipt" schema:"maxLength=2048"`
}

// RestorationTraffic is what the front door recorded about connections on
// the restoration path. Sentry neither captured nor enforced any of it.
type RestorationTraffic struct {
	RecordedConnections   int        `json:"recorded_connections" schema:"min=0"`
	UnrecordedConnections int64      `json:"unrecorded_connections" schema:"min=0"`
	BytesFromClients      int64      `json:"bytes_from_clients" schema:"min=0"`
	BytesToClients        int64      `json:"bytes_to_clients" schema:"min=0"`
	FirstConnectionAt     *time.Time `json:"first_connection_at,omitempty"`
	LastConnectionEndedAt *time.Time `json:"last_connection_ended_at,omitempty"`
	CapturedBySentry      bool       `json:"captured_by_sentry"`
}

// OperatorRestoration is the platform's record of one operator restoration
// learned from the front door's audit log. Coverage is lost from
// ActivatedAt, closure_pending when the log shows the operator's retirement
// but not yet the closure, and restored only with a verified closure.
type OperatorRestoration struct {
	Format         string                      `json:"format" schema:"enum=drost.sentry.operator-restoration.v1"`
	RestorationID  string                      `json:"restoration_id" schema:"pattern=^rs_[a-z2-7]{26}$"`
	Target         string                      `json:"target" schema:"pattern=^[a-z0-9][a-z0-9-]{0,62}$"`
	Installation   string                      `json:"installation" schema:"pattern=^[a-z0-9][a-z0-9-]{0,62}$"`
	Generation     uint64                      `json:"generation" schema:"min=1"`
	Destination    string                      `json:"destination" schema:"pattern=^[a-z0-9][a-z0-9-]{0,62}$"`
	ClientAuth     string                      `json:"client_auth" schema:"enum=none|request|require"`
	CertSHA256     string                      `json:"cert_sha256" schema:"pattern=^[0-9a-f]{64}$"`
	Reason         string                      `json:"reason" schema:"maxLength=256"`
	OperatorKeyID  string                      `json:"operator_key_id" schema:"pattern=^op_[0-9a-f]{16}$"`
	FrontDoorKeyID string                      `json:"frontdoor_key_id" schema:"pattern=^fd_[0-9a-f]{16}$"`
	IssuedAt       time.Time                   `json:"issued_at"`
	ActivatedAt    time.Time                   `json:"activated_at"`
	ExpiresAt      time.Time                   `json:"expires_at"`
	RetiredAt      *time.Time                  `json:"retired_at,omitempty"`
	Coverage       string                      `json:"coverage" schema:"enum=lost|closure_pending|restored"`
	Closure        *OperatorRestorationClosure `json:"closure,omitempty"`
	Traffic        RestorationTraffic          `json:"traffic"`
	AuditFirstSeq  uint64                      `json:"audit_first_seq" schema:"min=1"`
	AuditLastSeq   uint64                      `json:"audit_last_seq" schema:"min=1"`
	ReconciledAt   time.Time                   `json:"reconciled_at"`
	ReconciledBy   string                      `json:"reconciled_by" schema:"pattern=^pr_[a-z2-7]{26}$"`
}

// OperatorRestorationList lists a target's operator restorations, newest
// first.
type OperatorRestorationList struct {
	Restorations []OperatorRestoration `json:"restorations" schema:"maxItems=100"`
}

// FrontDoorReconciliation is the platform's position in one front door
// audit log and what it has learned from it. Counts are cumulative over
// that log; Restorations are the ones the request changed (an import) or
// the target's ones not yet restored (a read).
type FrontDoorReconciliation struct {
	Format         string `json:"format" schema:"enum=drost.sentry.frontdoor-reconciliation.v1"`
	Target         string `json:"target" schema:"pattern=^[a-z0-9][a-z0-9-]{0,62}$"`
	Installation   string `json:"installation" schema:"pattern=^[a-z0-9][a-z0-9-]{0,62}$"`
	FrontDoorKeyID string `json:"frontdoor_key_id" schema:"pattern=^fd_[0-9a-f]{16}$"`
	// LogID is the SHA-256 of the log's first line ("" before any import).
	LogID      string `json:"log_id" schema:"maxLength=64"`
	HeadSeq    uint64 `json:"head_seq" schema:"min=0"`
	HeadSHA256 string `json:"head_sha256" schema:"maxLength=64"`
	// Imported counts the entries this request applied (0 on a read or a
	// repeated request).
	Imported           int `json:"imported" schema:"min=0"`
	FrontDoorStarts    int `json:"frontdoor_starts" schema:"min=0"`
	RefusedActivations int `json:"refused_activations" schema:"min=0"`
	RefusedRetirements int `json:"refused_retirements" schema:"min=0"`
	// UnroutedConnections were closed by the front door with no gateway
	// and no open restoration to take them: neither captured nor served.
	UnroutedConnections int64                 `json:"unrouted_connections" schema:"min=0"`
	UpdatedAt           *time.Time            `json:"updated_at,omitempty"`
	Restorations        []OperatorRestoration `json:"restorations" schema:"maxItems=100"`
}
