// Package v1 freezes the E01 shapes of the documents whose format gained a
// v2 in E02: producer-record.v1, action-request.v1, target-config.v1 and
// executor-ack.v1. The types are copied verbatim from the accepted E01
// contract (main 6463e83) and exist only so the published v1 JSON Schemas,
// and the validation of v1 documents, stay exactly what E01 published. They
// are never used to process documents: a valid v1 document is decoded into
// the unified contract type. Do not edit these definitions.
package v1

import "time"

type ProducerRecord struct {
	Format        string           `json:"format" schema:"enum=drost.sentry.producer-record.v1"`
	Identity      EvidenceIdentity `json:"identity"`
	Kind          string           `json:"kind" schema:"enum=http_transaction|capture_gap"`
	CapturePolicy CapturePolicyRef `json:"capture_policy"`
	ObservedAt    time.Time        `json:"observed_at"`
	CompletedAt   time.Time        `json:"completed_at"`
	SealedAt      time.Time        `json:"sealed_at"`
	Completeness  Completeness     `json:"completeness"`
	HTTP          *HTTPTransaction `json:"http,omitempty"`
	Gap           *CaptureGap      `json:"gap,omitempty"`
	Blobs         []BlobRef        `json:"blobs" schema:"maxItems=4"`
}

type EvidenceIdentity struct {
	Installation string `json:"installation" schema:"pattern=^[a-z0-9][a-z0-9-]{0,62}$"`
	Target       string `json:"target" schema:"pattern=^[a-z0-9][a-z0-9-]{0,62}$"`
	Producer     string `json:"producer" schema:"pattern=^[a-z0-9][a-z0-9-]{0,62}$"`
	Epoch        string `json:"epoch" schema:"pattern=^[0-9a-z]{16,32}$"`
	Sequence     uint64 `json:"sequence" schema:"min=1"`
}

type CapturePolicyRef struct {
	Profile       string `json:"profile" schema:"enum=semantic_full"`
	FailurePolicy string `json:"failure_policy" schema:"enum=availability_preferred|evidence_required"`
	Digest        string `json:"digest" schema:"pattern=^[0-9a-f]{64}$"`
}

type Completeness struct {
	Status  string   `json:"status" schema:"enum=complete|incomplete"`
	Reasons []string `json:"reasons,omitempty" schema:"maxItems=16;itemMaxLength=64"`
}

type HTTPTransaction struct {
	Connection      Connection          `json:"connection"`
	ClientIdentity  ClientIdentity      `json:"client_identity"`
	ForwardedClaims map[string][]string `json:"forwarded_claims,omitempty" schema:"maxProperties=16"`
	Request         HTTPRequest         `json:"request"`
	Response        HTTPResponse        `json:"response"`
	Upgrade         *Upgrade            `json:"upgrade,omitempty"`
	Upstream        UpstreamAttempt     `json:"upstream"`
	Decision        PolicyDecision      `json:"decision"`
	Probe           *Probe              `json:"probe,omitempty"`
}

type Connection struct {
	ConnectionID string   `json:"connection_id" schema:"pattern=^[a-z2-7]{26}$"`
	PeerAddress  string   `json:"peer_address" schema:"maxLength=64"`
	PeerIP       string   `json:"peer_ip" schema:"maxLength=45"`
	PeerPort     string   `json:"peer_port" schema:"maxLength=5"`
	LocalAddress string   `json:"local_address" schema:"maxLength=64"`
	TLS          *TLSInfo `json:"tls,omitempty"`
}

type TLSInfo struct {
	Version           string `json:"version" schema:"maxLength=16"`
	CipherSuite       string `json:"cipher_suite" schema:"maxLength=64"`
	ServerName        string `json:"server_name,omitempty" schema:"maxLength=255"`
	NegotiatedALPN    string `json:"negotiated_alpn,omitempty" schema:"maxLength=32"`
	ClientCertPresent bool   `json:"client_certificate_present"`
	Observed          string `json:"observed" schema:"enum=local"`
}

type ClientIdentity struct {
	Method    string `json:"method" schema:"enum=direct"`
	TrustRule string `json:"trust_rule" schema:"enum=direct-edge-v1"`
	IP        string `json:"ip" schema:"maxLength=45"`
}

type HTTPRequest struct {
	Method           string              `json:"method" schema:"maxLength=65536"`
	Scheme           string              `json:"scheme" schema:"enum=http|https"`
	Host             string              `json:"host" schema:"maxLength=65536"`
	RequestURI       string              `json:"request_uri" schema:"maxLength=65536"`
	Proto            string              `json:"proto" schema:"maxLength=16"`
	Headers          map[string][]string `json:"headers" schema:"maxProperties=20000"`
	Trailers         map[string][]string `json:"trailers,omitempty" schema:"maxProperties=20000"`
	TransferEncoding []string            `json:"transfer_encoding,omitempty" schema:"maxItems=8"`
	ExpectContinue   bool                `json:"expect_continue"`
	Body             BodyAccounting      `json:"body"`
	Opaque           []OpaqueValue       `json:"opaque_values,omitempty" schema:"maxItems=40001"`
}

type BodyAccounting struct {
	Declared    int64  `json:"declared_length" schema:"min=-1"`
	Received    int64  `json:"received_bytes" schema:"min=0"`
	Forwarded   int64  `json:"forwarded_bytes" schema:"min=0"`
	Retained    int64  `json:"retained_bytes" schema:"min=0"`
	SHA256      string `json:"sha256,omitempty" schema:"pattern=^[0-9a-f]{64}$"`
	Complete    bool   `json:"complete"`
	Termination string `json:"termination" schema:"enum=eof|no_body|client_aborted|client_idle_timeout|upstream_prefix_then_drained|drain_time_limit|drain_byte_limit|not_received_early_block|early_block_bounded_drain|upstream_error|client_write_error|capture_write_failed|connection_upgraded"`
	Part        string `json:"part,omitempty" schema:"enum=request_body|response_body|upgrade_client_to_server|upgrade_server_to_client"`
}

type OpaqueValue struct {
	Field  string `json:"field" schema:"enum=request_uri|header|trailer"`
	Name   string `json:"name,omitempty" schema:"maxLength=262144"`
	Index  int    `json:"index" schema:"min=0;max=140000"`
	Base64 string `json:"base64" schema:"maxLength=2097152"`
}

type HTTPResponse struct {
	Status       int                 `json:"status" schema:"min=0;max=999"`
	Origin       string              `json:"origin" schema:"enum=upstream|sentry"`
	SentryReason string              `json:"sentry_reason,omitempty" schema:"maxLength=64"`
	HeaderSent   bool                `json:"header_sent"`
	Headers      map[string][]string `json:"headers" schema:"maxProperties=70000"`
	Trailers     map[string][]string `json:"trailers,omitempty" schema:"maxProperties=70000"`
	FirstByteAt  *time.Time          `json:"first_byte_at,omitempty"`
	Body         BodyAccounting      `json:"body"`
	Opaque       []OpaqueValue       `json:"opaque_values,omitempty" schema:"maxItems=140000"`
}

type Upgrade struct {
	Protocol       string         `json:"protocol" schema:"maxLength=64"`
	ClientToServer BodyAccounting `json:"client_to_server"`
	ServerToClient BodyAccounting `json:"server_to_client"`
}

type UpstreamAttempt struct {
	Attempted bool   `json:"attempted"`
	Address   string `json:"address,omitempty" schema:"maxLength=255"`
	Error     string `json:"error,omitempty" schema:"maxLength=256"`
}

type PolicyDecision struct {
	PolicySetRevision uint64        `json:"policy_set_revision"`
	Evaluated         bool          `json:"evaluated"`
	Matches           []PolicyMatch `json:"matches,omitempty" schema:"maxItems=64"`
	Disposition       string        `json:"disposition" schema:"enum=forwarded|denied|verification_probe|capture_unavailable_rejected|upstream_error"`
	Canonicalization  string        `json:"canonicalization" schema:"enum=drost.sentry.http-canon.v1"`
	PathDeterminate   bool          `json:"path_determinate"`
	QueryDeterminate  bool          `json:"query_determinate"`
}

type PolicyMatch struct {
	PolicyID      string `json:"policy_id" schema:"pattern=^po_[a-z2-7]{26}$"`
	Revision      int    `json:"revision" schema:"min=1"`
	ActionID      string `json:"action_id" schema:"pattern=^ac_[a-z2-7]{26}$"`
	Kind          string `json:"kind" schema:"enum=deny|exemption"`
	Mode          string `json:"mode" schema:"enum=simulate|enforce"`
	Effect        string `json:"effect" schema:"enum=denied|would_deny|exempted|would_exempt"`
	Indeterminate bool   `json:"indeterminate"`
}

type Probe struct {
	ProbeID  string `json:"probe_id" schema:"pattern=^pb_[a-z2-7]{26}$"`
	Expected string `json:"expected" schema:"enum=deny|pass"`
}

type CaptureGap struct {
	Reason            string    `json:"reason" schema:"enum=spool_capacity|spool_write_error|abandoned_in_flight"`
	FirstAt           time.Time `json:"first_at"`
	LastAt            time.Time `json:"last_at"`
	Requests          int64     `json:"requests" schema:"min=0"`
	ForwardedRequests int64     `json:"forwarded_requests" schema:"min=0"`
	RejectedRequests  int64     `json:"rejected_requests" schema:"min=0"`
}

type BlobRef struct {
	Part   string `json:"part" schema:"enum=request_body|response_body|upgrade_client_to_server|upgrade_server_to_client"`
	SHA256 string `json:"sha256" schema:"pattern=^[0-9a-f]{64}$"`
	Size   int64  `json:"size" schema:"min=0"`
}

type ActionRequest struct {
	Format          string            `json:"format" schema:"enum=drost.sentry.action-request.v1"`
	Type            string            `json:"type" schema:"enum=gateway.request_deny|gateway.policy_exemption"`
	Target          string            `json:"target" schema:"pattern=^[a-z0-9][a-z0-9-]{0,62}$"`
	Mode            string            `json:"mode" schema:"enum=simulate|enforce"`
	DurationSeconds int               `json:"duration_seconds" schema:"min=10;max=86400"`
	GrantID         string            `json:"grant_id" schema:"pattern=^gr_[a-z2-7]{26}$"`
	GrantRevision   int               `json:"grant_revision" schema:"min=1"`
	PreviewID       string            `json:"preview_id" schema:"pattern=^ip_[a-z2-7]{26}$"`
	Citations       Citations         `json:"citations"`
	Reason          string            `json:"reason" schema:"minLength=1;maxLength=1024"`
	IdempotencyKey  string            `json:"idempotency_key" schema:"pattern=^[A-Za-z0-9._:-]{8,128}$"`
	Renews          string            `json:"renews,omitempty" schema:"pattern=^ac_[a-z2-7]{26}$"`
	Deny            *RequestPredicate `json:"deny,omitempty"`
	Exemption       *ExemptionSpec    `json:"exemption,omitempty"`
	AgentName       string            `json:"agent_name" schema:"pattern=^[A-Za-z0-9._ -]{1,64}$"`
	AgentVersion    string            `json:"agent_version" schema:"pattern=^[A-Za-z0-9._+-]{1,32}$"`
}

type RequestPredicate struct {
	Methods []string         `json:"methods,omitempty" schema:"maxItems=8;itemPattern=^[A-Z]{1,16}$"`
	Route   *RouteSelector   `json:"route,omitempty"`
	Headers []FieldCondition `json:"headers,omitempty" schema:"maxItems=8"`
	Query   []FieldCondition `json:"query,omitempty" schema:"maxItems=8"`
}

type RouteSelector struct {
	RouteID    string `json:"route_id,omitempty" schema:"pattern=^[a-z0-9][a-z0-9-]{0,62}$"`
	PathHandle string `json:"path_handle,omitempty" schema:"pattern=^mh_[a-z2-7]{26}$"`
}

type FieldCondition struct {
	Name        string `json:"name" schema:"pattern=^[A-Za-z0-9!#$%&'*+.^_|~\\[\\]-]{1,64}$"`
	Op          string `json:"op" schema:"enum=present|equals"`
	Value       string `json:"value,omitempty" schema:"maxLength=256"`
	ValueHandle string `json:"value_handle,omitempty" schema:"pattern=^mh_[a-z2-7]{26}$"`
}

type Citations struct {
	IncidentID       string   `json:"incident_id,omitempty" schema:"pattern=^in_[a-z2-7]{26}$"`
	IncidentRevision int      `json:"incident_revision,omitempty" schema:"min=1"`
	EvidenceIDs      []string `json:"evidence_ids" schema:"minItems=1;maxItems=32;itemPattern=^ev1_[0-9a-f]{32}$"`
}

type ExemptionSpec struct {
	DenyActionID string           `json:"deny_action_id" schema:"pattern=^ac_[a-z2-7]{26}$"`
	Predicate    RequestPredicate `json:"predicate"`
}

type TargetConfig struct {
	Format           string         `json:"format" schema:"enum=drost.sentry.target-config.v1"`
	Target           string         `json:"target" schema:"pattern=^[a-z0-9][a-z0-9-]{0,62}$"`
	Revision         int            `json:"revision" schema:"min=0"`
	Routes           []RouteDef     `json:"routes" schema:"maxItems=64"`
	ProtectedRoutes  []RouteDef     `json:"protected_routes" schema:"maxItems=64"`
	ProtectedMethods []string       `json:"protected_methods,omitempty" schema:"maxItems=8;itemPattern=^[A-Z]{1,16}$"`
	SafeValueHeaders []string       `json:"safe_value_headers,omitempty" schema:"maxItems=16;itemPattern=^[a-z0-9-]{1,64}$"`
	Limits           TargetLimits   `json:"limits"`
	Samples          []CanarySample `json:"samples" schema:"maxItems=64"`
	ProbeBaseURL     string         `json:"probe_base_url,omitempty" schema:"pattern=^https?://(127\\.0\\.0\\.1|localhost|\\[::1\\]|[a-z0-9.-]+):[0-9]{2,5}$"`
	CaptureFailure   string         `json:"capture_failure_policy" schema:"enum=availability_preferred|evidence_required"`
	UpdatedAt        time.Time      `json:"updated_at"`
	UpdatedBy        string         `json:"updated_by,omitempty" schema:"pattern=^pr_[a-z2-7]{26}$"`
}

type RouteDef struct {
	ID   string `json:"id" schema:"pattern=^[a-z0-9][a-z0-9-]{0,62}$"`
	Op   string `json:"match" schema:"enum=exact|prefix"`
	Path string `json:"path" schema:"pattern=^/[A-Za-z0-9._~!$&'()*+,=:@/-]{0,255}$"`
}

type TargetLimits struct {
	MaxActiveControls        int     `json:"max_active_controls" schema:"min=0;max=256"`
	MaxActionsPerHour        int     `json:"max_actions_per_hour" schema:"min=0;max=10000"`
	MaxTotalImpactFraction   float64 `json:"max_total_impact_fraction"`
	MaxUnknownImpactControls int     `json:"max_unknown_impact_controls" schema:"min=0;max=256"`
	MinBaselineSamples       int     `json:"min_baseline_samples" schema:"min=0;max=100000"`
	MaxBaselineAgeSeconds    int     `json:"max_baseline_age_seconds" schema:"min=1;max=604800"`
	BaselineWindowSeconds    int     `json:"baseline_window_seconds" schema:"min=1;max=604800"`
	MaxBaselineSamples       int     `json:"max_baseline_samples" schema:"min=1;max=20000"`
}

type CanarySample struct {
	ID      string              `json:"id" schema:"pattern=^[a-z0-9][a-z0-9-]{0,62}$"`
	Label   string              `json:"label" schema:"enum=benign|canary"`
	Method  string              `json:"method" schema:"pattern=^[A-Z]{1,16}$"`
	Path    string              `json:"path" schema:"pattern=^/[^?#]*$;maxLength=1024"`
	Query   string              `json:"query,omitempty" schema:"maxLength=2048"`
	Headers map[string][]string `json:"headers,omitempty" schema:"maxProperties=32"`
	Probe   bool                `json:"probe_after_apply"`
}

type ExecutorAck struct {
	Format       string              `json:"format" schema:"enum=drost.sentry.executor-ack.v1"`
	Target       string              `json:"target" schema:"pattern=^[a-z0-9][a-z0-9-]{0,62}$"`
	SetRevision  uint64              `json:"set_revision"`
	AppliedAt    time.Time           `json:"applied_at"`
	GatewayClock time.Time           `json:"gateway_clock"`
	Results      []PolicyApplyResult `json:"results" schema:"maxItems=256"`
}

type PolicyApplyResult struct {
	PolicyID string `json:"policy_id" schema:"pattern=^po_[a-z2-7]{26}$"`
	Revision int    `json:"revision" schema:"min=1"`
	ActionID string `json:"action_id" schema:"pattern=^ac_[a-z2-7]{26}$"`
	Result   string `json:"result" schema:"enum=applied|rejected|expired_locally"`
	Error    string `json:"error,omitempty" schema:"maxLength=256"`
}
