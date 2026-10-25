package contract

// FormatCapabilities identifies the capability discovery document.
const FormatCapabilities = "drost.sentry.capabilities.v1"

// APIVersion is the public HTTP API major version.
const APIVersion = "v1"

// Capability status values. "implemented" means built and exercised by this
// repository's tests in the stated profile; "unqualified" means the code path
// exists but is not qualified and is not offered as supported;
// "unavailable" means absent: requests for it fail with
// capability_unavailable rather than fabricated success.
const (
	StatusImplemented = "implemented"
	StatusUnqualified = "unqualified"
	StatusUnavailable = "unavailable"
)

// CapabilityEntry describes one capability.
type CapabilityEntry struct {
	ID     string `json:"id" schema:"pattern=^[a-z][a-z0-9_.-]{2,63}$"`
	Area   string `json:"area" schema:"enum=evidence|capture|detection|api|identity|actions|deployment|agents"`
	Status string `json:"status" schema:"enum=implemented|unqualified|unavailable"`
	Note   string `json:"note" schema:"maxLength=512"`
}

// ActionCapability describes an implemented action type.
type ActionCapability struct {
	Type              string   `json:"type" schema:"maxLength=64"`
	Modes             []string `json:"modes" schema:"maxItems=2"`
	PredicateLanguage string   `json:"predicate_language" schema:"maxLength=64"`
	MatchFields       []string `json:"match_fields" schema:"maxItems=16"`
	Operators         []string `json:"operators" schema:"maxItems=8"`
	MaxMethods        int      `json:"max_methods"`
	MaxHeaderConds    int      `json:"max_header_conditions"`
	MaxQueryConds     int      `json:"max_query_conditions"`
	MaxLiteralLength  int      `json:"max_literal_length"`
	MinDuration       int      `json:"min_duration_seconds"`
	MaxDuration       int      `json:"max_duration_seconds"`
	Requires          []string `json:"requires_capabilities" schema:"maxItems=4"`
}

// Limits publishes query and payload bounds.
type Limits struct {
	MaxQueryLimit       int `json:"max_query_limit"`
	MaxQueryWindowHours int `json:"max_query_window_hours"`
	MaxEventBatch       int `json:"max_event_batch"`
	MaxEventWaitSeconds int `json:"max_event_wait_seconds"`
	MaxFeatureEvidence  int `json:"max_feature_evidence"`
	MaxJSONRequestBytes int `json:"max_json_request_bytes"`
	MaxCitations        int `json:"max_citations"`
}

// Capabilities is the discovery document. It reflects the code that is
// actually compiled into this platform build.
type Capabilities struct {
	Format        string             `json:"format" schema:"enum=drost.sentry.capabilities.v1"`
	APIVersion    string             `json:"api_version" schema:"enum=v1"`
	Installation  string             `json:"installation" schema:"maxLength=64"`
	Profile       string             `json:"profile" schema:"enum=local-foundation"`
	Build         string             `json:"build" schema:"maxLength=128"`
	SchemaFormats []string           `json:"schema_formats" schema:"maxItems=32"`
	Capabilities  []CapabilityEntry  `json:"capabilities" schema:"maxItems=64"`
	Actions       []ActionCapability `json:"actions" schema:"maxItems=8"`
	EventTypes    []string           `json:"event_types" schema:"maxItems=16"`
	Limits        Limits             `json:"limits"`
	Canonicalize  string             `json:"canonicalization" schema:"maxLength=64"`
	Caller        *Whoami            `json:"caller,omitempty"`
}

// SchemaFormats lists every format identifier the platform reads or writes.
var SchemaFormats = []string{
	FormatProducerRecord, FormatObservation, FormatRawEvidence, FormatEvent,
	FormatIncidentRevision, FormatRequestFeatures, FormatAssessment, FormatTargetConfig,
	FormatActionRequest, FormatAction, FormatImpactPreview, FormatGatewayPolicy,
	FormatPolicySet, FormatExecutorAck, FormatVerification, FormatCapabilities,
	PolicyLanguageVersion, CanonicalizationVersion,
}

// LocalFoundationCapabilities is the truthful capability table of the E01
// local foundation. Tests assert that every "implemented" entry is backed by
// code and every "unavailable" entry fails closed.
var LocalFoundationCapabilities = []CapabilityEntry{
	{ID: "evidence.semantic_http", Area: "evidence", Status: StatusImplemented, Note: "Semantic HTTP/1.1 request/response/trailer/upgrade capture through the local gateway; header order/casing and transfer framing are not reproduced."},
	{ID: "evidence.encryption_at_rest", Area: "evidence", Status: StatusImplemented, Note: "AES-256-GCM streaming segments with per-blob data keys wrapped by an external local key file (spool and platform keys are separate)."},
	{ID: "evidence.local_durable", Area: "evidence", Status: StatusImplemented, Note: "Records are local_durable after fsync of blob files and the catalog commit on the single platform host; no survival of host or disk loss is claimed."},
	{ID: "evidence.remote_archive", Area: "evidence", Status: StatusUnavailable, Note: "No S3/GCS/object archive in E01; archive state is always local_only and remote_committed is never reported."},
	{ID: "evidence.incremental_stream_segments", Area: "evidence", Status: StatusUnavailable, Note: "Open long-lived transactions are published when they end, not as incrementally sealed live segments."},
	{ID: "evidence.protocol_stream", Area: "evidence", Status: StatusUnavailable, Note: "Decrypted protocol-stream (pre-parser) capture is not implemented."},
	{ID: "evidence.transport_capture", Area: "evidence", Status: StatusUnavailable, Note: "Packet/handshake capture is not implemented; failed TLS handshakes and pre-parser rejections produce no record."},
	{ID: "evidence.kernel_process_flow_audit", Area: "evidence", Status: StatusUnavailable, Note: "No kernel, process, flow, log or Kubernetes audit sensors exist in E01."},
	{ID: "capture.http1_direct_edge", Area: "capture", Status: StatusImplemented, Note: "HTTP/1.1 direct-edge profile: actual socket peer is the client identity; forwarded headers are recorded as untrusted claims."},
	{ID: "capture.tls_local_test", Area: "capture", Status: StatusImplemented, Note: "Optional TLS listener with operator-supplied certificate for local testing; no ACME or certificate management."},
	{ID: "capture.http_upgrade", Area: "capture", Status: StatusImplemented, Note: "HTTP/1.1 Upgrade (101) connections are relayed and both byte directions recorded until close; tested with a synthetic echo protocol. WebSocket frames would be relayed and recorded opaquely, not parsed."},
	{ID: "capture.pre_parser_failures", Area: "capture", Status: StatusUnavailable, Note: "Requests rejected by the HTTP parser and failed TLS handshakes are not recorded."},
	{ID: "capture.http2", Area: "capture", Status: StatusUnavailable, Note: "HTTP/2 is not offered by the gateway listener in E01 (E02)."},
	{ID: "capture.http3", Area: "capture", Status: StatusUnavailable, Note: "HTTP/3/QUIC is not offered."},
	{ID: "capture.trusted_proxy", Area: "capture", Status: StatusUnavailable, Note: "PROXY protocol and trusted forwarded-header resolution are rejected at configuration time (E02)."},
	{ID: "detection.generic_http_rules", Area: "detection", Status: StatusImplemented, Note: "Deterministic generic HTTP rules with stable incident revisions and durable escalation events."},
	{ID: "api.events_cursor", Area: "api", Status: StatusImplemented, Note: "Durable journal with independent resumable cursors and long-poll; at-least-once delivery with stable event IDs."},
	{ID: "api.request_features", Area: "api", Status: StatusImplemented, Note: "Projected metadata features with approved route IDs and opaque target-scoped value handles."},
	{ID: "api.raw_evidence", Area: "api", Status: StatusImplemented, Note: "Raw envelope and body retrieval require evidence.raw_read and are audited."},
	{ID: "api.work_claims", Area: "api", Status: StatusUnavailable, Note: "Leased work claims are not implemented; clients consume the event journal."},
	{ID: "api.mcp", Area: "api", Status: StatusUnavailable, Note: "No MCP transport in E01."},
	{ID: "identity.machine_tokens", Area: "identity", Status: StatusImplemented, Note: "Random 256-bit bearer tokens per principal, stored as SHA-256 digests; rotation and revocation persist across restart."},
	{ID: "identity.oidc", Area: "identity", Status: StatusUnavailable, Note: "No browser/OIDC login in E01."},
	{ID: "actions.gateway_request_deny", Area: "actions", Status: StatusImplemented, Note: "Expiring metadata-level deny (method, approved exact/prefix route or path handle, header/query presence/equality)."},
	{ID: "actions.gateway_policy_exemption", Area: "actions", Status: StatusImplemented, Note: "Owned exception to one specific Sentry deny policy; never bypasses downstream controls."},
	{ID: "actions.impact_preview", Area: "actions", Status: StatusImplemented, Note: "Platform-computed impact over recent observations and operator-labeled samples with insufficient/stale states."},
	{ID: "actions.http_probe_verification", Area: "actions", Status: StatusImplemented, Note: "Independent signed HTTP probes through the gateway listener verify applied policies; probes are never forwarded upstream."},
	{ID: "actions.body_content_patch", Area: "actions", Status: StatusUnavailable, Note: "Body-content virtual patches are not implemented (E02)."},
	{ID: "actions.workload_containment", Area: "actions", Status: StatusUnavailable, Note: "Workload/network containment is not implemented (E06)."},
	{ID: "actions.interim_hold", Area: "actions", Status: StatusUnavailable, Note: "No automatic interim hold is created while escalations are pending."},
	{ID: "deployment.native_local", Area: "deployment", Status: StatusImplemented, Note: "drostctl local profile lifecycle for native processes on loopback high ports."},
	{ID: "deployment.compose_dev", Area: "deployment", Status: StatusImplemented, Note: "Linux Compose development packaging (scratch runtime image, per-service secret mounts, loopback-published ports); executed with Docker 20.10.14 / compose v2.5.0 on the development host; not a release or production qualification."},
	{ID: "deployment.kubernetes", Area: "deployment", Status: StatusUnavailable, Note: "No Kubernetes or cloud deployment in E01."},
	{ID: "agents.ai_reasoning", Area: "agents", Status: StatusUnavailable, Note: "Sentry contains no model, prompt or reasoning code; agents are external principals."},
}

// ImplementedActions describes action types the platform executes.
func ImplementedActions() []ActionCapability {
	common := ActionCapability{
		Modes:             []string{ModeSimulate, ModeEnforce},
		PredicateLanguage: PolicyLanguageVersion,
		MatchFields:       []string{"method", "route_id", "path_handle", "header", "query"},
		Operators:         []string{"present", "equals"},
		MaxMethods:        MaxMethods,
		MaxHeaderConds:    MaxFieldConds,
		MaxQueryConds:     MaxFieldConds,
		MaxLiteralLength:  MaxLiteralLength,
		MinDuration:       MinDurationSecond,
		MaxDuration:       86400,
	}
	deny := common
	deny.Type = ActionRequestDeny
	deny.Requires = []string{CapRequestDeny}
	exemption := common
	exemption.Type = ActionPolicyExemption
	exemption.Requires = []string{CapPolicyExemption}
	return []ActionCapability{deny, exemption}
}

// DefaultLimits returns the published bounds.
func DefaultLimits() Limits {
	return Limits{
		MaxQueryLimit:       MaxQueryLimit,
		MaxQueryWindowHours: int(MaxQueryWindow.Hours()),
		MaxEventBatch:       MaxEventBatch,
		MaxEventWaitSeconds: int(MaxEventWait.Seconds()),
		MaxFeatureEvidence:  MaxFeatureEvidence,
		MaxJSONRequestBytes: MaxJSONRequestBytes,
		MaxCitations:        MaxCitations,
	}
}
