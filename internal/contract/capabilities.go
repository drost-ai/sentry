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
	StatusImplemented    = "implemented"
	StatusUnqualified    = "unqualified"
	StatusUnavailable    = "unavailable"
	CapTLSChannelBinding = "capture.tls_channel_binding"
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
	// E02: the request-predicate v2 language and the capability each
	// optional clause needs in addition to Requires.
	PredicateLanguages []string          `json:"predicate_languages,omitempty" schema:"maxItems=4"`
	ClauseRequires     map[string]string `json:"clause_capabilities,omitempty" schema:"maxProperties=4"`
	MaxSourcePrefixes  int               `json:"max_source_prefixes,omitempty"`
	Body               *BodyCapability   `json:"body,omitempty"`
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
	SchemaFormats []string           `json:"schema_formats" schema:"maxItems=48"`
	Capabilities  []CapabilityEntry  `json:"capabilities" schema:"maxItems=128"`
	Actions       []ActionCapability `json:"actions" schema:"maxItems=8"`
	EventTypes    []string           `json:"event_types" schema:"maxItems=32"`
	Limits        Limits             `json:"limits"`
	Canonicalize  string             `json:"canonicalization" schema:"maxLength=64"`
	Caller        *Whoami            `json:"caller,omitempty"`
}

// SchemaFormats lists every format identifier the platform reads or writes.
var SchemaFormats = []string{
	FormatSensorCustodyBatch, FormatProducerRecord, FormatProducerRecordV2, FormatObservation, FormatRawEvidence, FormatEvent,
	FormatIncidentRevision, FormatRequestFeatures, FormatAssessment, FormatInvestigation, FormatTargetConfig,
	FormatActionRequest, FormatAction, FormatImpactPreview, FormatGatewayPolicy,
	FormatPolicySet, FormatExecutorAck, FormatVerification, FormatCapabilities,
	PolicyLanguageVersion, CanonicalizationVersion,
	FormatActionRequestV2, FormatTargetConfigV2, FormatExecutorAckV2, FormatGatewayMembership, PolicyLanguageV2, PolicyLanguageV3,
	FormatProducerBatch, FormatProducerBatchReceipt,
	FormatDetectionRuleRequest, FormatDetectionRule, FormatRouteShapeSnapshot,
}

// LocalFoundationCapabilities is the truthful capability table of the E01
// local foundation. Tests assert that every "implemented" entry is backed by
// code and every "unavailable" entry fails closed.
var LocalFoundationCapabilities = []CapabilityEntry{
	{ID: "evidence.semantic_http", Area: "evidence", Status: StatusImplemented, Note: "Semantic HTTP/1.1 request/response/trailer/upgrade capture through the local gateway; header order/casing and transfer framing are not reproduced."},
	{ID: "evidence.encryption_at_rest", Area: "evidence", Status: StatusImplemented, Note: "AES-256-GCM streaming segments with per-blob data keys wrapped by an external local key file (spool and platform keys are separate)."},
	{ID: "evidence.local_durable", Area: "evidence", Status: StatusImplemented, Note: "Records are local_durable after fsync of blob files and the catalog commit on the single platform host; no survival of host or disk loss is claimed."},
	{ID: "evidence.remote_archive", Area: "evidence", Status: StatusUnavailable, Note: "No qualified off-host archive: evidence.archive_local (E03) is not off-host and evidence.archive_s3 is unqualified until provider qualification (SC-17). Without a configured archive, archive state is local_only; with one, remote_committed is reported only after the commitment proof."},
	{ID: "evidence.incremental_stream_segments", Area: "evidence", Status: StatusImplemented, Note: "gateway-config v2: transactions open after 250 ms (or larger than one segment) publish an open-stage record, then immutable sealed segments (64 KiB or 500 ms), then a final record whose manifest the platform checks against the committed segments and its own running digest; a gateway restart closes them as abandoned. Readable through the transaction API while open; archive stays local_only."},
	{ID: "evidence.protocol_stream", Area: "evidence", Status: StatusUnavailable, Note: "Decrypted protocol-stream (pre-parser) capture is not implemented."},
	{ID: "evidence.transport_capture", Area: "evidence", Status: StatusUnavailable, Note: "Packet capture is not implemented; handshake outcomes are recorded as connection metadata only (evidence.connection_records)."},
	{ID: "evidence.kernel_process_flow_audit", Area: "evidence", Status: StatusUnavailable, Note: "E01 scope, kept for E01 conformance: the E01 platform has no kernel, process, flow, log or Kubernetes audit sensors. Kubernetes sensors are evidence.kubernetes_node_sensors, evidence.kubernetes_api_audit and evidence.eks_audit_cloudwatch (E05)."},
	{ID: "capture.http1_direct_edge", Area: "capture", Status: StatusImplemented, Note: "HTTP/1.1 direct-edge profile: actual socket peer is the client identity; forwarded headers are recorded as untrusted claims."},
	{ID: "capture.tls_local_test", Area: "capture", Status: StatusImplemented, Note: "gateway-config v1 TLS listener (HTTP/1.1 only, as in E01); see capture.tls_direct_edge for v2 listeners."},
	{ID: "capture.http_upgrade", Area: "capture", Status: StatusImplemented, Note: "HTTP/1.1 Upgrade (101) connections are relayed and both byte directions recorded until close; tested with a synthetic echo protocol. WebSocket frames would be relayed and recorded opaquely, not parsed."},
	{ID: "capture.pre_parser_failures", Area: "capture", Status: StatusImplemented, Note: "Failed TLS handshakes, refused PROXY senders and invalid headers, and connections where no request reached a handler are recorded as connection metadata (evidence.connection_records); the rejected bytes themselves are not captured (evidence.protocol_stream is unavailable)."},
	{ID: "capture.http2", Area: "capture", Status: StatusImplemented, Note: "Semantic HTTP/2 over TLS (ALPN h2) through the standard library on gateway-config v2 listeners: per-stream requests, bodies, trailers and policy decisions; logical stream sequence, not the wire stream ID; frames and HPACK representation are not recorded."},
	{ID: "capture.http3", Area: "capture", Status: StatusUnavailable, Note: "HTTP/3/QUIC is not offered: no UDP listener, no Alt-Svc from the gateway, and an upstream Alt-Svc is removed by default (upstream_alt_svc: strip) and the removal recorded."},
	{ID: "capture.trusted_proxy", Area: "capture", Status: StatusImplemented, Note: "Superseded by capture.proxy_protocol_v2 and capture.trusted_l7_header; untrusted forwarding headers remain claims."},
	{ID: "detection.generic_http_rules", Area: "detection", Status: StatusImplemented, Note: "Deterministic generic HTTP rules with stable incident revisions and durable escalation events."},
	{ID: "detection.custom_rules", Area: "detection", Status: StatusImplemented, Note: "Grant-authorized target-scoped custom detection rules evaluated in memory at the gateway and escalated as finding-linked platform incidents."},
	{ID: "capture.hit_only", Area: "capture", Status: StatusImplemented, Note: "Shield / hit-only capture mode: benign requests matching no policy, custom detector or built-in attack detector forward in memory with zero spool or database writes; matched requests capture in full."},
	{ID: "api.events_cursor", Area: "api", Status: StatusImplemented, Note: "Durable journal with independent resumable cursors and long-poll; at-least-once delivery with stable event IDs."},
	{ID: "api.request_features", Area: "api", Status: StatusImplemented, Note: "Projected metadata features with approved route IDs and opaque target-scoped value handles."},
	{ID: "api.raw_evidence", Area: "api", Status: StatusImplemented, Note: "Raw envelope and body retrieval require evidence.raw_read and are audited."},
	{ID: "api.work_claims", Area: "api", Status: StatusUnavailable, Note: "Leased work claims are not implemented; clients consume the event journal."},
	{ID: "api.mcp", Area: "api", Status: StatusUnavailable, Note: "The platform serves no MCP endpoint (no remote MCP); agents use the client-side stdio bridge, api.mcp_stdio_bridge."},
	{ID: "api.mcp_stdio_bridge", Area: "api", Status: StatusImplemented, Note: "E04: sentry-mcp, run by the agent's MCP client, maps the public API onto MCP tools for one configured reader or defender principal, advertising only what its grants allow; no administration, retention, shell or fetch tools (docs/agents-and-mcp.md)."},
	{ID: "api.metrics", Area: "api", Status: StatusImplemented, Note: "GET /v1/metrics (E04): the caller's health view as Prometheus text; any authenticated principal (use a reader without grants for monitoring); the only label is the component name, bounded by configuration."},
	{ID: "identity.machine_tokens", Area: "identity", Status: StatusImplemented, Note: "Random 256-bit bearer tokens per principal, stored as SHA-256 digests; rotation and revocation persist across restart."},
	{ID: "identity.oidc", Area: "identity", Status: StatusUnavailable, Note: "No browser/OIDC login in E01."},
	{ID: "actions.gateway_request_deny", Area: "actions", Status: StatusImplemented, Note: "Expiring metadata-level deny (method, approved exact/prefix route or path handle, header/query presence/equality)."},
	{ID: "actions.gateway_policy_exemption", Area: "actions", Status: StatusImplemented, Note: "Owned exception to one specific Sentry deny policy; never bypasses downstream controls."},
	{ID: "actions.impact_preview", Area: "actions", Status: StatusImplemented, Note: "Platform-computed impact over recent observations and operator-labeled samples with insufficient/stale states."},
	{ID: "actions.http_probe_verification", Area: "actions", Status: StatusImplemented, Note: "Independent signed HTTP probes through the gateway listener verify applied policies; probes are never forwarded upstream."},
	{ID: "actions.body_content_patch", Area: "actions", Status: StatusImplemented, Note: "Request-predicate v2 body clause (payload_bytes.v1): literals and one bounded RE2 pattern over the first max_inspect_bytes (matcher v1), and conditions on named fields of multipart, JSON and form bodies (matcher v2). Decided pre_forward on a prefix held in memory; nothing reaches upstream before a decision made there (see actions.body_part_stream_decision for longer multipart bodies). Indeterminate input is denied unless the target allows pass. Needs action.predicate.body and the target's body_inspection."},
	{ID: "actions.workload_containment", Area: "actions", Status: StatusUnavailable, Note: "Workload/network containment is not implemented (E06)."},
	{ID: "actions.interim_hold", Area: "actions", Status: StatusUnavailable, Note: "No automatic interim hold is created while escalations are pending."},
	{ID: "deployment.native_local", Area: "deployment", Status: StatusImplemented, Note: "drostctl local profile lifecycle for native processes on loopback high ports."},
	{ID: "deployment.compose_dev", Area: "deployment", Status: StatusImplemented, Note: "Linux Compose development packaging (scratch runtime image, per-service secret mounts, loopback-published ports); executed with Docker 20.10.14 / compose v2.5.0 on the development host; not a release or production qualification."},
	{ID: "deployment.kubernetes", Area: "deployment", Status: StatusUnavailable, Note: "No Kubernetes or cloud deployment in E01."},
	{ID: "agents.ai_reasoning", Area: "agents", Status: StatusUnavailable, Note: "Sentry contains no model, prompt or reasoning code; agents are external principals."},
	{ID: "agents.investigation_records", Area: "agents", Status: StatusImplemented, Note: "An agent records how it investigated an incident (needs assessment.submit). The steps are sealed at rest; reading them requires evidence.raw_read and is audited. The platform verifies nothing in them."},

	// E02 edge capabilities (docs/e02-edge-contract.md). Each moves to
	// implemented only when its ticket's tests exercise it.
	{ID: "capture.tls_direct_edge", Area: "capture", Status: StatusImplemented, Note: "Direct TLS edge: operator-supplied certificate reloaded on change (a broken replacement is refused), client certificates none/request/require with a CA file (fingerprint recorded), TLS 1.2+ (or 1.3 only), verified upstream TLS and mTLS (verification cannot be disabled). No ACME or certificate management."},
	{ID: "capture.proxy_protocol_v2", Area: "capture", Status: StatusImplemented, Note: "Restricted PROXY protocol v2 listener: only allow-listed senders, bounded header size and time, actual peer kept, asserted source resolves the client; LOCAL/UNSPEC/UNIX are unresolved. Exercised with a local sender fixture (simulation); no provider NLB is qualified."},
	{ID: CapTLSChannelBinding, Area: "capture", Status: StatusImplemented, Note: "Optional TLS 1.3 channel commitments on resolved PROXY v2 HTTP evidence. Returned only to an audited raw reader that requests the field."},
	{ID: "capture.trusted_l7_header", Area: "capture", Status: StatusImplemented, Note: "One trusted L7 proxy, authenticated by an origin token as well as its address; only its authenticated requests are admitted (any other request on the listener is refused by Sentry and never forwarded); the rightmost element of a single X-Forwarded-For line resolves the client; missing, invalid or contradictory assertions are unresolved. Exercised with a local L7 proxy fixture (simulation); no ALB/CDN is qualified."},
	{ID: "capture.h2c", Area: "capture", Status: StatusUnavailable, Note: "Cleartext HTTP/2 is not offered by any listener; an h2c upgrade offer is removed before forwarding (recorded as a request modification) so an upstream cannot switch a relayed connection to unobserved HTTP/2."},
	{ID: "capture.websocket_over_http2", Area: "capture", Status: StatusUnavailable, Note: "RFC 8441 extended CONNECT is not advertised; WebSocket upgrades use HTTP/1.1."},
	{ID: "capture.ipv6", Area: "capture", Status: StatusUnqualified, Note: "Parsers normalize IPv6 and IPv4-mapped addresses; no IPv6 end-to-end qualification."},
	{ID: "capture.upstream_attempts", Area: "capture", Status: StatusImplemented, Note: "Sentry request IDs (client IDs kept as claims; Sentry-Request-Id and Sentry-Attempt overwritten downstream) and every observed upstream attempt: dial, reuse, write, response; retries only after a dial failure with no request byte written; standard-transport retries on reused connections recorded through connection tracing."},
	{ID: "capture.endpoint_snapshots", Area: "capture", Status: StatusImplemented, Note: "Immutable static endpoint snapshots (drost.sentry.endpoint-snapshot.v1) reloaded on change with increasing revisions; each attempt records endpoint, revision, asserted metadata and staleness. A snapshot is routing intent, not proof of pod processing; no Kubernetes discovery."},
	{ID: "capture.ingress_receipts", Area: "capture", Status: StatusImplemented, Note: "HMAC-authenticated retained-ingress attempt receipts bound to target, request ID and attempt; forged, cross-target, stale, repeated and missing receipts are recorded as such; the receipt header is removed from the client response. Exercised with a local ingress fixture (simulation)."},
	{ID: "evidence.connection_records", Area: "evidence", Status: StatusImplemented, Note: "Metadata records for connections without HTTP transactions: failed TLS handshakes, refused PROXY senders, invalid PROXY headers, and connections where no request reached a handler. No payload bytes; rate-limited (50/s, burst 200) with the excess counted in a capture gap."},
	{ID: "detection.qualified_source_grouping", Area: "detection", Status: StatusImplemented, Note: "Incidents and features group by the qualified client identity (peer:<ip> direct, client:<ip> through a trusted proxy); unresolved sources group per connection (unresolved:<connection_id>), never as one source."},
	{ID: "api.transactions", Area: "api", Status: StatusImplemented, Note: "GET /v1/transactions/{request_id} (manifest: state, segments, gaps) for any grant on the target; verified, audited range reads of committed bytes with evidence.raw_read, including while the transaction is open."},
	{ID: "api.body_features", Area: "api", Status: StatusImplemented, Note: "Request features (feature_version 2) describe the first 64 KiB of the request body as payload_bytes.v1: traits, content encoding (encoded bodies get none), opaque target-scoped handles of substrings that tripped a trait detector, and urlencoded form fields with value handles (form adapter for features only). Body bytes are never disclosed; raw reads keep evidence.raw_read."},
	{ID: "actions.source_predicate", Area: "actions", Status: StatusImplemented, Note: "Request-predicate v2 source clause (IPv4 /16-/32, up to 8) over resolved client identities, bound to the target's trust rule and revision; needs action.predicate.source. Unresolved requests never match; verified with signed probes that assume a source."},
	{ID: "actions.body_streaming_termination", Area: "actions", Status: StatusUnavailable, Note: "General streaming inspection is not implemented: a literal or a pattern is searched for in the inspected prefix only, and a JSON or form body is read whole or not at all. The one case decided beyond the prefix is actions.body_part_stream_decision."},
	{ID: "actions.body_part_stream_decision", Area: "actions", Status: StatusImplemented, Note: "A body clause of conditions on the parts of a multipart body, with no literal or pattern, that the inspected prefix leaves undecided is decided as the gateway forwards the body: a named part is held (up to max_inspect_bytes) until judged, and an enforced deny ends the request before it completes at the upstream. The deciding part is never forwarded; parts before it may have been. Exercised by the repository's gateway tests only."},
	{ID: "actions.path_case_insensitive", Area: "actions", Status: StatusImplemented, Note: "A path given in a request may be compared without regard to the case of ASCII letters (route.path.ascii_case_insensitive), for an application or a proxy that routes /Api and /api alike. Such a policy is request-predicate v3: a gateway that does not know it rejects the policy. The protected scope is carved out of it in every case."},
	{ID: "actions.body_content_decoding", Area: "actions", Status: StatusUnavailable, Note: "No content decoder: a non-identity Content-Encoding is indeterminate for payload_bytes.v1."},
	{ID: "actions.multi_gateway_rollout", Area: "actions", Status: StatusImplemented, Note: "Per-executor rollout under admin-managed gateway membership: applied only when every eligible executor acknowledged, reverted only when every one removed, verified through every member; executor-ack v2 fenced by instance and generation. A local correctness fixture, not control-plane HA."},
	{ID: "deployment.edge_profiles", Area: "deployment", Status: StatusImplemented, Note: "drostctl local-profile v2: direct-tls, proxy-v2 and l7-append (native; proxies are fixture simulations) and direct-tls in Compose with two client containers at declared addresses; plans show TLS, trust, protocol, inspection, recovery and bypass posture and bind certificate digests; verify checks those properties."},
	{ID: "deployment.emergency_restoration", Area: "deployment", Status: StatusImplemented, Note: "Operator-authorized restoration around failed gateways: the platform records the coverage loss and signs a generation-bound activation for a pre-staged path; ending it yields a retirement the path enforces (closing its connections), and only the path's verified closure receipt restores coverage. Start, end and reissue are repeatable after a lost response. The path executor is operator-owned (reference: a local balancer fixture, a simulation). Traffic on the path is not observed or enforced by Sentry."},
	{ID: "deployment.operator_restoration", Area: "deployment", Status: StatusImplemented, Note: "E04: the operator opens a pre-staged TLS restoration path at the independent front door with their own key, also with the platform down; the front door keeps a signed, chained audit outside the platform, which the platform reconciles against the receipt key recorded at installation: coverage lost from activation, restored only by a verified closure receipt, restored traffic counted, never made evidence."},

	// E03 custody capabilities (docs/e03-custody-contract.md). Each moves to
	// implemented only when its ticket's tests exercise it; the AWS
	// adapters stay unqualified until provider qualification (SC-17).
	{ID: "evidence.batch_delivery", Area: "evidence", Status: StatusImplemented, Note: "POST /v1/producer/record-batches (producer-batch.v1): up to 256 records and 8 MiB, small bodies (<= 64 KiB) inline, larger ones staged by PUT with bounded concurrency; one durable receipt or rejection per record, applied in order under per-record savepoints of one group-committed catalog transaction. Gateways batch when the platform advertises the format and keep each transaction's records in order; a lost response is resent and deduplicated."},
	{ID: "evidence.metadata_history", Area: "evidence", Status: StatusImplemented, Note: "POST /v1/evidence/history/query: exact retained deletion and settled-absent membership, paginated and restore-fenced. Optional metadata horizons compact completed outcomes and fully expired replay-fenced tombstones. Protected references and unfinished work remain. Zero horizons retain history; no production preset or capacity qualification is implied."},
	{ID: "evidence.replay_settlement", Area: "evidence", Status: StatusImplemented, Note: "POST /v1/producer/settlements and /v1/sensor-producer/settlements (producer-settlement.v1): a producer settles an epoch's terminal prefix, each sequence committed or declared absent. The platform verifies every sequence, binds the floor to its restore incarnation and answers retries idempotently. A later record at or below the floor with no row is refused as replay_below_floor, never committed. Epochs never settled keep their semantics."},
	{ID: "evidence.catalog_postgresql", Area: "evidence", Status: StatusImplemented, Note: "catalog.backend postgresql (PostgreSQL 17): SERIALIZABLE writes retried whole, schema-owner migrations with checksums, DML-only runtime role, owner lease and generation fence, verified TLS outside local profiles. Blob files stay on the platform host. One active platform; no high-availability claim."},
	{ID: "evidence.durable_work", Area: "evidence", Status: StatusImplemented, Note: "Catalog outbox work items with fenced worker leases (takeover generation and process generation); the detector is a fenced single owner. Archive, custody and retention workers use them as they land."},
	{ID: "evidence.archive_segments", Area: "evidence", Status: StatusImplemented, Note: "DSA1 segments (docs/archive-format.md): whole records of one installation, target and class under a fresh 256-bit payload key per segment, wrapped by the key provider with the binding as authenticated context; AES-256-GCM STREAM entries and an encrypted index give bounded single-entry retrieval; corruption, truncation, swaps and binding changes fail verification. Local key ring with rotation; bounded unwrapped-key cache."},
	{ID: "evidence.archive_local", Area: "evidence", Status: StatusImplemented, Note: "archive.adapter local: a versioned archive directory bound to the installation (never adopted), with the same object-store contract as S3 (conditional create, exact versions, multipart, role separation). Records are queued at commit, sealed into DSA1 segments, uploaded conditionally, verified (exact version size and checksum, index decrypts, manifest read back) and only then marked remote_committed; every crash window reconciles. A local directory is not off-host durability."},
	{ID: "evidence.archive_s3", Area: "evidence", Status: StatusUnqualified, Note: "archive.adapter s3 through the AWS SDK for Go v2: If-None-Match creates with SHA-256 checksums, exact version IDs, multipart with per-part checksums and recorded upload IDs, adoption only of an identical object, writer/reader/deleter credentials, bucket preflight (versioning, lifecycle, Object Lock). Exercised against the test-only S3/KMS protocol fixture only; Amazon S3 itself needs provider qualification in an authorized AWS environment (SC-17)."},
	{ID: "evidence.key_provider_aws_kms", Area: "evidence", Status: StatusUnqualified, Note: "AWS KMS envelope provider (GenerateDataKey AES_256 / Decrypt with the unit binding as encryption context, DescribeKey preflight; denial, disabled keys and outages are key_unavailable with no fallback). Exercised through the AWS SDK against the test-only S3/KMS protocol fixture only; AWS KMS itself needs provider qualification in an authorized AWS environment (SC-17)."},
	{ID: "evidence.custody_status", Area: "evidence", Status: StatusImplemented, Note: "GET /v1/evidence/{id}/custody: capture, local durability, archive assurance, availability and appended history; GET /v1/custody lists overdue and confirmed_lost records. Overdue is never a loss; loss needs reconciled evidence; recovery appends history. Raw reads serve the same verified bytes locally or, after optional eviction, from the exact archived version, with distinct missing, expired, integrity, key and archive errors, all audited with their source."},
	{ID: "actions.custody_conditions", Area: "actions", Status: StatusImplemented, Note: "Grant constraints max_archive_pending_seconds, allow_archive_overdue and require_complete_capture beside min_evidence_durability; confirmed_lost never qualifies. Active controls are revalidated on custody changes and pending-age deadlines; withdrawals emit action.reassessment_requested and recovery reinstates nothing."},
	{ID: "evidence.retention", Area: "evidence", Status: StatusImplemented, Note: "Off until a custodian applies a planned, scope-bound policy per target. Raw, archive-version and derived expiry run as durable intents behind holds, preservation claims and pending archive state; late holds answer too_late; locked or denied versions stay blocked; only catalog-recorded data is deleted. Expired reads answer 410 evidence_expired; tombstones remain."},
	{ID: "evidence.preservation", Area: "evidence", Status: StatusImplemented, Note: "Jobs snapshot evidence, an incident revision or an action's citations, claim them against retention, copy verified bytes into class preserved under fresh payload keys wrapped by a separate preservation key, prove the copy and only then release the claims; missing or corrupt sources make the job incomplete. Reads fall back to preserved copies after routine expiry."},
	{ID: "deployment.catalog_migration", Area: "deployment", Status: StatusImplemented, Note: "sentry-platform migrate-plan/migrate-apply: a stopped bbolt catalog and its blobs are copied into a separate, empty PostgreSQL destination under a plan bound to the source inventory; indexes are validated and records authenticated; drift or corruption aborts with the destination emptied and the source unchanged (docs/recovery.md)."},
	// E05 Kubernetes sensors (docs/e05-sensor-contract.md). Qualified on
	// nested kind with a shared kernel; separate-kernel nodes, other CNIs
	// and EKS are qualified separately (KS-16, KS-18).
	{ID: "evidence.kubernetes_node_sensors", Area: "evidence", Status: StatusImplemented, Note: "sentry-sensor per node: process exec/exit, file access and TCP socket lifecycle (pinned Tetragon v1.7.1, observation-only policies), CRI logs and pod inventory; encrypted spool; per-node, per-plane coverage with stated losses; node credentials only by enrollment with the pod's projected service-account token (Kubernetes 1.30+). Exercised on nested kind (shared kernel); separate-kernel nodes, other CNIs and EKS are not yet qualified."},
	{ID: "evidence.kubernetes_api_audit", Area: "evidence", Status: StatusImplemented, Note: "Cluster-scoped audit agent over the API server audit log (audit.k8s.io/v1): one record per stage, transport repeats dropped, missing stages and parser loss stated as gaps, API-server time kept as such. Exercised on kind (Kubernetes 1.36)."},
	{ID: "evidence.eks_audit_cloudwatch", Area: "evidence", Status: StatusUnqualified, Note: "EKS audit read from the cluster's CloudWatch Logs group (FilterLogEvents, SigV4, IRSA or Pod Identity, read-only role). Delivery is best-effort and delayed by minutes; the provider reports no loss (loss_uncertain). Event, provider-availability and receipt times are kept apart; 10 min overlap; at most 1 request/s by default from a shared account quota. Test-only fixture so far; AWS needs KS-18."},
	{ID: "deployment.backup_restore", Area: "deployment", Status: StatusImplemented, Note: "Online backup (consistent snapshot, referenced blobs, manifest naming archive and key responsibilities) and restore into new state with fences: restore generation and cursor restore points, set revision jump, executor re-registration, retired verifications, fenced emergency restorations, recovery_required (docs/recovery.md)."},
}

// BodyCapability publishes the body clause language and its bounds.
// MaxPatternCost bounds compiled pattern instructions times
// max_inspect_bytes; a target's body_inspection and a grant's
// max_body_inspect_bytes bound max_inspect_bytes further.
type BodyCapability struct {
	Representations        []string `json:"representations" schema:"maxItems=4"`
	Matcher                string   `json:"matcher" schema:"maxLength=64"`
	InspectionModes        []string `json:"inspection_modes" schema:"maxItems=4"`
	MaxLiterals            int      `json:"max_literals"`
	MinLiteralBytes        int      `json:"min_literal_bytes"`
	MaxLiteralBytes        int      `json:"max_literal_bytes"`
	MaxPatternBytes        int      `json:"max_pattern_bytes"`
	MaxPatternInstructions int      `json:"max_pattern_instructions"`
	MaxPatternRepeat       int      `json:"max_pattern_repeat"`
	MaxPatternCost         int64    `json:"max_pattern_cost"`
	MaxInspectBytes        int64    `json:"max_inspect_bytes"`
	LiteralHandleKinds     []string `json:"literal_handle_kinds" schema:"maxItems=4"`
}

// ImplementedActions describes action types the platform executes.
func ImplementedActions() []ActionCapability {
	common := ActionCapability{
		Modes:             []string{ModeSimulate, ModeEnforce},
		PredicateLanguage: PolicyLanguageVersion,
		MatchFields:       []string{"method", "route_id", "path_handle", "path", "header", "query"},
		Operators:         []string{"present", "equals", "contains", "regex"},
		MaxMethods:        MaxMethods,
		MaxHeaderConds:    MaxFieldConds,
		MaxQueryConds:     MaxFieldConds,
		MaxLiteralLength:  MaxLiteralLength,
		MinDuration:       MinDurationSecond,
		MaxDuration:       86400,
	}
	common.PredicateLanguages = []string{PolicyLanguageVersion, PolicyLanguageV2, PolicyLanguageV3}
	common.ClauseRequires = map[string]string{}
	if CapabilityStatus("actions.source_predicate") == StatusImplemented {
		common.MatchFields = append(common.MatchFields, "source")
		common.ClauseRequires["source"] = CapSourcePredicate
		common.MaxSourcePrefixes = MaxSourceCIDRs
	}
	if CapabilityStatus("actions.body_content_patch") == StatusImplemented {
		common.MatchFields = append(common.MatchFields, "body")
		common.ClauseRequires["body"] = CapBodyPredicate
		common.Body = &BodyCapability{Representations: []string{RepresentationPayloadBytes}, Matcher: BodyMatcherVersionV2, InspectionModes: []string{InspectModePreForward},
			MaxLiterals: MaxBodyLiterals, MinLiteralBytes: MinBodyLiteralBytes, MaxLiteralBytes: MaxBodyLiteralBytes, MaxPatternBytes: MaxBodyPatternBytes,
			MaxPatternInstructions: MaxBodyPatternInsts, MaxPatternRepeat: MaxBodyPatternRepeat, MaxPatternCost: MaxBodyPatternCost, MaxInspectBytes: CeilingMaxInspectBytes,
			LiteralHandleKinds: []string{BodyFragmentHandleKind, BodyFormValueHandleKind}}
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

// CapabilityStatus returns the status of a capability in this build's table
// (unavailable for an unknown ID).
func CapabilityStatus(id string) string {
	for _, c := range LocalFoundationCapabilities {
		if c.ID == id {
			return c.Status
		}
	}
	return StatusUnavailable
}

// RequireCapability fails with capability_unavailable unless the capability
// is implemented in this build. Code paths for capabilities that are not yet
// implemented call it, so the capability table and the behavior cannot
// disagree: a request for an unimplemented feature fails explicitly instead
// of being accepted and silently ignored.
func RequireCapability(id string) error {
	if CapabilityStatus(id) == StatusImplemented {
		return nil
	}
	return Errorf(ErrCapabilityUnavailable, "%s is not implemented in this build", id).WithDetail("capability", id)
}
