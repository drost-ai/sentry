# API v1 reference (generated)

Generated from `internal/contract`; do not edit by hand. Semantics are described in [api.md](api.md); the machine-readable contract is [`api/openapi.json`](../api/openapi.json).

## Routes

| Method | Path | Roles | Success | Summary |
| --- | --- | --- | --- | --- |
| GET | `/v1/capabilities` | admin, producer, executor, reader, defender, custodian, sensor | 200 | Discover implemented capabilities, limits and the caller's grants |
| GET | `/v1/health` | admin, producer, executor, reader, defender, custodian, sensor | 200 | Component health and coverage as observed by the platform |
| GET | `/v1/metrics` | admin, producer, executor, reader, defender, custodian, sensor | 200 | The caller's health view as Prometheus text metrics (component labels only, bounded by configuration) |
| GET | `/v1/whoami` | admin, producer, executor, reader, defender, custodian, sensor | 200 | The authenticated principal and its active grants |
| POST | `/v1/observations/query` | reader, defender | 200 | Bounded projected observation query (independent of incidents) |
| GET | `/v1/observations/{evidence_id}` | reader, defender | 200 | One projected observation |
| POST | `/v1/evidence/{evidence_id}/access` | reader, defender | 200 | Audited full raw evidence envelope from local custody or the exact archived version (requires evidence.raw_read; enhanced TLS records require include_tls_channel_binding) |
| GET | `/v1/evidence/{evidence_id}/body/{part}` | reader, defender | 200 | Audited verified body stream from local custody or the exact archived version (requires evidence.raw_read) |
| GET | `/v1/evidence/{evidence_id}/custody` | reader, defender | 200 | A record's four custody facts (capture, local durability, archive assurance, availability) and its custody history; producer and sensor records alike |
| GET | `/v1/custody` | reader, defender | 200 | Records of a target in an exceptional custody state (overdue or confirmed_lost), to reconcile missed custody.changed events |
| GET | `/v1/transactions/{request_id}` | reader, defender | 200 | Projected manifest of a transaction: state, committed segments and gaps (open transactions included) |
| GET | `/v1/transactions/{request_id}/body/{part}` | reader, defender | 200 | Audited verified bytes of a transaction part, readable while the transaction is open (requires evidence.raw_read) |
| POST | `/v1/request-features/query` | reader, defender | 200 | Projected request match features with opaque handles |
| GET | `/v1/events` | reader, defender | 200 | Resumable durable event journal (long-poll with wait) |
| GET | `/v1/incidents` | reader, defender | 200 | Current incident pointers for a target |
| GET | `/v1/incidents/{incident_id}` | reader, defender | 200 | Current revision of an incident |
| GET | `/v1/incidents/{incident_id}/revisions/{revision}` | reader, defender | 200 | Exact immutable incident revision |
| POST | `/v1/incidents/{incident_id}/close` | custodian, defender | 200 | Close an incident: end its claims on cited evidence and its source association; later activity opens a new incident |
| GET | `/v1/incidents/{incident_id}/lifecycle` | reader, defender, custodian | 200 | Whether an incident is closed and what protects its cited evidence now |
| POST | `/v1/assessments` | defender | 201 | Submit an attributed assessment citing platform evidence |
| GET | `/v1/assessments/{assessment_id}` | reader, defender | 200 | One recorded assessment |
| POST | `/v1/investigations` | defender | 201 | Record how an agent investigated an incident revision (requires assessment.submit); the record is the agent's own account and authorises nothing |
| GET | `/v1/incidents/{incident_id}/investigations` | reader, defender | 200 | Investigation records of an incident, oldest first, without their steps |
| GET | `/v1/investigations/{investigation_id}` | reader, defender | 200 | One investigation record without its steps |
| POST | `/v1/investigations/{investigation_id}/access` | reader, defender | 200 | Audited read of an investigation record with its steps, which quote evidence (requires evidence.raw_read) |
| GET | `/v1/grants` | reader, defender | 200 | The caller's own grants |
| POST | `/v1/work/claims` | reader, defender | 501 (unavailable) | Leased work claims (unavailable in this build) |
| POST | `/v1/retention/plans` | custodian | 200 | Dry-run plan of a target's retention policy: impact, scope and bucket checks (nothing is deleted) |
| GET | `/v1/retention/scope` | custodian | 200 | This installation's retention scope (installation, catalog and archive bucket/prefix) for a target the custodian administers: what a policy names to delete only its own data |
| GET | `/v1/retention/plans/{plan_id}` | custodian | 200 | A stored retention plan |
| PUT | `/v1/retention/policies/{target}` | custodian | 200 | Apply a current applicable plan as the target's next retention policy revision |
| GET | `/v1/retention/policies/{target}` | custodian | 200 | The target's retention policy and its deletion intents by state |
| POST | `/v1/holds` | custodian, defender | 200 | Protect evidence from retention: each record is held, or too_late with the deletion already started |
| GET | `/v1/holds/{hold_id}` | custodian, defender | 200 | A hold and its per-record outcome |
| POST | `/v1/preservation/jobs` | custodian, defender | 200 | Preserve exact evidence (ids, an incident revision or an action's citations) under independent preservation keys |
| GET | `/v1/preservation/jobs/{job_id}` | custodian, defender | 200 | A preservation job and its per-record outcome |
| POST | `/v1/holds/{hold_id}/release` | custodian, defender | 200 | End a hold |
| POST | `/v1/evidence/history/query` | reader, defender, custodian | 200 | Exact retained deletion and settlement membership for one source identity; paginated and restore-fenced |
| POST | `/v1/actions/preview` | defender | 200 | Platform-computed impact preview; no side effects |
| POST | `/v1/actions` | defender | 201 | Request a typed action under a standing grant |
| GET | `/v1/actions` | reader, defender | 200 | Actions on a target in scope |
| GET | `/v1/actions/{action_id}` | reader, defender | 200 | Action record: request claim, authorization, applied and verified states |
| GET | `/v1/actions/{action_id}/events` | reader, defender | 200 | Append-only ledger of an action |
| POST | `/v1/actions/{action_id}/revoke` | defender | 200 | Release an owned control (or another owner's with action.release_others) |
| POST | `/v1/actions/{action_id}/verify` | defender | 200 | Run a fresh independent verification probe for an applied action |
| POST | `/v1/detection-rules` | defender | 201 | Install a grant-authorized target-scoped custom detection rule |
| GET | `/v1/detection-rules` | reader, defender | 200 | Custom detection rules on a target in scope |
| POST | `/v1/detection-rules/{rule_id}/revoke` | defender | 200 | Revoke an owned custom detection rule (or another owner's with action.release_others) |
| POST | `/v1/targets/{target}/route-shapes` | executor, producer | 200 | Report bounded sanitized in-memory route metadata shapes observed by a gateway |
| GET | `/v1/targets/{target}/route-shapes` | reader, defender | 200 | Latest sanitized in-memory route metadata shapes for a target in scope |
| POST | `/v1/producer/epochs` | producer | 200 | Register a new producer epoch |
| GET | `/v1/producer/state` | producer | 200 | Committed sequences per epoch for outbox reconciliation |
| PUT | `/v1/producer/blobs/{epoch}/{sequence}/{part}` | producer | 200 | Stream one body blob; verified against Sentry-Content-SHA256 before staging |
| POST | `/v1/producer/records` | producer | 200 | Atomically commit a sealed record (idempotent per identity) |
| POST | `/v1/producer/settlements` | producer | 200 | Settle an epoch's terminal prefix: every sequence up to settled_through committed or declared absent, verified against the platform's commits (E03 #1257) |
| POST | `/v1/producer/record-batches` | producer | 200 | Commit up to 256 records with a durable receipt or a reason per record (E03) |
| POST | `/v1/sensor-producer/epochs` | sensor | 200 | Register a new sensor producer epoch |
| GET | `/v1/sensor-producer/state` | sensor | 200 | Committed sensor sequences per epoch for outbox reconciliation |
| POST | `/v1/sensor-producer/settlements` | sensor | 200 | Settle a sensor epoch's terminal prefix (E03 #1257) |
| POST | `/v1/sensor-producer/record-batches` | sensor | 200 | Commit up to 500 sealed sensor records with a durable receipt or a reason per record |
| GET | `/v1/sensor-producer/source` | sensor | 200 | The calling sensor's registered source (target, cluster, node and kinds) |
| POST | `/v1/sensor/observations/query` | reader, defender | 200 | Bounded projected sensor observation query (process, file, flow, log, audit, inventory, gaps, heartbeats) |
| GET | `/v1/sensor/observations/{evidence_id}` | reader, defender | 200 | One projected sensor observation |
| POST | `/v1/sensor/evidence/{evidence_id}/access` | reader, defender | 200 | Audited raw sensor record (source bytes included) from local custody or the archived version (requires evidence.raw_read) |
| GET | `/v1/sensor/coverage` | reader, defender | 200 | Per-node, per-plane sensor coverage of a target with recent history |
| POST | `/v1/admin/sensor-sources` | admin | 200 | Register a sensor source: the target, cluster incarnation, node and record kinds a sensor producer may submit |
| PUT | `/v1/admin/sensor-enrollments/{binding}` | admin | 200 | Register how one installation's node agents enroll: the cluster, its service-account issuer and public keys, and the agents' service account |
| GET | `/v1/admin/sensor-enrollments` | admin | 200 | Registered enrollment bindings |
| DELETE | `/v1/admin/sensor-enrollments/{binding}` | admin | 204 | Remove an enrollment binding: its node agents can no longer enroll (credentials already issued stay until their sources are retired or rotated) |
| POST | `/v1/sensor-enrollment` | (service account token) | 200 | A node agent exchanges its pod's projected service-account token (audience drost-sentry, bound to the pod and naming its node) for the credentials of its own node's sources; each enrollment rotates them |
| POST | `/v1/admin/sensor-sources/retire` | admin | 200 | Retire a sensor source: its records stay, new ones are refused, and coverage no longer lists it |
| GET | `/v1/admin/sensor-sources` | admin | 200 | Registered sensor sources of a target |
| GET | `/v1/executor/policy-set` | executor | 200 | Desired policy set for the executor's target (long-poll) |
| POST | `/v1/executor/acks` | executor | 204 | Report the installed policy set and per-policy results |
| POST | `/v1/admin/principals` | admin | 201 | Create a machine principal and issue its token once |
| GET | `/v1/admin/principals` | admin | 200 | List principals (no token material) |
| POST | `/v1/admin/principals/{principal_id}/rotate` | admin | 200 | Issue a new token and invalidate the previous one |
| POST | `/v1/admin/principals/{principal_id}/revoke` | admin | 200 | Revoke a principal |
| POST | `/v1/admin/grants` | admin | 201 | Create a standing delegated grant |
| GET | `/v1/admin/grants` | admin | 200 | List all grant revisions |
| POST | `/v1/admin/grants/{grant_id}/revisions` | admin | 201 | Replace a grant with a new revision |
| POST | `/v1/admin/grants/{grant_id}/revoke` | admin | 200 | Revoke a grant; active controls under it are released |
| PUT | `/v1/admin/targets/{target}` | admin | 200 | Set routes, protected targets, limits and labeled samples |
| GET | `/v1/admin/targets/{target}` | admin | 200 | Current target configuration |
| POST | `/v1/admin/targets/{target}/emergency-restorations` | admin | 201 | Authorize a pre-staged traffic path around failed gateways; records the coverage loss and returns its activation (idempotent by idempotency_key) |
| GET | `/v1/admin/targets/{target}/emergency-restorations` | admin | 200 | A target's emergency restorations, newest first |
| POST | `/v1/admin/targets/{target}/emergency-restorations/{restoration_id}/end` | admin | 200 | End an emergency restoration: returns the retirement for the path executor (the same retirement if it already ended); coverage is closure_pending until the path confirms closure |
| POST | `/v1/admin/targets/{target}/emergency-restorations/{restoration_id}/reissue` | admin | 200 | Return a restoration's current token again (activation while active, retirement once ended), audited; for an operator whose earlier response or token file was lost |
| POST | `/v1/admin/targets/{target}/emergency-restorations/{restoration_id}/closure` | admin | 200 | Record the path executor's closure receipt for a restoration; only a verified receipt restores coverage |
| POST | `/v1/admin/targets/{target}/frontdoor-audit` | admin | 200 | Reconcile the independent front door's signed audit log (E04): entries are verified against the receipt key in the platform configuration, operator restorations are recorded as lost coverage and restored only by a verified closure receipt; repeated lines are skipped |
| GET | `/v1/admin/targets/{target}/frontdoor-audit` | admin | 200 | Where the platform's reconciliation of a front door audit log stands (the most recently imported log, or log_id), with the target's operator restorations not yet restored |
| GET | `/v1/admin/targets/{target}/operator-restorations` | admin | 200 | A target's operator restorations learned from the front door audit log, newest first |
| GET | `/v1/admin/targets/{target}/gateways` | admin | 200 | The executors a target's rollout must reach, with their generation |
| PUT | `/v1/admin/targets/{target}/gateways` | admin | 200 | Replace a target's gateway membership (names the current generation) |
| GET | `/v1/admin/audit` | admin | 200 | Audited privileged operations and denials |
| POST | `/v1/admin/backups` | admin | 200 | Online backup: a consistent catalog snapshot, the blob files it references and a manifest naming archive and key responsibilities (written under the platform state directory) |
| POST | `/v1/admin/recovery/stop-new-actions` | admin | 200 | Stop authorizing new actions on a target |
| POST | `/v1/admin/recovery/resume-actions` | admin | 200 | Resume authorizing new actions on a target |
| POST | `/v1/admin/recovery/revoke-controls` | admin | 200 | Revoke every active Sentry-owned control on a target |
| POST | `/v1/admin/recovery/restore-policy-set` | admin | 200 | Restore the policies active at a prior set revision (never past their original expiry) |

## Error codes

Every error response is `{"error": {"code", "message", "request_id", "violations"?, "details"?}}`.

| Code | HTTP status |
| --- | --- |
| `action_rate_exceeded` | 429 |
| `action_state_conflict` | 409 |
| `actions_suspended` | 403 |
| `archive_unavailable` | 503 |
| `capability_not_granted` | 403 |
| `capability_unavailable` | 501 |
| `citation_invalid` | 400 |
| `concurrent_action_budget_exceeded` | 429 |
| `conflict` | 409 |
| `cursor_expired` | 410 |
| `cursor_invalid` | 400 |
| `duration_exceeded` | 403 |
| `evidence_durability_insufficient` | 403 |
| `evidence_expired` | 410 |
| `evidence_incomplete` | 403 |
| `evidence_integrity_failed` | 500 |
| `evidence_missing` | 410 |
| `evidence_not_final` | 403 |
| `evidence_stale` | 403 |
| `forbidden_role` | 403 |
| `grant_expired` | 403 |
| `grant_mismatch` | 403 |
| `grant_revoked` | 403 |
| `grant_scope_violation` | 403 |
| `idempotency_conflict` | 409 |
| `identity_conflict` | 409 |
| `impact_baseline_insufficient` | 403 |
| `impact_limit_exceeded` | 403 |
| `internal_error` | 500 |
| `invalid_request` | 400 |
| `key_unavailable` | 503 |
| `method_not_allowed` | 405 |
| `mode_not_granted` | 403 |
| `no_grant` | 403 |
| `not_found` | 404 |
| `ownership_conflict` | 403 |
| `payload_too_large` | 413 |
| `policy_invalid` | 400 |
| `predicate_unsupported` | 422 |
| `preview_invalid` | 409 |
| `protected_target` | 403 |
| `query_too_large` | 413 |
| `range_not_committed` | 416 |
| `raw_read_not_granted` | 403 |
| `schema_violation` | 400 |
| `sensor_evidence` | 409 |
| `sensor_scope_violation` | 403 |
| `service_unavailable` | 503 |
| `stale_revision` | 409 |
| `target_out_of_scope` | 403 |
| `unauthenticated` | 401 |
| `unsupported_media_type` | 415 |

## Capabilities reported by `GET /v1/capabilities`

| ID | Area | Status | Note |
| --- | --- | --- | --- |
| `evidence.semantic_http` | evidence | implemented | Semantic HTTP/1.1 request/response/trailer/upgrade capture through the local gateway; header order/casing and transfer framing are not reproduced. |
| `evidence.encryption_at_rest` | evidence | implemented | AES-256-GCM streaming segments with per-blob data keys wrapped by an external local key file (spool and platform keys are separate). |
| `evidence.local_durable` | evidence | implemented | Records are local_durable after fsync of blob files and the catalog commit on the single platform host; no survival of host or disk loss is claimed. |
| `evidence.remote_archive` | evidence | unavailable | No qualified off-host archive: evidence.archive_local (E03) is not off-host and evidence.archive_s3 is unqualified until provider qualification (SC-17). Without a configured archive, archive state is local_only; with one, remote_committed is reported only after the commitment proof. |
| `evidence.incremental_stream_segments` | evidence | implemented | gateway-config v2: transactions open after 250 ms (or larger than one segment) publish an open-stage record, then immutable sealed segments (64 KiB or 500 ms), then a final record whose manifest the platform checks against the committed segments and its own running digest; a gateway restart closes them as abandoned. Readable through the transaction API while open; archive stays local_only. |
| `evidence.protocol_stream` | evidence | unavailable | Decrypted protocol-stream (pre-parser) capture is not implemented. |
| `evidence.transport_capture` | evidence | unavailable | Packet capture is not implemented; handshake outcomes are recorded as connection metadata only (evidence.connection_records). |
| `evidence.kernel_process_flow_audit` | evidence | unavailable | E01 scope, kept for E01 conformance: the E01 platform has no kernel, process, flow, log or Kubernetes audit sensors. Kubernetes sensors are evidence.kubernetes_node_sensors, evidence.kubernetes_api_audit and evidence.eks_audit_cloudwatch (E05). |
| `capture.http1_direct_edge` | capture | implemented | HTTP/1.1 direct-edge profile: actual socket peer is the client identity; forwarded headers are recorded as untrusted claims. |
| `capture.tls_local_test` | capture | implemented | gateway-config v1 TLS listener (HTTP/1.1 only, as in E01); see capture.tls_direct_edge for v2 listeners. |
| `capture.http_upgrade` | capture | implemented | HTTP/1.1 Upgrade (101) connections are relayed and both byte directions recorded until close; tested with a synthetic echo protocol. WebSocket frames would be relayed and recorded opaquely, not parsed. |
| `capture.pre_parser_failures` | capture | implemented | Failed TLS handshakes, refused PROXY senders and invalid headers, and connections where no request reached a handler are recorded as connection metadata (evidence.connection_records); the rejected bytes themselves are not captured (evidence.protocol_stream is unavailable). |
| `capture.http2` | capture | implemented | Semantic HTTP/2 over TLS (ALPN h2) through the standard library on gateway-config v2 listeners: per-stream requests, bodies, trailers and policy decisions; logical stream sequence, not the wire stream ID; frames and HPACK representation are not recorded. |
| `capture.http3` | capture | unavailable | HTTP/3/QUIC is not offered: no UDP listener, no Alt-Svc from the gateway, and an upstream Alt-Svc is removed by default (upstream_alt_svc: strip) and the removal recorded. |
| `capture.trusted_proxy` | capture | implemented | Superseded by capture.proxy_protocol_v2 and capture.trusted_l7_header; untrusted forwarding headers remain claims. |
| `detection.generic_http_rules` | detection | implemented | Deterministic generic HTTP rules with stable incident revisions and durable escalation events. |
| `detection.custom_rules` | detection | implemented | Grant-authorized target-scoped custom detection rules evaluated in memory at the gateway and escalated as finding-linked platform incidents. |
| `capture.hit_only` | capture | implemented | Shield / hit-only capture mode: benign requests matching no policy, custom detector or built-in attack detector forward in memory with zero spool or database writes; matched requests capture in full. |
| `api.events_cursor` | api | implemented | Durable journal with independent resumable cursors and long-poll; at-least-once delivery with stable event IDs. |
| `api.request_features` | api | implemented | Projected metadata features with approved route IDs and opaque target-scoped value handles. |
| `api.raw_evidence` | api | implemented | Raw envelope and body retrieval require evidence.raw_read and are audited. |
| `api.work_claims` | api | unavailable | Leased work claims are not implemented; clients consume the event journal. |
| `api.mcp` | api | unavailable | The platform serves no MCP endpoint (no remote MCP); agents use the client-side stdio bridge, api.mcp_stdio_bridge. |
| `api.mcp_stdio_bridge` | api | implemented | E04: sentry-mcp, run by the agent's MCP client, maps the public API onto MCP tools for one configured reader or defender principal, advertising only what its grants allow; no administration, retention, shell or fetch tools (docs/agents-and-mcp.md). |
| `api.metrics` | api | implemented | GET /v1/metrics (E04): the caller's health view as Prometheus text; any authenticated principal (use a reader without grants for monitoring); the only label is the component name, bounded by configuration. |
| `identity.machine_tokens` | identity | implemented | Random 256-bit bearer tokens per principal, stored as SHA-256 digests; rotation and revocation persist across restart. |
| `identity.oidc` | identity | unavailable | No browser/OIDC login in E01. |
| `actions.gateway_request_deny` | actions | implemented | Expiring metadata-level deny (method, approved exact/prefix route or path handle, header/query presence/equality). |
| `actions.gateway_policy_exemption` | actions | implemented | Owned exception to one specific Sentry deny policy; never bypasses downstream controls. |
| `actions.impact_preview` | actions | implemented | Platform-computed impact over recent observations and operator-labeled samples with insufficient/stale states. |
| `actions.http_probe_verification` | actions | implemented | Independent signed HTTP probes through the gateway listener verify applied policies; probes are never forwarded upstream. |
| `actions.body_content_patch` | actions | implemented | Request-predicate v2 body clause (payload_bytes.v1): literals and one bounded RE2 pattern over the first max_inspect_bytes (matcher v1), and conditions on named fields of multipart, JSON and form bodies (matcher v2). Decided pre_forward on a prefix held in memory; nothing reaches upstream before a decision made there (see actions.body_part_stream_decision for longer multipart bodies). Indeterminate input is denied unless the target allows pass. Needs action.predicate.body and the target's body_inspection. |
| `actions.workload_containment` | actions | unavailable | Workload/network containment is not implemented (E06). |
| `actions.interim_hold` | actions | unavailable | No automatic interim hold is created while escalations are pending. |
| `deployment.native_local` | deployment | implemented | drostctl local profile lifecycle for native processes on loopback high ports. |
| `deployment.compose_dev` | deployment | implemented | Linux Compose development packaging (scratch runtime image, per-service secret mounts, loopback-published ports); executed with Docker 20.10.14 / compose v2.5.0 on the development host; not a release or production qualification. |
| `deployment.kubernetes` | deployment | unavailable | No Kubernetes or cloud deployment in E01. |
| `agents.ai_reasoning` | agents | unavailable | Sentry contains no model, prompt or reasoning code; agents are external principals. |
| `agents.investigation_records` | agents | implemented | An agent records how it investigated an incident (needs assessment.submit). The steps are sealed at rest; reading them requires evidence.raw_read and is audited. The platform verifies nothing in them. |
| `capture.tls_direct_edge` | capture | implemented | Direct TLS edge: operator-supplied certificate reloaded on change (a broken replacement is refused), client certificates none/request/require with a CA file (fingerprint recorded), TLS 1.2+ (or 1.3 only), verified upstream TLS and mTLS (verification cannot be disabled). No ACME or certificate management. |
| `capture.proxy_protocol_v2` | capture | implemented | Restricted PROXY protocol v2 listener: only allow-listed senders, bounded header size and time, actual peer kept, asserted source resolves the client; LOCAL/UNSPEC/UNIX are unresolved. Exercised with a local sender fixture (simulation); no provider NLB is qualified. |
| `capture.tls_channel_binding` | capture | implemented | Optional TLS 1.3 channel commitments on resolved PROXY v2 HTTP evidence. Returned only to an audited raw reader that requests the field. |
| `capture.trusted_l7_header` | capture | implemented | One trusted L7 proxy, authenticated by an origin token as well as its address; only its authenticated requests are admitted (any other request on the listener is refused by Sentry and never forwarded); the rightmost element of a single X-Forwarded-For line resolves the client; missing, invalid or contradictory assertions are unresolved. Exercised with a local L7 proxy fixture (simulation); no ALB/CDN is qualified. |
| `capture.h2c` | capture | unavailable | Cleartext HTTP/2 is not offered by any listener; an h2c upgrade offer is removed before forwarding (recorded as a request modification) so an upstream cannot switch a relayed connection to unobserved HTTP/2. |
| `capture.websocket_over_http2` | capture | unavailable | RFC 8441 extended CONNECT is not advertised; WebSocket upgrades use HTTP/1.1. |
| `capture.ipv6` | capture | unqualified | Parsers normalize IPv6 and IPv4-mapped addresses; no IPv6 end-to-end qualification. |
| `capture.upstream_attempts` | capture | implemented | Sentry request IDs (client IDs kept as claims; Sentry-Request-Id and Sentry-Attempt overwritten downstream) and every observed upstream attempt: dial, reuse, write, response; retries only after a dial failure with no request byte written; standard-transport retries on reused connections recorded through connection tracing. |
| `capture.endpoint_snapshots` | capture | implemented | Immutable static endpoint snapshots (drost.sentry.endpoint-snapshot.v1) reloaded on change with increasing revisions; each attempt records endpoint, revision, asserted metadata and staleness. A snapshot is routing intent, not proof of pod processing; no Kubernetes discovery. |
| `capture.ingress_receipts` | capture | implemented | HMAC-authenticated retained-ingress attempt receipts bound to target, request ID and attempt; forged, cross-target, stale, repeated and missing receipts are recorded as such; the receipt header is removed from the client response. Exercised with a local ingress fixture (simulation). |
| `evidence.connection_records` | evidence | implemented | Metadata records for connections without HTTP transactions: failed TLS handshakes, refused PROXY senders, invalid PROXY headers, and connections where no request reached a handler. No payload bytes; rate-limited (50/s, burst 200) with the excess counted in a capture gap. |
| `detection.qualified_source_grouping` | detection | implemented | Incidents and features group by the qualified client identity (peer:<ip> direct, client:<ip> through a trusted proxy); unresolved sources group per connection (unresolved:<connection_id>), never as one source. |
| `api.transactions` | api | implemented | GET /v1/transactions/{request_id} (manifest: state, segments, gaps) for any grant on the target; verified, audited range reads of committed bytes with evidence.raw_read, including while the transaction is open. |
| `api.body_features` | api | implemented | Request features (feature_version 2) describe the first 64 KiB of the request body as payload_bytes.v1: traits, content encoding (encoded bodies get none), opaque target-scoped handles of substrings that tripped a trait detector, and urlencoded form fields with value handles (form adapter for features only). Body bytes are never disclosed; raw reads keep evidence.raw_read. |
| `actions.source_predicate` | actions | implemented | Request-predicate v2 source clause (IPv4 /16-/32, up to 8) over resolved client identities, bound to the target's trust rule and revision; needs action.predicate.source. Unresolved requests never match; verified with signed probes that assume a source. |
| `actions.body_streaming_termination` | actions | unavailable | General streaming inspection is not implemented: a literal or a pattern is searched for in the inspected prefix only, and a JSON or form body is read whole or not at all. The one case decided beyond the prefix is actions.body_part_stream_decision. |
| `actions.body_part_stream_decision` | actions | implemented | A body clause of conditions on the parts of a multipart body, with no literal or pattern, that the inspected prefix leaves undecided is decided as the gateway forwards the body: a named part is held (up to max_inspect_bytes) until judged, and an enforced deny ends the request before it completes at the upstream. The deciding part is never forwarded; parts before it may have been. Exercised by the repository's gateway tests only. |
| `actions.path_case_insensitive` | actions | implemented | A path given in a request may be compared without regard to the case of ASCII letters (route.path.ascii_case_insensitive), for an application or a proxy that routes /Api and /api alike. Such a policy is request-predicate v3: a gateway that does not know it rejects the policy. The protected scope is carved out of it in every case. |
| `actions.body_content_decoding` | actions | unavailable | No content decoder: a non-identity Content-Encoding is indeterminate for payload_bytes.v1. |
| `actions.multi_gateway_rollout` | actions | implemented | Per-executor rollout under admin-managed gateway membership: applied only when every eligible executor acknowledged, reverted only when every one removed, verified through every member; executor-ack v2 fenced by instance and generation. A local correctness fixture, not control-plane HA. |
| `deployment.edge_profiles` | deployment | implemented | drostctl local-profile v2: direct-tls, proxy-v2 and l7-append (native; proxies are fixture simulations) and direct-tls in Compose with two client containers at declared addresses; plans show TLS, trust, protocol, inspection, recovery and bypass posture and bind certificate digests; verify checks those properties. |
| `deployment.emergency_restoration` | deployment | implemented | Operator-authorized restoration around failed gateways: the platform records the coverage loss and signs a generation-bound activation for a pre-staged path; ending it yields a retirement the path enforces (closing its connections), and only the path's verified closure receipt restores coverage. Start, end and reissue are repeatable after a lost response. The path executor is operator-owned (reference: a local balancer fixture, a simulation). Traffic on the path is not observed or enforced by Sentry. |
| `deployment.operator_restoration` | deployment | implemented | E04: the operator opens a pre-staged TLS restoration path at the independent front door with their own key, also with the platform down; the front door keeps a signed, chained audit outside the platform, which the platform reconciles against the receipt key recorded at installation: coverage lost from activation, restored only by a verified closure receipt, restored traffic counted, never made evidence. |
| `evidence.batch_delivery` | evidence | implemented | POST /v1/producer/record-batches (producer-batch.v1): up to 256 records and 8 MiB, small bodies (<= 64 KiB) inline, larger ones staged by PUT with bounded concurrency; one durable receipt or rejection per record, applied in order under per-record savepoints of one group-committed catalog transaction. Gateways batch when the platform advertises the format and keep each transaction's records in order; a lost response is resent and deduplicated. |
| `evidence.metadata_history` | evidence | implemented | POST /v1/evidence/history/query: exact retained deletion and settled-absent membership, paginated and restore-fenced. Optional metadata horizons compact completed outcomes and fully expired replay-fenced tombstones. Protected references and unfinished work remain. Zero horizons retain history; no production preset or capacity qualification is implied. |
| `evidence.replay_settlement` | evidence | implemented | POST /v1/producer/settlements and /v1/sensor-producer/settlements (producer-settlement.v1): a producer settles an epoch's terminal prefix, each sequence committed or declared absent. The platform verifies every sequence, binds the floor to its restore incarnation and answers retries idempotently. A later record at or below the floor with no row is refused as replay_below_floor, never committed. Epochs never settled keep their semantics. |
| `evidence.catalog_postgresql` | evidence | implemented | catalog.backend postgresql (PostgreSQL 17): SERIALIZABLE writes retried whole, schema-owner migrations with checksums, DML-only runtime role, owner lease and generation fence, verified TLS outside local profiles. Blob files stay on the platform host. One active platform; no high-availability claim. |
| `evidence.durable_work` | evidence | implemented | Catalog outbox work items with fenced worker leases (takeover generation and process generation); the detector is a fenced single owner. Archive, custody and retention workers use them as they land. |
| `evidence.archive_segments` | evidence | implemented | DSA1 segments (docs/archive-format.md): whole records of one installation, target and class under a fresh 256-bit payload key per segment, wrapped by the key provider with the binding as authenticated context; AES-256-GCM STREAM entries and an encrypted index give bounded single-entry retrieval; corruption, truncation, swaps and binding changes fail verification. Local key ring with rotation; bounded unwrapped-key cache. |
| `evidence.archive_local` | evidence | implemented | archive.adapter local: a versioned archive directory bound to the installation (never adopted), with the same object-store contract as S3 (conditional create, exact versions, multipart, role separation). Records are queued at commit, sealed into DSA1 segments, uploaded conditionally, verified (exact version size and checksum, index decrypts, manifest read back) and only then marked remote_committed; every crash window reconciles. A local directory is not off-host durability. |
| `evidence.archive_s3` | evidence | unqualified | archive.adapter s3 through the AWS SDK for Go v2: If-None-Match creates with SHA-256 checksums, exact version IDs, multipart with per-part checksums and recorded upload IDs, adoption only of an identical object, writer/reader/deleter credentials, bucket preflight (versioning, lifecycle, Object Lock). Exercised against the test-only S3/KMS protocol fixture only; Amazon S3 itself needs provider qualification in an authorized AWS environment (SC-17). |
| `evidence.key_provider_aws_kms` | evidence | unqualified | AWS KMS envelope provider (GenerateDataKey AES_256 / Decrypt with the unit binding as encryption context, DescribeKey preflight; denial, disabled keys and outages are key_unavailable with no fallback). Exercised through the AWS SDK against the test-only S3/KMS protocol fixture only; AWS KMS itself needs provider qualification in an authorized AWS environment (SC-17). |
| `evidence.custody_status` | evidence | implemented | GET /v1/evidence/{id}/custody: capture, local durability, archive assurance, availability and appended history; GET /v1/custody lists overdue and confirmed_lost records. Overdue is never a loss; loss needs reconciled evidence; recovery appends history. Raw reads serve the same verified bytes locally or, after optional eviction, from the exact archived version, with distinct missing, expired, integrity, key and archive errors, all audited with their source. |
| `actions.custody_conditions` | actions | implemented | Grant constraints max_archive_pending_seconds, allow_archive_overdue and require_complete_capture beside min_evidence_durability; confirmed_lost never qualifies. Active controls are revalidated on custody changes and pending-age deadlines; withdrawals emit action.reassessment_requested and recovery reinstates nothing. |
| `evidence.retention` | evidence | implemented | Off until a custodian applies a planned, scope-bound policy per target. Raw, archive-version and derived expiry run as durable intents behind holds, preservation claims and pending archive state; late holds answer too_late; locked or denied versions stay blocked; only catalog-recorded data is deleted. Expired reads answer 410 evidence_expired; tombstones remain. |
| `evidence.preservation` | evidence | implemented | Jobs snapshot evidence, an incident revision or an action's citations, claim them against retention, copy verified bytes into class preserved under fresh payload keys wrapped by a separate preservation key, prove the copy and only then release the claims; missing or corrupt sources make the job incomplete. Reads fall back to preserved copies after routine expiry. |
| `deployment.catalog_migration` | deployment | implemented | sentry-platform migrate-plan/migrate-apply: a stopped bbolt catalog and its blobs are copied into a separate, empty PostgreSQL destination under a plan bound to the source inventory; indexes are validated and records authenticated; drift or corruption aborts with the destination emptied and the source unchanged (docs/recovery.md). |
| `evidence.kubernetes_node_sensors` | evidence | implemented | sentry-sensor per node: process exec/exit, file access and TCP socket lifecycle (pinned Tetragon v1.7.1, observation-only policies), CRI logs and pod inventory; encrypted spool; per-node, per-plane coverage with stated losses; node credentials only by enrollment with the pod's projected service-account token (Kubernetes 1.30+). Exercised on nested kind (shared kernel); separate-kernel nodes, other CNIs and EKS are not yet qualified. |
| `evidence.kubernetes_api_audit` | evidence | implemented | Cluster-scoped audit agent over the API server audit log (audit.k8s.io/v1): one record per stage, transport repeats dropped, missing stages and parser loss stated as gaps, API-server time kept as such. Exercised on kind (Kubernetes 1.36). |
| `evidence.eks_audit_cloudwatch` | evidence | unqualified | EKS audit read from the cluster's CloudWatch Logs group (FilterLogEvents, SigV4, IRSA or Pod Identity, read-only role). Delivery is best-effort and delayed by minutes; the provider reports no loss (loss_uncertain). Event, provider-availability and receipt times are kept apart; 10 min overlap; at most 1 request/s by default from a shared account quota. Test-only fixture so far; AWS needs KS-18. |
| `deployment.backup_restore` | deployment | implemented | Online backup (consistent snapshot, referenced blobs, manifest naming archive and key responsibilities) and restore into new state with fences: restore generation and cursor restore points, set revision jump, executor re-registration, retired verifications, fenced emergency restorations, recovery_required (docs/recovery.md). |

## Schema formats

- `drost.sentry.sensor-custody-batch.v1`
- `drost.sentry.producer-record.v1`
- `drost.sentry.producer-record.v2`
- `drost.sentry.observation.v1`
- `drost.sentry.raw-evidence.v1`
- `drost.sentry.event.v1`
- `drost.sentry.incident-revision.v1`
- `drost.sentry.request-features.v1`
- `drost.sentry.assessment.v1`
- `drost.sentry.investigation.v1`
- `drost.sentry.target-config.v1`
- `drost.sentry.action-request.v1`
- `drost.sentry.action.v1`
- `drost.sentry.impact-preview.v1`
- `drost.sentry.gateway-policy.v1`
- `drost.sentry.policy-set.v1`
- `drost.sentry.executor-ack.v1`
- `drost.sentry.verification.v1`
- `drost.sentry.capabilities.v1`
- `drost.sentry.metadata-predicate.v1`
- `drost.sentry.http-canon.v1`
- `drost.sentry.action-request.v2`
- `drost.sentry.target-config.v2`
- `drost.sentry.executor-ack.v2`
- `drost.sentry.gateway-membership.v1`
- `drost.sentry.request-predicate.v2`
- `drost.sentry.request-predicate.v3`
- `drost.sentry.producer-batch.v1`
- `drost.sentry.producer-batch-receipt.v1`
- `drost.sentry.detection-rule-request.v1`
- `drost.sentry.detection-rule.v1`
- `drost.sentry.route-shapes.v1`
