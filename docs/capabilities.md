# Capability matrix — local platform foundation

Status values: `implemented` (built and tested in this repository),
`planned` (scheduled within E01, not yet built), `unavailable` (outside E01;
the platform reports it as unavailable and never fakes success).

This table is updated as each ticket lands. The running platform reports the
same facts at `GET /v1/capabilities` once PF-02/PF-07 land.

| Area | Capability | Status | Ticket / note |
| --- | --- | --- | --- |
| Build | Clean public build, reviewed dependencies, boundary tests | implemented | PF-01 |
| Contracts | Versioned schemas, OpenAPI, examples, canonical identity and canonicalization | implemented | PF-02 (`api/`, `schemas/`, [api.md](api.md)); served by the platform from PF-07 |
| Evidence | Encrypted local-durable evidence, journal, checkpoints, crash recovery | implemented (library) | PF-03 ([evidence-storage](evidence-storage.md)); served through the API from PF-05/PF-07 |
| Evidence | Remote archive commit (S3/GCS) | unavailable | `evidence.remote_archive`: no qualified off-host archive yet. E03 adds the local archive adapter (not off-host) and an S3 adapter that stays unqualified until SC-17; see the E03 table below |
| Identity | Admin/producer/reader/defender/executor principals, tokens, standing grants | implemented | PF-04 ([identity-and-grants](identity-and-grants.md)) |
| Identity | OIDC console login | unavailable | Later |
| Capture | Semantic HTTP/1.1 capture through a real gateway, streams, upgrades, local TLS, capture-failure policies | implemented | PF-05 ([gateway-capture](gateway-capture.md)) |
| Capture | HTTP/2 over TLS, restricted PROXY protocol v2, one trusted L7 proxy | implemented (E02) | See the E02 table below; HTTP/3 and h2c stay unavailable |
| Capture | Decrypted protocol stream / transport capture | unavailable | Not shipped in E02 ([feasibility](customer-evidence.md#early-compose-foundation)) |
| Detection | Generic deterministic HTTP findings, stable incident revisions, durable escalation, safe request features | implemented | PF-06 ([detection](detection.md)) |
| Telemetry | Kernel/process/flow/audit sensors | unavailable | E05 |
| API | Observation/evidence/feature/event queries, raw access (audited), incidents, assessments, independent cursors | implemented | PF-07 ([api](api.md)); Python client in `clients/python` |
| API | MCP transport | unavailable | Out of E01 |
| Actions | Typed expiring metadata deny/exemption, standing-grant authorization, impact preview, protected targets, combined budgets, ledger, recovery | implemented | PF-08 ([actions](actions.md)) |
| Actions | Executor dispatch/ack, local gateway enforcement with skew-safe leases, policy cache, probe verification, release verification, rollback | implemented | PF-09 ([gateway-policies](gateway-policies.md)) |
| Actions | Body-content virtual patches | implemented (E02) | Pre-forward body clauses; see the E02 table below |
| Actions | Workload network containment | unavailable | E06 |
| Deployment | drostctl local lifecycle (validate/plan/apply/start/stop/status/verify/recover), native processes, Linux Compose dev packaging | implemented | PF-10 ([local-deployment](local-deployment.md)); Compose executed on this host |
| Deployment | Kubernetes, cloud infrastructure | unavailable | E06 |
| AI | Model/provider integration, reasoning, autonomous agent | unavailable | Never in this repository; agents are external |

## E02 edge capabilities

E02 extends the foundation with the contracts in
[e02-edge-contract.md](e02-edge-contract.md). Each row below is reported by
`GET /v1/capabilities` with its current status; a request that needs a
capability that is not `implemented` fails with `capability_unavailable`
instead of being accepted and ignored.

| Area | Capability ID | Status | Ticket / note |
| --- | --- | --- | --- |
| Capture | `capture.tls_direct_edge` | implemented | EC-05: direct TLS with supplied certificate, reload, client certificates, verified upstream TLS |
| Capture | `capture.http2` | implemented | EC-05: semantic HTTP/2 over TLS (standard library) |
| Capture | `capture.proxy_protocol_v2` | implemented | EC-03: restricted PROXY v2 listener (local sender fixture; no NLB qualified) |
| Capture | `capture.trusted_l7_header` | implemented | EC-03: one authenticated L7 proxy, single-line `X-Forwarded-For` append; only its authenticated requests are admitted (EC-14) (local fixture; no ALB/CDN qualified) |
| Capture | `capture.upstream_attempts` | implemented | EC-06: request IDs and every upstream attempt |
| Capture | `capture.endpoint_snapshots` | implemented | EC-06: immutable static endpoint snapshots |
| Capture | `capture.ingress_receipts` | implemented | EC-06: authenticated retained-ingress receipts (local fixture) |
| Capture | `capture.h2c`, `capture.http3`, `capture.websocket_over_http2` | unavailable | Not offered; see the contract |
| Capture | `capture.ipv6` | unqualified | Parsing only; no end-to-end qualification |
| Evidence | `evidence.connection_records` | implemented | EC-03: metadata for connections without HTTP transactions ([gateway-capture](gateway-capture.md#connection-records)) |
| Evidence | `evidence.incremental_stream_segments` | implemented | EC-07 ([evidence storage](evidence-storage.md#live-transactions-e02)) |
| Evidence | `evidence.protocol_stream`, `evidence.transport_capture` | unavailable | Decrypted pre-parser streams and packets are not captured |
| Detection | `detection.qualified_source_grouping` | implemented | EC-04 ([detection](detection.md#source-grouping-e02)) |
| API | `api.transactions` | implemented | EC-07 |
| API | `api.body_features` | implemented | EC-08: body traits, fragment and form-field handles ([actions](actions.md#body-features-e02)) |
| Actions | `actions.source_predicate` | implemented | EC-04 ([actions](actions.md#source-controls-e02)) |
| Actions | `actions.body_content_patch` | implemented | EC-08/EC-09: pre-forward body clauses ([actions](actions.md#body-controls-e02)) |
| Actions | `actions.multi_gateway_rollout` | implemented | EC-11: per-executor rollout under gateway membership ([gateway policies](gateway-policies.md#multi-gateway-rollout-e02)) |
| Actions | `actions.body_streaming_termination`, `actions.body_content_decoding` | unavailable | Not in E02. General streaming inspection is absent: a literal or a pattern is searched for in the inspected prefix only |
| Actions | `actions.body_part_stream_decision` | implemented | A clause of conditions on the parts of a multipart body is decided on a body longer than the inspected prefix as the gateway forwards it ([gateway capture](gateway-capture.md#deciding-a-longer-upload-as-it-arrives)). Exercised by the repository's gateway tests; not part of the E02 acceptance set |
| Actions | `actions.path_case_insensitive` | implemented | A path given in a request may be compared without regard to the case of ASCII letters (`route.path.ascii_case_insensitive`), for an application or a proxy that routes `/Api` and `/api` alike. Such a policy is request-predicate v3: a gateway that does not know it rejects the policy. The protected scope is carved out of it in every case. |
| Deployment | `deployment.emergency_restoration` | implemented | EC-11: operator-authorized restoration path with coverage-loss records; generation-bound activations retired at the path executor, coverage restored only by its closure receipt, `drostctl local restoration` (EC-14); start, end and reissue repeatable after a lost response or token file (EL2-02) (reference path executor: local load balancer fixture) |
| Deployment | `deployment.edge_profiles` | implemented | EC-12: drostctl edge profiles ([edge deployment](edge-deployment.md)) |


## E03 custody capabilities

E03 adds the custody contracts in
[e03-custody-contract.md](e03-custody-contract.md). Rows start
`unavailable` and move to `implemented` (engineering profile) only when
their ticket's tests exercise them. The AWS S3 and KMS adapters stay
`unqualified` until provider qualification (SC-17) runs in an explicitly
authorized AWS environment. An S3/KMS protocol fixture is not AWS
qualification.

| Area | Capability ID | Status | Ticket / note |
| --- | --- | --- | --- |
| Evidence | `evidence.batch_delivery` | implemented | SC-05: batched commits with inline small bodies, per-record receipts ([evidence storage](evidence-storage.md#batched-delivery-e03)) |
| Evidence | `evidence.catalog_postgresql` | implemented | SC-03: PostgreSQL catalog backend ([evidence storage](evidence-storage.md#postgresql-catalog-e03)) |
| Evidence | `evidence.durable_work` | implemented | SC-04: outbox work and fenced leases ([evidence storage](evidence-storage.md#durable-work-and-leases-e03)) |
| Evidence | `evidence.archive_segments` | implemented | SC-06: DSA1 encrypted indexed segments, local key ring, key cache ([archive format](archive-format.md)) |
| Evidence | `evidence.archive_local` | implemented | SC-07: local versioned archive adapter and the archiver ([evidence storage](evidence-storage.md#archival-e03)) |
| Evidence | `evidence.archive_s3` | unqualified | SC-07: S3 adapter, exercised against the test-only protocol fixture; AWS proof is SC-17 |
| Evidence | `evidence.key_provider_aws_kms` | unqualified | SC-06: AWS KMS envelope adapter, exercised against the test-only protocol fixture; AWS proof is SC-17 |
| Evidence | `evidence.custody_status` | implemented | SC-08: custody status and history, exception listing, verified retrieval before and after local eviction, distinct retrieval errors, audited sources ([evidence storage](evidence-storage.md#custody-assurance-and-retrieval-e03)) |
| Actions | `actions.custody_conditions` | implemented | SC-09: grant custody conditions, revalidation on custody changes, reassessment events ([actions](actions.md#evidence-custody-conditions-e03)) |
| Evidence | `evidence.retention` | implemented | SC-10: custodian-applied scoped policies, holds, deletion intents and tombstones ([evidence storage](evidence-storage.md#retention-and-holds-e03)) |
| Evidence | `evidence.preservation` | implemented | SC-11: preservation jobs under a separate preservation key, resumable, honest incomplete outcomes ([evidence storage](evidence-storage.md#preservation-e03)) |
| Deployment | `deployment.catalog_migration`, `deployment.backup_restore` | implemented | SC-12: copy migration, online backup, fenced restore ([recovery](recovery.md)) |
| Deployment | `deployment.custody_profiles` | implemented | SC-13: drostctl profiles with PostgreSQL (native, or Compose-managed PostgreSQL 17), archive, key providers and a custodian; preflight before apply changes anything; start refuses edited generated configuration ([custody operations](custody-operations.md)) |


## E04 customer Compose preview capabilities

E04 adds two platform capabilities and the customer-facing preview, whose
own matrix of supported, evaluation, unqualified and unavailable items is
the frozen [preview contract](preview-contract.md) (`drostctl preview
contract`). A preview item is `implemented` in engineering when its ticket's
tests and development-host runs exercise it; it is a supported claim only
after the supported-platform runs and the independent installations named
in the [qualification report](customer-evidence.md#compose-preview).

| Area | Capability ID | Status | Ticket / note |
| --- | --- | --- | --- |
| API | `api.mcp_stdio_bridge` | implemented | CP-10: `sentry-mcp`, a client-side MCP stdio bridge for one reader or defender principal, advertising only what its grants allow ([agents and MCP](agents-and-mcp.md)) |
| API | `api.mcp` | unavailable | The platform serves no MCP endpoint; agents use the stdio bridge |
| Deployment | `deployment.operator_restoration` | implemented | CP-11: operator-signed restoration at the independent front door with the gateway or platform down; the front door's signed audit reconciled into the platform against the recorded receipt key; coverage restored only by a verified closure receipt ([edge and restoration](e04-edge-and-restoration.md)) |
| Deployment | `deployment.emergency_restoration` | implemented | E02 platform-issued restoration for local profiles, unchanged |

Customer-path tooling, not platform capabilities: verified release
artifacts with build provenance and builder policy (CP-02, CP-12), pinned
third-party components with upstream and offline acquisition (CP-03),
read-only discovery, typed customer profiles and adapters (CP-04), plan,
prepare, application change, cutover and verification (CP-06, CP-07),
status, doctor and scanned support bundles (CP-08), release change with a
bad-binary canary, rollback, removal and purge (CP-09) and agent
onboarding (CP-10) ([installing Drost Sentry](customer-installation.md)).
