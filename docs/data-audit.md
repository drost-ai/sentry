# Sentry data audit

Audited 2026-11-06, against committed source `811a6c8a5264ac684568651d4b294cccf6611592` (catalog schema16). The unfinished shared-collection batch experiment is preserved, excluded from this baseline and not advanced by this audit. No capture, retention or runtime behavior was changed.

**Conclusion:** we retain substantially more information than today's deterministic detector consumes. Some of that serves legitimate investigation, enforcement and recovery functions. Some is redundant representation or completed bookkeeping that need not live indefinitely. We also found two concrete sensitive-data lifetime/protection problems. It would be incorrect to say either “everything stored is necessary” or “anything unused by the current detector can safely be deleted.”

The [machine-readable audit](audits/data-2026-11-06/audit.json), [namespace register](audits/data-2026-11-06/namespace-register.md) and [provenance/probes](audits/data-2026-11-06/provenance.json) accompany this report. They distinguish confirmed source behavior, synthetic reproductions, representation candidates and product decisions.

## Scope and method

The dependency graph covers seven product command sources: platform, gateway, node sensor, front door, restoration path, CLI and MCP bridge;76 internal dependency packages. The source inventory maps107 fixed platform namespace candidates,3 gateway spool namespaces,6 sensor spool namespaces plus dynamic `records/<target>`, the adapter counter container and22 filesystem/external/transient data classes. Six isolated prototype namespace definitions are explicitly excluded from production-write claims: the product uses that package's codec, not its prototype repository. All75 reachable syntactic indirect/dynamic call candidates are classified, including generic backup/migration operations.

This is broader than the earlier46 populated namespaces in one benchmark. Dependency presence does not prove every function runs; declarations do not prove every field is stored or useful. The register records those limitations. Backup/migration deliberately preserve unknown imported namespaces, so arbitrary legacy/extensions are outside the fixed first-party schema inventory.

I followed producers, transformations, persistent writers, readers, authority and deletion paths. I also reproduced two findings with synthetic local component fixtures. No customer evidence, credentials or live service contents were read. This audit does not establish per-field production cost or equivalent real-agent performance after removing information.

## 1. What we collect—and what “raw” means

| Plane | What is saved | Important exclusions/limits |
| --- | --- | --- |
| HTTP | Parsed method/request target, header/trailer values, peer and asserted identity facts, request/response bodies, status/origin, policy decisions, modifications, timings, attempts, capture accounting; live streams add open/segment/final records. | Semantic HTTP, not a packet transcript: original header ordering/casing/whitespace, TCP behavior, HTTP framing and TLS ciphertext are not preserved. Header/idle/drain/spool limits can produce incomplete evidence. |
| Connection | Peer/listener/protocol/TLS and refusal/no-request outcome metadata. | No raw failed-handshake or malformed-request payload. Connection record rate limiting produces suppression counts rather than one retained record per connection. |
| Process | Selected exec/exit identity, PID/parent, binary, UID/AUID, source flags, capabilities/namespace metadata and source-supplied argv/cwd. | No heap, environment-variable dump or full process image. Tetragon argv is joined/lossy; source truncation/invalid UTF-8 may already have lost original boundaries/bytes. Sentry retains the source representation and its limitations. |
| File activity | Configured open/permission/rename metadata, process, paths, access/result/errno and attribution. | **No file contents.** A rename security-hook success is not proof the later rename succeeded. Scope is the configured observation policy. |
| Flow | Socket addresses/ports, process/socket ownership, connection/state semantics and attribution. | **No general packet or application payload capture.** Socket/NAT/CNI semantics and unsupported protocols are not a universal network trace. |
| Container logs | Exact message-content fragments, source generation/offset, stream/time/partial markers and logical joins. Malformed lines retain their whole content. | Well-formed CRI framing is parsed into fields; it is not a byte-for-byte archive of the original full physical line/prefix. Long lines are chunked; source rotation/backpressure can lose unread generations, reported as gaps. |
| Kubernetes audit | Bounded normalized request/user/resource/outcome fields and up to1MiB of original audit line with explicit trimming. | Source audit policy determines bodies. Metadata policy does not provide Secret bodies. A customer-supplied richer source line is retained, not automatically secret-redacted by the adapter. Missing stages and provider delay remain explicit. |
| Inventory | Selected pod/node/container identities, owner, image/lifetime/status and revision data needed for attribution/history. | No full pod specification, environment values or general Kubernetes Secret data. Labels used for matching live in agent inventory memory; the persisted inventory revision is smaller than the original object. |
| Coverage | Gaps, source/plane status, probes, heartbeat/counters and uncertainty/history. | Missing observations cannot be reconstructed from a heartbeat; unknown loss is not converted into a precise count or “no loss.” |

Raw HTTP can include passwords, cookies, authorization headers and personal/application data. It is encrypted, not automatically minimized or redacted. The Sentry origin-admission secret is removed before recording, but this does not remove the application's own sensitive fields. HTTP/1 upgrades retain opaque bytes; WebSocket messages are not interpreted. HTTP/3 and a general packet ring are not implemented capture coverage.

Evidence is already filtered/transformed: the Tetragon adapter maps selected event types/fields instead of preserving the full original export JSON. “Raw sensor evidence” therefore means the mapped record and retained source byte fields, not every byte available at the kernel or collector.

Sources: [capture](../internal/gateway/capture/capture.go), [listener](../internal/gateway/listener/listener.go), [collector mapping](../internal/sensor/tetragon/tetragon.go), [CRI](../internal/sensor/cri/cri.go), [audit mapping](../internal/sensor/k8saudit/k8saudit.go), [inventory](../internal/sensor/kube/inventory.go).

## 2. What actually drives today's analysis

| Information | Current deterministic detection | Other concrete function |
| --- | --- | --- |
| HTTP path/query and bounded request/response content | Yes. Rules use path/query and at most64KiB body prefixes, response outcome/origin and scanner correlation. | Raw investigation, impact preview, policy matching and exact transaction retrieval. |
| HTTP content beyond the detector prefix | Not inspected by these rules. | Full-body retrieval, later/manual investigation and preservation. Capturing it is a forensic capability choice. |
| Process binary/acquisition/helper classification | Shell-in-workload and writable-path exec signals. | Process-lifetime and parent/container queries. |
| Raw argv/cwd and many process details | Not read by `EvaluateSensor`; raw arguments are omitted from safe views. | Audited forensic retrieval; keyed argument fingerprint supports correlation without disclosing the value. |
| File result/path/operation/errno | Refused-access signal. | Investigation of file activity and its process/workload context. |
| Flow, log, exit and inventory records | No direct rule cases in `EvaluateSensor`. | Network/process/log investigation; inventory also establishes attribution. Losing attribution can undermine other planes even though inventory itself does not raise a rule finding. |
| Audit stage/user/verb/resource/subresource/result | Selected pod exec/attach, Secret-read and RBAC-change signals. | Request reconstruction, actor investigation and outcome interpretation. |
| Raw audit URI/user agent/object content | Not used by the current sensor rule function. | Investigation, subject to source policy and trim limits. |
| Coverage, source identity, completeness and clocks | Affect whether findings are current, attributed and honestly qualified. | Fundamental to safe interpretation and authority; cannot be omitted just because a rule does not match them. |
| Grants, limits, current policy, ownership and proof state | Not attack-pattern inputs. | Fundamental to safe actions, expiry/revocation, replay/custody and recovery. |

The implemented detector is deliberately narrower than the investigation platform. The MCP bridge can expose scoped projected or audited raw reads; it defaults to256KiB raw per call with a4MiB ceiling. There is no built-in model investigation in the inspected runtime. Real-agent evaluation has not established which additional retained fields measurably improve investigations.

**“Not consumed by today's rules” is evidence for a product decision, not proof of safe removal. Conversely, a public response field is not proof that another persistent copy is necessary.**

Sources: [HTTP input](../internal/detect/engine.go), [HTTP rules](../internal/detect/rules.go), [sensor rules](../internal/detect/sensor_rules.go), [feature bounds](../internal/features/features.go), [MCP](../internal/mcpbridge/bridge.go).

## 3. Where the copies are

```mermaid
flowchart LR
    H[HTTP through gateway] --> G[Encrypted gateway spool]
    S[Collector exports / CRI / audit] --> N[Node checkpoints, pending attribution and encrypted spool]
    G --> P[Platform encrypted raw record and body]
    N --> P
    P --> V[Safe views and query indexes]
    P --> J[Journal, receipts and durable work]
    P --> A[Optional encrypted routine archive]
    P --> I[Explicit preservation under separate keys]
    A --> I
    P --> B[Operator backup snapshot]
    V --> C[API / external agent client]
    P --> C
```

Copies have different jobs:

- Source export/log files exist before Sentry's spool encryption and have their own plaintext permissions/rotation.
- A spool copy protects records until platform durability is acknowledged. It can then be released; it is not a permanent forensic archive.
- Raw, safe projection and indexes serve different permissions and access patterns. Shared source/workload/identity context is repeated, however, and can potentially be represented once with immutable historical references.
- Journal entries are event-time facts. Looking up today's mutable row cannot always reconstruct an older event, particularly after row expiry.
- Routine archive moves durability to another domain; optional local eviction can avoid keeping every local copy. An archive does not automatically make the local copy disappear.
- Preservation intentionally keeps selected evidence independently of routine retention. It needs its own budget/release rules.
- Optional profiling/cost traces record diagnostic counters, stacks/allocation statistics and IDs; capture is time-limited, but those exported files have a separate operator-managed lifetime. They are not a raw memory dump.
- Backup copies the catalog, references and required local payloads. Normal expiry does not edit old backups. PostgreSQL WAL/dead tuples, bbolt freed/high-water pages and host snapshots are separate physical lifetimes.

Encrypted raw bytes are not the entire disk footprint. Safe metadata, many indexes, repeated histories and physical database amplification matter. In the **older synthetic snapshot** `fv-custody-before-20261106a` (`48765d5`,2.15GB logical key/value bytes), journal accounted for30.4%, encrypted envelopes22.1%, sensor views14.8% and record metadata10.3%. These are neither production proportions nor an “unnecessary data” percentage; they exclude different physical/index/WAL costs. The [original measurement](qualification/concurrency-runs/storage-bucket-consumer-review.json) remains available.

## 4. Confirmed findings

### DA-01: unsealed sensor checkpoints can contain log content

The agent serializes CRI line/partial-chain running hash state into a cursor. Serialized hash state can include a recent content tail, not just a final digest. The spool writes cursor JSON without sealing it. A synthetic test through the real CRI/spool components recovered its marker after decoding that state; a literal string search of the JSON found nothing because the bytes were base64-encoded. This is not evidence encryption.

The cursor/progress is needed; storing its content-bearing state unencrypted is not needed. Recommended remediation is bound authenticated encryption plus compatible migration/recovery. Filesystem mode0600 remains useful but does not make the payload encrypted. See [probe](audits/data-2026-11-06/cursor-probe.json), [agent cursor](../internal/sensor/agent/cri.go), [hash state](../internal/sensor/cri/cri.go) and [spool write](../internal/sensor/spool/spool.go).

### DA-02: matching literals outlive their request features

Feature derivation registers bounded header values—including application Authorization/Cookie values when present—plus query/body matching literals in `match_handles`, sealed for later policy compilation. `features.Delete` deletes the feature row and deliberately leaves these shared values. The synthetic Authorization literal still resolved after that cleanup although the projected view never disclosed it.

Thus a raw/derived evidence horizon is not currently a complete sensitive-value lifetime. Matching needs some literal-resolution capability, but not an unbounded copy of every historical value. A fix needs supported lookup policy and exact feature/action references, including renewal/revalidation/restore paths. Simply deleting handles with the first request would break shared users. See [component probe](audits/data-2026-11-06/handles-probe.json) and [implementation](../internal/features/features.go).

### DA-03: reported spool quota excludes persistent classes

Sensor `UsedBytes` counts sealed outbox/pending values, not all cursor, rejection, notice, metadata or database page bytes. A334-byte cursor committed with a64-byte synthetic payload quota while `UsedBytes` remained0. That demonstrates quota scope, not a production size estimate. Old per-container cursors and rejection metadata have no comprehensive retirement path. Quarantine has a separate age/byte bound checked on open.

The needed fix is comprehensive accounting and class-specific lifetimes, not deleting unacknowledged recovery state. [Probe](audits/data-2026-11-06/cursor-probe.json), [spool accounting](../internal/sensor/spool/spool.go).

### DA-04: finite evidence retention is not an installation default

Raw/derived expiry is off without an applied enabled target policy. Optional metadata horizons use zero to mean keep. The documented7-day evaluation suggestion is not proof that installation applies a7-day policy. New installations need an explicit reviewed retention choice; existing data must not acquire destructive defaults through an upgrade. [Retention guard](../internal/retention/retention.go), [metadata defaults](../internal/metadataconfig/config.go), [capability statement](../internal/contract/capabilities.go).

### DA-05/06: completed scratch has no continuing purpose

High-confidence candidates for removal after their useful phase:

- Expired impact previews; rate-window entries older than their supported one-hour window, with explicit rollback-clock/retry semantics.
- Closed transaction next-index/offset and running hash state. New segments are refused once closed; `partDigest` is called only for final manifest validation. Keep the final segment/range/gap/evidence manifest.
- Completed multipart upload IDs/part checksums and the archive row's duplicated wrapped key after manifest/proof/trace completion. Live cold reads still need exact object identity/version/size and independently authenticated header/key data.
- `ManifestSum` is written but has no named production read in the audited source. It needs a concrete product justification or removal. `ReplacedBy` has no production assignment/read and is normally omitted, so deleting that declaration alone saves no meaningful data.

These are source-consumer findings, not measured throughput gains or implemented migrations. [Action lookups](../internal/action/service.go), [transactions](../internal/store/transactions.go), [archive phases](../internal/archive/archive.go), [cold retrieval](../internal/archive/cold.go).

### DA-07/08/12: long-lived shared state and repeated context

Archive resource rows survive successful object deletion. Matching handles, audit entries, incident revisions, ended action/assessment/grant/policy-set history and dormant detector state do not have a complete finite lifetime. Per-object bounds do not bound their total number. Some active unordered credential fences must remain until that authority is revoked or replaced by an ordered issuance protocol; expiring them by age would re-admit stale actors.

Immutable context appears in multiple raw/view/record/event representations. It can be shared or views can be reconstructed while the original data and interpretation remain available. Reconstructing historical facts under current mutable configuration, or after raw expiry, is not equivalent.

Current evidence protection is conservative: `ProtectEvidence` keeps a marker if one already exists, and incidents also have their evidence index. It is not a complete list of every action/assessment owner. Independent owner-history retirement needs reference accounting before it can remove the last protection. [Reference marker](../internal/store/metadata.go), [history review](metadata-lifecycle.md#19-shared-history-outside-the-per-record-lifecycle), [complete register](audits/data-2026-11-06/namespace-register.md).

### DA-09: rejection handling differs by producer

Gateway permanent rejection keeps the encrypted envelope/body and continues consuming capacity. Sensor permanent rejection removes the sealed record and keeps an epoch-scoped reason; quarantine is separate. Operators must not assume rejected sensor payloads remain available. This needs a deliberate, bounded diagnostic-retention policy and truthful loss semantics. [Gateway](../internal/gateway/spool/spool.go), [sensor](../internal/sensor/spool/spool.go).

## 5. What is genuinely critical

For the existing product functions, preserve these facts even if their representation changes:

1. Stable installation/target/producer/epoch/sequence and node/boot/pod/container/process-lifetime identity; current scope/trust and historical attribution.
2. Relevant event content and interpretation: enough path/query/body or selected sensor facts for the claimed analysis; full content only where forensic capability requires it.
3. Clocks, capture accounting, gaps, truncation and uncertainty. Their absence can turn incomplete evidence into a false claim of completeness.
4. Verified content bindings and exact locations/versions; publication/receipt ordering and consumer progress.
5. Replay/restore floors and current owner/credential/generation fences. Last sequence alone does not distinguish old committed versus absent data.
6. Current grants, limits, desired/enforced policy, expiry/revocation and independent verification scope.
7. Current references, holds, preservation claims and recoverable deletion intent, including truthful physical completion.

Indexes and materialized views are engineering choices supporting bounded queries, action-safety baselines and separated permissions. Their semantics may be essential; their present number of rows and repeated JSON fields are not fundamental requirements.

## 6. Proposed sequence for your decisions

**First, close sensitive-copy/accounting gaps:** seal evidence-bearing sensor cursors; define sensitive matching-literal retention and ownership; include all persistent spool classes in budgets. These can improve correctness/privacy while retaining intended analysis.

**Second, agree the data contract:** choose a full-forensic raw window, derived investigation/replay windows, incident/action/audit history and protected-data budget/release rules. Current policy is primarily per target; different lifetimes for bulk logs, coverage telemetry and incident evidence would need explicit supported semantics. A detection-focused profile may retain less than a forensic one, but it cannot promise identical retrospective investigation. Credential/PII treatment is a separate decision from encrypting whatever is collected.

**Third, remove completed/expired scratch and normalize repeated immutable context.** Validate exact current/historical consumers, backup/restore, active references and clocks before deleting anything. A safe view can be generated while source bytes survive; retaining it after raw expiry is a distinct requirement.

**Then measure the selected design.** Set a byte/mutation budget per data class and validate current detector replay, action safety, investigator retrieval and real-agent tasks. Information-losing changes require scenario/agent evaluation, not a green unit suite or a field-count reduction. Logical history, physical database space, archive and backups need separate accounting.

## Boundaries of this audit

This report establishes concrete code behavior and priorities. It does not prove every exposed field is indispensable, predict production traffic proportions, complete a real-provider qualification or prove an information-reduced product equivalent. The two probes are synthetic local component tests with their limits recorded. Remaining business choices are explicit above.

The preceding collector benchmark terminated with an accounting/drain read deadline and an incomplete record; no container remains and it was not restarted. No successful newer capacity claim follows from it. No runtime fix, further optimization, benchmark, deployment, cleanup, merge or push was performed under this audit request.
