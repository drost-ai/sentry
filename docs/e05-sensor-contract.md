# E05 sensor evidence contract

This document fixes the contract E05 (Kubernetes runtime, flow, log and
audit evidence) implements: the collector decision, the sensor record
format and its compatibility rules, custody, credentials, coverage and the
node agent. It is amended only with a dated entry in
[section 13](#13-amendments). What is built and how far each part is
qualified is reported by the qualification report
`docs/qualification/e05-kubernetes-sensors.md`; a section here is a
contract, not a claim that it is qualified.

The product loop is unchanged. Sensors observe workload consequences and
control-plane activity outside the application's containers; the platform
makes that evidence durable, reports coverage and escalates; an external
agent investigates through the public HTTP and MCP interfaces and acts
under standing grants; the platform enforces grant, target, impact, age,
ownership and citation limits. Collectors load observation policies only.
E05 adds no model, prompt or agent runtime, and no response path inside a
collector. Full Kubernetes product installation, the cloud edge, the
operator console and workload containment are E06.

## 1. Planes and what each proves

| Plane | Records | Proves | Does not prove |
| --- | --- | --- | --- |
| process | `process_exec`, `process_exit` | an exec of an image by a process lifetime (exec identity) in a container, its parent, its exit | which HTTP request (if any) caused it; exact argv when the source reports them lossily |
| file | `file_access` | a named operation attempted by a process and, when the hook reports it, its result | file contents; that a command line naming a file accessed it |
| flow | `socket_event` | a socket-layer connect attempt, accept, state change or close, with the addresses the socket held | the pod that answered a Service address; payload; data movement |
| log | `log_fragment`, `log_record` | the exact bytes a container wrote to its CRI log file, in order, with stream and partial/full markers | anything about lines rotated away or deleted before collection (reported as gaps) |
| audit | `k8s_audit` | the API server's statement of a request and its stage | the commands run inside an exec session; that a credential was stolen |
| inventory | `inventory_revision` | an observed revision of a pod, node or namespace's identity and lifetime fields | full specifications (never collected) |

`sensor_gap` and `sensor_heartbeat` belong to the plane they name and carry
loss and coverage statements.

## 2. Environment and collector decision (KS-01)

### 2.1 Reference engineering profile

| Input | Pinned value (2026-10-29) |
| --- | --- |
| Architecture, OS | Linux/amd64 |
| Kubernetes | 1.36.4 (kind node image `kindest/node:v1.36.4@sha256:099e049362a1526b2db71494e1947aae99bd16290d7c895f2b7ea312e3cbfaed`, kind v0.33.0) |
| Runtime, cgroups | containerd 2.3.4, cgroup v2 |
| Node kernel | 6.8.0-138-generic with BTF (`/sys/kernel/btf/vmlinux`) |
| Conventional dataplane | kindnet with kube-proxy in iptables mode |
| eBPF dataplane | Cilium v1.20.4 (`quay.io/cilium/cilium@sha256:20fe92e4c86641233a450098c158d2d29085f3419931ab6bf681d2485dedf16e`), kube-proxy replacement |
| Kernel collector | Tetragon v1.7.1 (`quay.io/cilium/tetragon@sha256:afc9458ba4bc3f2795da3df6b03d88ce50e175ac3903027de8036e2046b84a02`, chart `tetragon-1.7.1.tgz` sha256 `79ec0f7d35b6fcad99ca317348deac136c00b674430c28be17aa818d2015c632`) |

The fixtures are kind clusters on a native Linux host: real kernel, real
kubelet/containerd, shared kernel between nodes. All nodes of one host
report the same `boot_id`, so separate-kernel claims (node reboot, kernel
isolation) are not qualified by them. The first cloud reference is EKS EC2
with the VPC CNI (KS-18).

### 2.2 Candidates and decision

| Candidate | Process | File | Flow | Loss signal | Licensing | Disposition |
| --- | --- | --- | --- | --- | --- | --- |
| Tetragon v1.7.1 (separate program, observation-only TracingPolicies) | kernel exec/exit for short processes, re-exec and orphans, parent exec IDs, exit status | kprobes with return values separate attempt from result (`do_sys_openat2` returned −13 for a refused open); kernel-resolved paths from `security_file_permission` | `tcp_connect` / `tcp_close` / `inet_csk_accept` kprobes and `sock/inet_sock_set_state`; addresses as the socket held them (a Service VIP, before NAT) | Prometheus counters for ring-buffer and export loss | Go user space Apache-2.0; BPF programs `(GPL-2.0-only OR BSD-2-Clause)` with a "Dual BSD/GPL" license section; image based on Alpine 3.24.1 (file inventory in the dependency record) | **Selected** for the process, file and flow planes, subject to the license inventory and the remaining live checks in the qualification report |
| Netlink process connector + `/proc` | exec/exit without arguments for short processes (racy `/proc` reads) | none | none | `ENOBUFS` only | own code | Rejected: loses the arguments and lifetimes the contract requires |
| fanotify | none | completed opens only (refused opens never notify) | none | queue overflow event | own code | Rejected for the minimum catalog |
| Own eBPF programs | exact argv bytes possible | yes | yes | own maps | a new Drost probe needs a deliberate GPL-compatible license decision | Deferred: a material proposal to the lead if exact argv becomes required |
| Hubble (Cilium) | — | — | datapath flows with verdicts on Cilium only | Hubble lost-events | Apache-2.0 | Optional second flow adapter for the Cilium fixture; never a CNI migration |

Prototype findings that bind the adapter (records retained in the
qualification workspace):

- **Arguments are lossy.** Tetragon joins arguments with spaces, quotes
  only arguments containing a space and does not escape quotes; invalid
  UTF-8 becomes U+FFFD. Records say `argv_form: collector_joined_lossy`
  and the projection states `arguments_not_exact`. Exact argv is not
  available from this source.
- **Runtime helpers are in the pod.** `runc init` (`/proc/self/fd/N
  init`) and OCI hooks run in the container's cgroup before the workload.
  They are recorded with `runtime_helper: true`, never as workload
  activity.
- **Rename is not seen by open/permission hooks.** File replacement needs
  its own hook (`security_path_rename`), part of the file catalog.
- **A failed connect has no close.** `tcp_close` did not fire for a
  connect that timed out; connection outcomes come from
  `inet_sock_set_state`.
- **Socket addresses are the socket's own view.** Under kube-proxy (NAT
  after the connect) a connect to a Service records the Service address
  and which pod answered is not observed. Under socket-level load
  balancing (Cilium's kube-proxy replacement, e05-cilium) the connect hook
  rewrites the destination first: the socket, and the record, hold the
  chosen backend pod and never the Service address (which Service was
  meant is not observed).

Collector policy is operator-owned. Sentry ships observation policies
only: no `matchActions` with `Sigkill`, `Override`, `Signal` or
`NotifyEnforcer`. An agent cannot submit a collector policy; the platform
has no route for it. A customer's existing Tetragon with its own policies
is reported, never modified; Sentry needs a separately scoped
installation or a compatible export it can read.

### 2.3 Deferred and restricted

Windows, CRI-O, sandboxed runtimes, native ARM nodes, EKS Fargate and GKE
Autopilot do not inherit standard-node support. IPv6 and UDP flows are
unqualified until tested. Packet capture is not a sensor plane.

## 3. Sensor records (`drost.sentry.sensor-record.v1`)

### 3.1 Identity

A sensor record has the ordinary evidence identity (installation, target,
producer, epoch, sequence) and evidence ID `ev1_…`. Within it:

| Field | Meaning |
| --- | --- |
| `scope.cluster` | the cluster incarnation `kc_` + SHA-256(domain, CA fingerprint, kube-system namespace UID)[:16]. Recreating a cluster under the same name, context or URL changes it |
| `scope.node_uid`, `boot_id` | the Kubernetes node object's UID and the boot it was observed in; nested nodes share a boot ID and are still distinct by UID |
| `workload` | `observed`, `metadata_derived` or `unresolved` (with a reason); pod UID, container instance (runtime ID) and restart count are the identity, names are informational as of the record's time |
| `source.native_id` | the source's own event identity, kept across retries and replays |
| `source.policy_revision` | the digest of the observation policy in force |
| process `exec_id` | the source's process-lifetime identity on that node and boot; a PID is never an identity. A query by `exec_id` returns the lifetime's own records and its children's execs (by their parent exec ID) |

### 3.2 Clocks

`occurred_at` (in `occurred_clock`: `node_realtime`, `apiserver`,
`provider` or `unknown`), `exported_at`, `provider_available_at`,
`observed_at` (the earliest Sentry-controlled collection point: the
adapter reading the source, never a time assigned after batching) and
`sealed_at` (the local spool seal) are kept separately. The platform adds
`local_durable_at` and archive custody. A source clock more than 2 s ahead
of observation is stated as `source_clock_ahead_of_observation`; nothing is
rewritten.

### 3.3 Bytes

Source bytes are exact base64 fields of the sealed record: argv and cwd,
non-UTF-8 binary and file paths, CRI log content, original audit lines.
They are raw evidence (`evidence.raw_read`, audited) and never part of a
projection, nor is any unkeyed digest of them: a digest of a guessable
argument (a short password on a command line) is as revealing as the
argument. The projection of an exec carries the argument byte count and
`argv_fingerprint`, an HMAC-SHA-256 under the installation's fingerprint
key (`drost.sentry.sensor-fingerprint.v1`), scoped to the target: equal
fingerprints mean equal arguments within one target, they are not
comparable across targets or installations, and nobody without the
platform's key can compute one or test a guess against it. A CRI line longer than 64 KiB is carried as consecutive chunks
of one line with a whole-line digest on the last chunk; a derived
`log_record` cites its fragments by evidence ID and carries only their
length and digest.

### 3.4 Validation

A record carries exactly the section of its kind; node planes name their
node and state their workload attribution (resolved or not); audit is
cluster-scoped; times are ordered; refused and error file results carry an
errno. The platform also holds each record to its producer's registered
source (section 6).

## 4. Versioning and compatibility

- Sensor records are a separate format with separate projections
  (`sensor-observation.v2`), raw documents (`sensor-raw-evidence.v1`) and
  routes under `/v1/sensor/` and `/v1/sensor-producer/`. No producer-record,
  observation or query enum changes meaning.
- `sensor-observation.v2` replaced v1 before any release: v1 projected an
  unkeyed SHA-256 of argv (`argv_sha256`); v2 projects the keyed
  `argv_fingerprint` instead. Projections stored by v1 no longer serve the
  digest and carry no fingerprint.
- Journal: `sensor.recorded`, `sensor.coverage_changed` and
  `sensor.custody_changed` are opt-in. A read without a `types` filter
  returns E01–E04 types only, so an existing client never meets a sensor
  evidence ID through the journal. Incidents built on sensor evidence cite
  it by evidence ID (E05 KS-11).
- HTTP-record routes (`/v1/observations/{id}`, raw access, bodies,
  features) answer `409 sensor_evidence` for a sensor record instead of
  misreading it. Custody (`/v1/evidence/{id}/custody`) is
  format-independent and answers for both.
- The `sensor` role and the `sensor_evidence` and `sensor_scope_violation`
  codes are additions. The published `producer-batch.v1` schema now
  describes inline blob data as the base64 string the wire always carried
  (a generator correction; runtime decoding never used that schema).
- The sensor batch route answers with the shared
  `producer-batch-receipt.v1`, whose schema allowed only 256 results
  (indexes up to 255) while a sensor batch holds up to 500 records. Its
  schema now allows 500 results (indexes up to 499). The runtime always
  answered one result per record, and an HTTP producer batch still holds
  at most 256 records; a client that validates receipts against the
  published schema now accepts a full sensor batch's receipt.

## 5. Custody

Sensor records share the record catalog, envelope sealing, producer epochs
and sequences, the journal, archive custody (segments, manifests,
commitment, eviction, cold reads), preservation, backups and retention
with producer records. Their projection, time index (`sensor_by_time`) and
lookup indexes (node, pod, container, exec, audit) are their own, so HTTP
queries and impact baselines never scan them. Retention plans over both
record indexes with a separate cursor and frontier per index; existing
cursors keep their keys. Derived expiry removes a sensor record's
projection and indexes and leaves the ordinary tombstone. Producer-record
reads refuse a sensor envelope; record verification (restore, migration,
custody reconciliation) opens a sensor envelope instead, as it has no
blobs.

A restore keeps sensor evidence up to its recovery point with the same
IDs and loses what came after it, like producer records; the producer
state (`/v1/sensor-producer/state`) is the restored history's. An agent
has already discarded records the platform acknowledged after the
recovery point, so its next record arrives beyond its epoch's next
sequence: the platform marks such a record
`records_before_this_one_not_in_custody` (also after a rejected record)
and coverage marks that plane's loss uncertain (`producer_sequence_gap`).

## 6. Producer plane and credentials

A sensor principal (`role: sensor`, token prefix `sst_sns_`) is bound to
one target and producer name, like a gateway producer, but can use only
`/v1/sensor-producer/` routes: epochs, state, its own source and record
batches. It cannot read evidence, assess, preview or act.

A sensor source (`/v1/admin/sensor-sources`, admin) registers what that
producer may submit: the cluster incarnation, the node (for node planes)
and the record kinds. Records naming another cluster, node, kind or plane
are rejected with `sensor_scope_violation`. Producer and sensor names are
exclusive per target, because they share one evidence identity space, and
a source's bounds cannot change once registered.

Node credentials are issued per node, and only to that node's agent, by
enrollment. The operator registers an enrollment binding
(`PUT /v1/admin/sensor-enrollments/{binding}`, admin): the cluster
incarnation, its service-account issuer and the issuer's public keys (the
API server's `/openid/v1/jwks`), and the node agents' service account.
Node sources are registered with that binding. A node agent posts its
pod's projected service-account token to `POST /v1/sensor-enrollment`
(the only route authenticated by a credential in its body). The platform
accepts the token only when it is signed by a registered key (RS256 or
ES256), names the binding's issuer and the `drost-sentry` audience, is
short-lived (at most two hours from `iat` to `exp`), belongs to the
binding's service account and is bound to a pod and its node (the node
claims of Kubernetes 1.30+ projected tokens). It then rotates the sensor
credential of every active source registered for that node through the
binding and returns them; nothing else is returned, so a node agent never
holds another node's credential, and no credential is stored in a Secret
or on a node. Each enrollment rotates (a replaced pod's credentials stop
working at once). The node's enrolled pod may enroll again at any time;
another pod replaces it only once it has shown no sign of life (its
enrollment, or a record of the node's sources committed, on the
platform's clock) for one staleness interval (30 s), and the replaced pod
is fenced: it never enrolls that node through the binding again, whatever
its tokens' issue times (they do not order pods). A rollout's new pod
therefore enrolls about 30 s after the old pod stops (the agent retries).
Fences survive restarts and binding updates; deleting the binding ends
them with its enrollments. Retiring a node's sources or deleting the binding ends enrollment;
revoking a principal ends its credential. Enrollments and refusals are
audited (`sensor.enroll`). The audit agent, a single cluster-scoped
replica, keeps its own credential in a Secret only it mounts.

## 7. Coverage

Coverage is per target, source (node) and plane, derived from committed
evidence only:

| State | Meaning |
| --- | --- |
| `verified` | the source reports the plane available and an induced probe was observed end to end within 10 minutes |
| `available` | the source reports the plane available; no recent probe |
| `degraded` | the source reports degradation, or events were lost in the last heartbeat interval |
| `stale` | no heartbeat for 30 s (heartbeat interval 10 s) |
| `unavailable` / `unsupported` | as the source reports, with its reason |
| `denied` | the source lacks a permission it needs (the reason names it, e.g. `pods list: … 403 Forbidden`) |
| `disabled` | the source reports the plane configured off, or its observation policy disabled on the node (Tetragon reports the policy's programs detached) |
| `not_configured` | the source is registered for the plane but never reported |

Losses accumulate from the source's counters within a counter epoch; a new
epoch (restart, reset) starts a new baseline and is never read as negative
loss. A gap record adds its exact count or marks the loss uncertain. A
bounded history of intervals is kept per plane; when heartbeats resume
after a silence longer than 30 s, the silent interval is recorded as
`stale` (staleness is otherwise derived when coverage is read, and the
history must not carry the earlier state across a stop). HTTP capture coverage is
independent (`/v1/health`). Stopping one source changes only that
source's planes.

## 8. Node agent (`sentry-sensor`)

One agent per node (DaemonSet), outside the application's containers:

- **Sources**: the Tetragon JSON export file (process, file, flow); CRI log
  files under `/var/log/pods` for pods of configured targets; the API
  server audit log (a control-plane component) or the CloudWatch adapter
  (EKS); a node-scoped Kubernetes list/watch for pods and the node.
- **Followers** checkpoint file generation (device, inode, container
  instance) and offset in the same local transaction that seals the
  records they produced, drain a renamed generation before switching,
  recover retained unread generations after a restart and report
  truncation, deletion and unread rotated generations as gaps. The
  generations to read after one are found when it ends (rotations during a
  drain are read in order), and a generation the rotator removed before
  the follower moved past it is a `log_unread_generation_lost` gap of
  unknown count: the rotator's retained files (Tetragon export: 5 × 10 MB)
  bound how far a follower may fall behind before losing data.
- **Observation policies**: the agent reads each configured policy's state
  from the collector's metrics; a policy disabled, deleted or failed to load
  makes its plane `disabled` or `unavailable` while it lasts, and the
  interval is a `source_disabled`/`source_unavailable` gap of unknown count.
  Events the collector could not associate with a pod (its event cache's
  `pod_info` failures) are dropped by its export's namespace filter before
  the agent can read them; the agent states them every 30 s as
  `enrichment_failed` gaps of unknown extent. On a shared-kernel fixture
  every node's collector also sees the other nodes' pods, so these gaps
  are continuous there.
- **Spool**: an encrypted local spool (bbolt, sealed records) with a byte
  quota, per-target epochs and sequences, deleted only after the platform
  acknowledges a durable commit. When it is full, sources pause (backlog);
  data a source discards meanwhile is a gap.
- **Quarantine**: records the node can no longer deliver are moved out of
  the outbox, never deleted by a reconfiguration: those sealed under a
  target's previous producer (its planes changed, or a reinstall) and
  everything sealed with a spool key the node no longer has (its key
  Secret was replaced while the node's state was kept). Each keeps its
  sealed bytes, what opens it (target, producer, epoch, sequence, sealing
  context, key ID) and the reason; it never re-enters the outbox and is
  never relabelled to the new producer. In the same local transaction the
  spool records a notice per retired epoch: target, producer, epoch and
  count per plane (an unreadable spool: the count, planes unknown;
  unattributed events: no target). The agent states each notice as
  `export_loss` gaps of known count on its target (records of a plane the
  target no longer reports on a plane it does, naming theirs; unattributed
  events on every target, count unknown), and the commit that seals those
  gap records deletes the notice; until then every start states it again.
  The quarantine is bounded by age (7 days) and bytes (a quarter of the
  spool quota), oldest first, when the spool opens; purging it does not
  withdraw a notice.
- **Attribution**: container ID → pod lifetime from inventory valid at the
  record's time; records waiting for metadata are held in a bounded
  encrypted buffer and published only under an established target
  binding; expiry produces an `attribution_expired` gap, never a default
  target.
- **Target binding**: a target names its namespaces (and optionally pod
  selectors) by revision; records of other namespaces are not published to
  it.
- **Heartbeats and probes**: every 10 s per target and plane; probes
  induce a known event from the agent's own container (exec, file, socket,
  log line) to verify the pipeline on that node. A heartbeat's
  `lost_total` is the collector's own loss counter; losses the agent
  establishes (undecodable lines, expired attribution, rejected records,
  missing audit stages) are stated once, by gap records with their counts.
  Tetragon's missed-probe counters name their policy: the agent charges
  them to the plane the policy serves (`tetragon.policy_planes`; Tetragon's
  own sensors are the process plane), and node-wide loss (ring buffers,
  export) and probes of unmapped policies to every kernel plane. Before a
  record is sealed the agent applies the platform's own decoding (schema
  and semantic checks); a record that fails it is a mapping defect, stated
  as a counted `parser_loss` gap of its plane and logged, never sealed and
  then rejected after delivery.

The same binary runs once per cluster with `scope: cluster` to read the
API server audit log (a Deployment on a control-plane node, with its own
cluster-scoped source, credential and producer `…-{cluster}`; RBAC: get
the `kube-system` namespace only). It has no node, inventory or kernel
collector; its records and heartbeats name the cluster incarnation and no
node. Audit requests bind to a target when their object is in one of the
target's namespaces or is such a namespace; requests on cluster-scoped
objects and non-resource requests bind only to targets with
`audit_cluster_scoped`. Its probe is a harmless `get` of `kube-system`
whose user agent carries a nonce; reading that entry back from the log
verifies the audit plane, and probe entries are never published.

## 9. Source semantics

- **Process**: `kernel_event` acquisition for exec/exit; `procfs_scan` (a
  process present when the collector started) is not an exec event. Exit
  status 0 is omitted by the source's encoding and recorded as 0 with the
  outcome known.
- **File**: minimum catalog — `open` (process-supplied path, return value),
  `permission_check` (kernel path, requested access, result), `rename`.
  Scoped by observation policy to configured paths; contents never
  collected. `rename` comes from `security_path_rename`, whose return is
  the security hook's decision only: the kernel checks permissions and
  renames afterwards (on e05-conv a rename into a 0555 directory failed
  with EACCES after the hook returned 0), so a zero return records the
  attempt with result `unknown` (`file_operation_outcome_not_observed`);
  a negative return is a refusal. Tetragon v1.7 reports a dentry as a
  path resolved from the host's root (on a nested node, the outer host's
  volume path); only its name is used, under the container-view parent.
- **Flow**: `socket_pre_nat` address view on both dataplanes, meaning
  what the socket held: the Service address under kube-proxy, the backend
  under Cilium's socket load balancing; a dual-stack listener holds IPv4
  peers as `::ffff:a.b.c.d`. Cilium datapath verdicts, if added, are a
  separate semantics. Tetragon times a
  return probe at the call's entry, so an `inet_csk_accept` record carries
  the time the (possibly long-blocking) accept was entered:
  `occurred_is_call_entry` marks it, the projection states
  `occurred_at_is_call_entry_lower_bound`, and the accept itself happened
  between `occurred_at` and `observed_at` (on e05-conv a listener entered
  at 15:50:00 accepted a connection at 17:36:18). Freshness uses the entry
  time, so such a record is never fresher than it can be shown to be; the
  connection's close and the peer's connect carry completion times. A
  non-blocking accept that finds no connection returns no socket
  (`AF_UNSPEC`) and is not an event. Attempts get their result from
  `tcp_set_state` (`SYN_SENT → ESTABLISHED`, or `SYN_SENT → CLOSE` for a
  failed attempt). State changes run in softirq and timer context, on
  behalf of whichever task is current — on e05-conv, whose nodes share
  one kernel, the server pod's transitions were reported on the client's
  node under the client's process — so a state change is attributed only
  by joining its socket cookie to the owner the agent observed at the
  socket's connect or accept (`owner_joined_by_cookie`,
  `socket_owner_joined_by_cookie`); a state change of a socket whose
  owner the agent did not observe is not published.
- **Logs**: CRI `timestamp stream tag message`; malformed lines kept whole
  with stream `unknown`. Each physical line is one `log_fragment` (a line
  longer than 64 KiB arrives in chunks; the last carries the digest of the
  whole line) with its file generation, offset and length; content is raw
  only and never projected. containerd splits a long line into `P`
  fragments of 16 KiB and a closing `F`; such a sequence becomes one
  derived `log_record` citing its fragments' evidence IDs, with the
  message's length and digest (sealed in the same local transaction as the
  fragments and the file cursor, so a crash cannot strand or repeat it); a
  single `F` line is its own message. Files are found from the inventory
  (`<root>/<namespace>_<pod>_<uid>/<container>/<restart>.log`, names
  checked against the Kubernetes grammars), never from log content, and
  attributed to that container instance; kubelet's rotated generations
  (`<restart>.log.<YYYYMMDD-HHMMSS>[.gz]`) are drained and recovered by the
  follower. The log plane's probe is a line the agent writes to its own
  container log, read back through the runtime's file.
- **Audit**: audit ID and stage kept; transport repeats deduplicated by
  (audit ID, stage); request URI, user agent and request/response objects
  are raw only. Default policy is metadata-level and never records Secret
  bodies. A request still at `RequestReceived` after 5 minutes of API
  server time is an `audit_stage_missing` gap (not when the policy omits
  the later stages). The authorization decision is annotated from
  `ResponseStarted` on, and a create's `RequestReceived` does not name the
  object yet. On Kubernetes 1.36 `kubectl exec` is a WebSocket upgrade:
  verb `get` on `pods/exec`, `101` at `ResponseStarted`. Rules count each
  request once, at the stage where its outcome is first known
  (`ResponseStarted` for a successful long-running request, otherwise its
  completion); a policy that omits `ResponseStarted` hides successful
  long-running requests from them.

## 10. Performance envelope

Frozen from the E05 qualification method: two workers; 100 process/flow
metadata events per second per worker plus 256 KiB/s CRI bytes per worker
for 10 minutes; reference budget 4 vCPU / 8 GiB per worker and for the
receiver. Objectives: p95 producer-observed → locally durable ≤ 500 ms;
p95 producer-observed → escalation ≤ 2 s; p95 occurrence → escalation
≤ 2.5 s for local process, file, flow and completed-log fixtures; a
1,000-event burst per worker settles within 10 s or is recorded as a
failed objective. EKS audit delivery is measured separately and is not
held to these objectives.

## 11. Authority

Sensor credentials submit records only. Observation policy belongs to the
operator. Existing gateway actions remain the only actions; a sensor
signal is evidence an external agent may cite under its standing grant,
subject to the platform's age, durability, impact and ownership checks.
Historic or unknown-time sensor evidence cannot satisfy a fresh-evidence
requirement.

## 12. Open items

Tracked in the qualification report: the Cilium fixture, flow tracepoint
and rename hook qualification, enrollment, actual AWS proof of the
CloudWatch adapter (KS-18; the adapter itself is exercised against a
test-only fixture), the full license inventory of the collector image,
and separate-kernel node qualification.

## 13. Amendments

- 2026-11-01: the sensor batch receipt's schema allows 500 results
  (section 4; found by the Q-01 diagnostic workload).
