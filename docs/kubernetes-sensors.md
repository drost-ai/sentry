# Kubernetes sensors: installation, privileges and lifecycle

Drost Sentry's Kubernetes sensors (E05) add process, file, flow, container
log, Kubernetes audit and pod inventory evidence to a target, next to the
HTTP evidence of its gateways. The evidence contract is
[e05-sensor-contract.md](e05-sensor-contract.md); this document is for the
operator and for a deployment agent acting for one.

What is installed:

- **Node agent** (`sentry-sensor`, a DaemonSet): follows the node's
  Tetragon export (process, file, flow), the container logs of bound
  namespaces (log) and the node's pods (inventory); attributes events to
  pod lifetimes; delivers sealed records to the platform under one sensor
  credential per node and target.
- **Audit agent** (the same image, `scope: cluster`, one replica on the
  API server's node): follows the API server audit log (audit); on EKS
  it reads the cluster's CloudWatch Logs group instead (see
  [EKS audit](#eks-audit-cloudwatch-logs)).

What is **not** installed or changed: Tetragon itself (the customer
installs it from upstream, pinned in
[deploy/sensor/tetragon-values.yaml](../deploy/sensor/tetragon-values.yaml);
inventory and license obligations in [dependencies.md](dependencies.md)),
its observation policies, the CNI, application images, admission
configuration and the API server's audit policy. The sensors hold no
Kubernetes write permission and no platform credential beyond their
sensor tokens.

## Prerequisites

- Linux nodes with Tetragon v1.7.1 running from the pinned values: JSON
  export at `/var/run/cilium/tetragon/tetragon.log`, metrics on port 2112
  (host network).
- Observation-only `TracingPolicy` objects for the planes you want
  (the plan refuses a configured policy that carries `Sigkill`,
  `Override`, `Signal` or `NotifyEnforcer`). File and flow need the
  operator's policies (for example `do_sys_openat2`,
  `security_file_permission` and `security_path_rename` scoped to the
  paths that matter; `tcp_connect`, `tcp_close`, `inet_csk_accept` and
  `tcp_set_state`). The process plane needs none.
- For audit: the API server writes a JSON audit log on a host path
  (`--audit-log-path`, `--audit-log-format=json`) under a policy you
  choose; keep a local copy of the policy for the profile.
- The sensor image of a verified release:
  `drost-sentry-sensor_VERSION_linux_ARCH.oci.tar` from the bundle, after
  `drostctl release verify -dir . -policy trust-policy.json`
  ([release artifacts](release-artifacts.md)). Push it to a registry the
  nodes pull from (for example `skopeo copy oci-archive:… docker://…`) or
  import it on each node (`ctr -n k8s.io images import`), and name it in
  the profile by the image's `manifest_digest` from
  `release-manifest.json` (`registry/drost-sentry-sensor@sha256:…`): the
  digest the node runs is then the one the signed manifest binds. The
  install kit (`deploy/sensor/`, the collector inventory and
  `clients/python/`) ships in the CLI archive.
- A Sentry platform reachable from the nodes over TLS, its admin token (to
  register sources and issue sensor credentials) and a reader or defender
  token with a grant on every target (to verify coverage).
- `kubectl` access as a cluster administrator for the installation itself,
  as a kubeconfig in JSON form:
  `kubectl config view --raw --minify --flatten -o json > kubeconfig.json`
  (client certificate or token users; credential helpers are not run).

## The profile

`drost.sentry.sensor-profile.v1`, a typed JSON document (unknown fields are
refused; no manifest, value or command can be expressed in it):

```json
{
  "format": "drost.sentry.sensor-profile.v1",
  "installation": "prod-eu",
  "kubernetes": {"kubeconfig": "kubeconfig.json", "context": "prod-eu-admin"},
  "platform": {"url": "https://sentry.internal:28490", "ca_file": "platform-ca.pem",
               "admin_token_file": "admin.token", "verify_token_file": "verify.token"},
  "namespace": "drost-sentry-sensor",
  "image": {"reference": "registry.example/sentry-sensor@sha256:…", "pull_policy": "IfNotPresent"},
  "tetragon": {"version": "v1.7.1", "export_dir": "/var/run/cilium/tetragon", "metrics_port": 2112,
               "policies": {"shop-file-observe": "file", "shop-net-observe": "flow"},
               "file_probe_dir": "/var/lib/shop-watch/probe"},
  "pod_log_root": "/var/log/pods",
  "audit": {"log_dir": "/var/log/kubernetes/audit", "log_file": "audit.log",
            "policy_file": "audit-policy.yaml", "apiserver_version": "v1.36.4",
            "node_selector": {"node-role.kubernetes.io/control-plane": ""}},
  "targets": [{"target": "shop", "namespaces": ["shop"],
               "planes": ["process", "file", "flow", "log", "inventory", "audit"]}],
  "node_selector": {"drost.ai/sensor": "on"},
  "state_file": "sensor-state.json"
}
```

`installation` names this sensor installation's objects (labels, cluster
role names, node state directories); the agents seal records under the
platform's own installation ID, which discovery reads from the platform's
capabilities and the plan binds. Token files must be owner-only. `file_probe_dir` must lie inside a path a
file policy watches (the agent writes its file probe there); without it
the file plane is reported available, never verified end to end.

## CloudWatch audit spool upgrades

Use the CLI and sensor image from the same verified release. For an
existing installation, update the profile to the new signed sensor image
digest and review a fresh `sensor plan`. Apply that plan with the existing
installation state, audit key Secret and spool volume. The audit Deployment
replaces its single Pod. It uses the same Secret key and reopens the same
encrypted spool and checkpoint.

The non-root audit Pod stages its projected spool key in a private
memory-backed volume before the agent starts. The key file has mode
`0600` and the agent mounts it read-only. A restored volume must retain
ownership by the audit user. The startup check restores owner-only modes
on the existing spool directory and database if the volume's group
setup changed them. Kubernetes and AWS identity projections keep their
ordinary lifecycle.

## Lifecycle

```sh
drostctl sensor validate -profile sensor.json
drostctl sensor discover -profile sensor.json            # read-only facts
drostctl sensor plan     -profile sensor.json -out plan.json   # review it
drostctl sensor apply    -profile sensor.json -plan plan.json
drostctl sensor verify   -profile sensor.json
drostctl sensor status   -profile sensor.json
drostctl sensor rotate   -profile sensor.json
drostctl sensor remove   -profile sensor.json -confirm
drostctl sensor purge-keys -profile sensor.json -confirm   # after remove, when the node spools are not needed
```

Verification defaults to three minutes for ordinary profiles and eight
minutes for CloudWatch audit profiles, which require five stable minutes
of audit evidence. An explicit `-timeout` takes precedence.

- **discover** reads the cluster incarnation (API server CA fingerprint and
  `kube-system` UID), the API server version, the nodes the node selector
  picks (kernel, runtime) and those it leaves without coverage, Tetragon
  DaemonSets and images, the configured observation policies, pod
  security labels and the ownership of every object a plan would touch.
- **plan** lists the sources it registers (one per node and target for the
  node planes, one per target for audit), the Secrets by name (tokens and
  spool keys are created at apply and never appear in a plan, a state file
  or a log), the generated objects, the recorded objects the profile no
  longer generates (`deletes`; never the namespace or a spool key) and
  warnings, and binds them, with every
  object's and Secret's ownership and UID, by a digest. A producer name
  (`sn-<node>-<suffix>`, `sa-<cluster>-<suffix>`) is also its sensor
  principal's name and Secret key; the suffix digests the installation,
  the cluster incarnation, the target, the record kinds and the target's
  incarnation, so two targets or installations never share one. Ownership
  is read as metadata only (a Secret's data is never read to plan). An
  object refuses the plan when another owner has it, when it replaced an
  object the state recorded (another UID), or when it carries this
  installation's labels (`app.kubernetes.io/managed-by=drostctl`,
  `drost.ai/installation=<installation>`) but the state never recorded it.
- **enrollment.** Node agents never receive a credential from drostctl.
  Apply registers an enrollment binding named after the installation with
  the cluster's service-account issuer and keys (read by discover from the
  API server's `/.well-known/openid-configuration` and `/openid/v1/jwks`;
  a key rotation by the cluster shows up as plan drift, and applying the
  new plan registers the new keys) and the node agents' service account.
  Each node agent exchanges its pod's projected token for its own node's
  credentials (see the contract, section 6). Kubernetes 1.30 or later is
  required (projected tokens name their node). Installations applied
  before enrollment recorded a Secret of every node's tokens; the next
  apply deletes it.
- **apply** recomputes the plan and refuses any difference from the
  reviewed digest (drift: a node joined, a policy changed, the profile
  changed, an object was created, replaced or deleted since the review).
  It takes the installation's lock, records the operation in the state
  file before its first side effect and every result after it, then
  registers the sources, reuses or rotates an existing principal only when
  it is that very source's sensor credential, issues missing credentials
  into the Secrets, creates spool keys once (never replaced: a removal
  keeps them and a reinstall adopts them), creates
  absent objects create-only and updates owned ones with server-side apply
  (field manager `drostctl-sensor`) conditioned on their recorded UID,
  deletes the `deletes` (UID-checked, confirming they are gone) and
  retires sources the plan no longer has (and revokes their credentials;
  their records stay). The state file keeps the previous plan.
- **Interrupted operations.** Every change is recorded before it is made
  (`operation` in the state file, with the step in flight); a request that
  got no definite answer is recorded with its outcome unknown and resolved
  by the object's labels next time. Plan and apply again to resume (the
  credentials and keys already created are kept), or remove to undo.
  Lifecycle commands that change anything hold an exclusive lock next to
  the state file; a second one fails instead of interleaving.
- **verify** passes only when the DaemonSet and Deployment (the very
  objects recorded, by UID) run their current generation everywhere and
  every planned source states each of its planes covered with evidence
  produced **after the last apply or rotation**: a heartbeat since then,
  and a probe verified since then where one exists (process, flow, log,
  audit, and file with `file_probe_dir`); planes without a probe must be
  available. Then each plane must **hold** that for a window (60 s, longer
  than one 30 s loss and staleness interval; 5 minutes for audit read from
  CloudWatch) with a heartbeat, and a probe where one exists, stated inside
  it. The window starts over on any loss (a gap record, lost events, loss
  of unknown extent), degradation, rollout step or agent restart (another
  pod, or a container restart; verify lists the installation's pods). A
  source's times are compared only with its own earlier times; the window
  is measured on drostctl's clock. The result's `status` is `healthy`
  (every plane held its window), `partial` (every plane reports with
  fresh evidence, but some are degraded or kept restarting their windows:
  a noisy shared-kernel fixture stays partial and is never called healthy
  after a short quiet gap) or `unverified`; only `healthy` exits 0. Allow
  `-timeout` for the rollout, a probe interval (60 s on nodes) and the
  window: the default 3 minutes suits node planes; CloudWatch audit needs
  more. Running pods, or coverage the previous agents earned, never pass;
  the output names each plane with the platform's reason (export
  unreadable, permission denied, stale, lost events, no probe since the
  change, …) and, for a plane still in its window, how long it has held
  and what last restarted it. `status` prints one reading (`snapshot`).
- **rotate** checks that every recorded credential is its source's sensor
  principal and that the recorded Secrets and workloads are still the
  recorded objects before anything changes, then issues a new audit-agent
  credential into its Secret and rolls the agents (a pod-template stamp
  under its own field manager), each write conditioned on the recorded
  UID. Node agents hold no credential file: each new pod enrolls, which
  rotates its node's credentials, once its node's old pod has been silent
  for 30 s (a replaced pod is fenced for good). Old tokens stop working at
  once; records sealed meanwhile wait in the agents' encrypted spools and
  are delivered after the roll.
- **upgrade** is a new image digest in the profile: plan, review, apply.
  The DaemonSet rolls one node at a time; producers, spools and
  checkpoints are kept, so delivery resumes where it stopped.
- **rollback** is the previous profile, planned and applied again; the
  state file keeps the previous plan for comparison.
- **remove** (with `-confirm`; without it, it prints what it would delete
  and keep) asks for the deletion of exactly the recorded objects, each
  only while its UID still matches, and confirms they are gone before it
  retires the sources and revokes the credentials. An accepted deletion
  is not a finished one (finalizers, background deletion): while any
  object remains, remove keeps the sources, credentials and state and
  fails, and running it again resumes (`-wait`, default 2 minutes, keeps
  confirming). Kept: all evidence on the platform; the **namespace**,
  which may hold objects the installation does not own (delete it
  yourself once it holds nothing you need); the agents' state
  directories on the nodes (`/var/lib/drost-sentry/sensor-<installation>[-audit]`,
  holding spools and checkpoints); and the **spool key Secrets**
  (`sentry-sensor-spool-key`, `sentry-sensor-audit-spool-key`) those
  spools are sealed with. Records still in a spool when its agent stopped
  are not delivered (their credentials are revoked): a reinstall's agents
  quarantine them and state their loss. The state file is archived
  (`<state>.removed-<time>`) and replaced by a removed state that records
  the kept namespace and keys.
- **purge-keys** (with `-confirm`; without it, it prints the keys it would
  delete) deletes a removed installation's kept spool keys, each only
  while its UID still matches (a key replaced by another object is left
  alone), and confirms they are gone. Records still in the nodes' spools
  can then no longer be opened: if the installation is reinstalled there,
  its agents quarantine them unread and state their loss with their count.
  It refuses an installation that is applied (its agents use the keys).
  The state directories on the nodes are yours to delete once you no
  longer need them.
- **reinstall** after a removal is plan and apply with the same profile:
  removed sources' names are never reused, so each target takes its next
  incarnation (new producer names; old records keep theirs), and the kept
  spool keys are adopted, so the retained spools stay readable. A node
  agent that finds records sealed under a target's previous producer in
  its spool quarantines them (sealed, with what opens them; never
  delivered under the new producer), records a notice of their loss in
  the same local transaction, states it as a loss of known count
  (`export_loss`) at every start until the gap record is sealed, and
  starts the new producer's own epoch; the same happens when a target's
  planes change (contract, section 8).

## Privileges

The node agent (DaemonSet, every selected node incl. control-plane nodes):

| | |
| --- | --- |
| Kubernetes RBAC | `get` nodes; `list`, `watch` pods; `get` the `kube-system` namespace (cluster incarnation) |
| Host paths | Tetragon export directory (read-only); `pod_log_root` (read-only, when the log plane is on); `/var/lib/drost-sentry/sensor-<installation>` (its spool and checkpoints) |
| Process | user 0 (the export and container logs are root-owned `0600`/`0640`), all capabilities dropped, no privilege escalation, read-only root file system, `RuntimeDefault` seccomp, no host network or PID namespace |
| Network | the platform URL (TLS, verified against `platform.ca_file`); Tetragon's metrics on the node's IP |
| Credentials | none on disk or in a Secret: it enrolls with a projected service-account token (audience `drost-sentry`, 10-minute lifetime, renewed by the kubelet) and holds its own node's sensor credentials in memory; the spool key Secret (mode `0400`) |
| Resources | requests 50m CPU / 64 MiB, limits 500m / 256 MiB, `GOMEMLIMIT` 200 MiB; spool quota 256 MiB under the state directory. Memory scales with the node's running containers in bound namespaces (a finished container's log is released once read) |

The audit agent (one replica on the API server's node): RBAC `get` the
`kube-system` namespace only; host paths: the audit log directory
(read-only) and its state directory; the same process restrictions.

Neither agent can change cluster state: a removed permission shows up as
a named limit, not a silent gap — RBAC denial of the pod watch reports the
inventory plane `denied`; an unreadable export or log reports the plane
`unavailable` with the error; missing probes report planes available, not
verified. Nodes outside `node_selector` (and Fargate-style nodes, which
run no DaemonSets) have no node source: kernel, log and inventory
coverage are absent for them, and HTTP evidence from the gateways is
unaffected.

Pod security: hostPath volumes and user 0 need the namespace to admit the
`privileged` Pod Security level; the plan reports the namespace's labels.

## EKS audit (CloudWatch Logs)

On EKS the API server's audit log is not on any node: EKS delivers audit
events to the cluster's CloudWatch Logs group `/aws/eks/<cluster>/cluster`
(streams `kube-apiserver-audit-*`). The audit agent then reads that group
instead of a file, with a read-only role; nothing else changes for the
target (records, coverage, signals).

Operator tasks, outside `drostctl` (the policy for the identity that does
them is [eks-audit-install-policy.json](../deploy/sensor/iam/eks-audit-install-policy.json)):

1. Enable the cluster's `audit` log type (EKS control plane logging) and
   set the log group's retention to at least a day (the reader re-reads
   an overlap window and must find a restarted agent's checkpoint still
   in range).
2. Create the reader role `drost-sentry/<cluster>-audit-reader` with
   [eks-audit-runtime-policy.json](../deploy/sensor/iam/eks-audit-runtime-policy.json)
   (`logs:FilterLogEvents` on that one log group; no other action, no
   `Resource: "*"`) and either the IRSA trust policy
   [eks-audit-irsa-trust-policy.json](../deploy/sensor/iam/eks-audit-irsa-trust-policy.json)
   (bound to the `sentry-sensor-audit` service account of the sensor
   namespace) or the Pod Identity trust policy
   [eks-audit-pod-identity-trust-policy.json](../deploy/sensor/iam/eks-audit-pod-identity-trust-policy.json)
   with an association for that service account.
3. Create a PersistentVolumeClaim in the sensor namespace for the audit
   agent's spool and checkpoint (or pin it with `node_selector`).

The profile's `audit` section then names the group instead of a file:

```json
"audit": {"apiserver_version": "v1.33.5-eks-113cf36",
          "cloudwatch": {"region": "eu-west-1", "log_group": "/aws/eks/prod-eu/cluster",
                         "credentials": "web_identity",
                         "role_arn": "arn:aws:iam::111122223333:role/drost-sentry/prod-eu-audit-reader",
                         "state_claim": "sentry-audit-state",
                         "overlap_seconds": 600, "max_requests_per_second": 1}}
```

`credentials` is `web_identity` (IRSA: the service account is annotated
with `role_arn`) or `container` (EKS Pod Identity: no annotation; the
association supplies the role). The rendered audit agent runs as a
non-root user with no host path, no control-plane toleration and its
tokens and spool key readable by its group only. It needs egress to the
regional CloudWatch Logs endpoint (or `endpoint`, an https VPC or FIPS
endpoint) and, for IRSA, to STS.

What the evidence means:

- **Delayed, best-effort delivery.** AWS delivers control-plane logs
  within minutes and makes no completeness promise. Each record keeps the
  API server's stage time (`occurred_at`), CloudWatch's ingestion time
  (`provider_available_at`) and the agent's receipt (`observed_at`)
  apart; the local-sensor latency objectives do not apply to EKS audit,
  and verification of the audit plane through the probe lags by the
  delivery delay.
- **Loss is never known.** The provider reports no loss, so the audit
  plane always states `loss_uncertain`. Each poll re-reads the last
  `overlap_seconds` (default 600) and drops provider events already
  delivered by their event IDs; an event delivered later than the overlap
  after its time is stated as a `transport_loss` gap of unknown count when
  one is seen; requests with no later stage within 5 minutes plus the
  overlap are `audit_stage_missing` gaps.
- **Checkpoint after durability.** The reader's position is committed with
  the records it produced in one local transaction; a restart re-reads the
  overlap and records nothing twice.
- **Budget.** Every `FilterLogEvents` attempt (retries included) counts
  against `max_requests_per_second` (default 1, at most 5). The account's
  `FilterLogEvents` quota is shared by every caller in the region; check
  it in Service Quotas. Throttling backs off with jitter and is stated in
  the plane's reason; a refusal makes the plane `denied` with AWS's error
  type, a missing group `unavailable`.
- **Cost inputs.** CloudWatch charges for ingesting and storing the audit
  log (the cluster's logging choice) and AWS's request pricing applies to
  the reader's calls; the request count is bounded by the budget above.
  Measured request counts and delays come from KS-18, not from this
  repository's fixture.

The adapter is exercised against a test-only CloudWatch fixture
(signatures, pagination, throttling, late and repeated events, restart);
it is **unqualified** on AWS until the authorized EKS run (KS-18):
`evidence.eks_audit_cloudwatch` in `/v1/capabilities` says so.

The provider check for that run reads only, and only inside the owner's
written authorization record (`drost.sentry.e05-eks-authorization.v1`,
template [e05-eks-authorization.example.json](e05-eks-authorization.example.json)):
the account, region and cluster, the cluster's audit group, one other
group of the account the reader role must not read, the reader role, a
window of at most 24 hours, the polling and overlap minutes, and request,
rate, time and spend bounds (at most 10,000 requests, 5 per second, 120
minutes and 20 USD), named by the owner who approved it. The runner
refuses a record that is incomplete, out of bounds or outside its window,
and meters **every** HTTP request it sends (CloudWatch Logs, STS, the
credentials endpoint; retries and pagination included) before sending
it: only the authorized hosts, reads (`FilterLogEvents` on the two
groups, STS `GetCallerIdentity` and `AssumeRoleWithWebIdentity`) and
bounds; a refused request is never sent. From a host or pod holding the
reader role, with the cluster's kubeconfig:

```sh
SENTRY_E05_EKS_AUTHORIZATION=authorization.json SENTRY_E05_EKS_REPORT=eks-audit-run.json \
SENTRY_E05_EKS_KUBECONFIG=eks-kubeconfig.json \
  go test ./internal/sensor/cloudwatch -run TestEKSAuditProviderRun -count=1 -v
```

It checks that the credentials are the authorized role of the authorized
account (`GetCallerIdentity`) before any read, that the other group is
refused, then reads one absent ConfigMap through the API server (its
marker: nothing is created) and polls with the production reader
(restarting it from its checkpoint halfway). It passes only when that
marker arrived as an audit event, and the settled re-scan (the polled
time minus the overlap) holds the marker and no event the polling never
delivered. Provider and receipt delays, request, throttle and spend
counts go to the report, which is kept on failure too; no credential or
event content is written.

## Outages and limits

When the platform is unreachable each agent keeps sealing records into its
encrypted spool (256 MiB quota) and delivers them in order when it returns;
coverage shows the sources `stale` meanwhile. Measured on a nested kind
fixture (KS-15): at the qualification envelope (~370 records/s per node) a
spool fills in about 4–5 minutes; the platform then drains at about 1.8
times the arrival rate (its per-record commit cost bounds it), so recovery
took about 1.3–2 times as long as the outage, and at most about 8 minutes
once a spool was full.

A full spool pauses the node's sources instead of dropping records. What
happens upstream then is the sources' own retention: Tetragon keeps
`exportFileMaxBackups` × `exportFileMaxSizeMB` of export (5 × 10 MB in the
pinned values, about two minutes at that rate) and kubelet keeps
`containerLogMaxFiles` × `containerLogMaxSize` per container (5 × 10 MiB by
default). Anything rotated out before the agent reads it is lost and stated
as a `log_unread_generation_lost` gap of unknown size on the affected plane;
the plane shows `degraded: local spool full: source paused (backlog)` while
paused. Larger export and log retention, or a larger spool quota, extend how
long an outage can last without loss.

A collector restart is a gap: the agent states `collector_restart` on the
process, file and flow planes, from when it last saw the previous Tetragon
until the new one started. That holds when the agent was restarted at the
same time (a rollout, a node reboot): the collector it last saw is kept in
its spool. After a restart Tetragon may not associate events of processes
that were already running with their pods; its export drops them, which
the agent states as `enrichment_failed` gaps of unknown size. On the kind
fixtures (KS-19), after Tetragon restarted while the agents were being
replaced, two nodes' file and flow planes stayed `degraded: no probe
verified since the change` (the probes come from the agent's own running
process; process probes, which are new executions, still arrived), and
`drostctl sensor rotate`, which restarts the agents, cleared it. Re-run
`drostctl sensor verify` after any Tetragon restart.

Tetragon's memory grows with its process cache (`processCacheSize`, up to
65,536 entries), which grows with the node's process churn. On the kind
fixtures, where each Tetragon sees every process of the shared host
kernel, the cache held about 61,000 entries after seven hours with a
~340 MB heap, and with Go's default GC headroom Tetragon reached its 1 GiB
limit and was killed on all three nodes of one cluster at once (the
kernel's OOM kill; nested kind reported it to the kubelet as `Error`, exit
137). The pinned values set `GOMEMLIMIT=768MiB` under that limit: with it,
150,000 host executions in five minutes filled every fixture node's cache
(58,000–65,536 entries) and Tetragon peaked at 395–476 MiB. Keep the limit,
`GOMEMLIMIT` and the cache size sized together.

Node sensors write many more records than HTTP capture: at that envelope
(~750 sensor records/s) a catalog grows tens of gigabytes an hour, so the
catalog backend is part of the supported profile:

- **Development profile: the bbolt catalog.** The envelope met its
  objectives while the catalog fitted in the host's memory and missed
  them once it outgrew it (commits slowed about fourfold). The platform
  enforces this: once the catalog's live data passes
  `sensor_catalog_limit_bytes` (platform configuration; default 75% of
  the memory the platform process may use: the host's memory, or the
  cgroup memory limit on the process or an ancestor cgroup when lower, as
  in a container, since a container's view of host memory is no budget)
  it refuses sensor batches (`service_unavailable`, naming the limit),
  the agents keep them in their spools and coverage shows the outage;
  HTTP evidence is unaffected. `/v1/health` reports the catalog's live
  and on-disk size, commits, the limit and what it was derived from, and
  turns `degraded` past it; the platform logs the limit at start.
- **PostgreSQL catalog with retention: not yet a qualified sensor-scale
  profile.** On the qualification host at the envelope (~744 sensor
  records/s within each 10-minute window, ~550/s on average) the catalog's
  single writer was ~81% busy at 413219f. Retention used 58% of it and
  retired only ~375 records/s, the catalog grew ~11 GB/h, and durability
  or detection missed its objective. Retention's bookkeeping has changed
  since (the lead's Q-01 decision; contract section 10.2 of the E03
  custody contract):
  - A record with nothing outside the catalog to remove (every sensor
    record) expires in the transaction that selects it, its derived data
    too when due: two intent rows instead of five, with no planned or
    dispatched steps.
  - Retention transactions keep to a writer budget.
  - HTTP ingest reads each batch's rows together.

  The local fixtures measure 12 instead of 27 catalog keys written per
  expired record. Live, on the qualification host, the catalog's single
  writer still saturates at the envelope rate. Under load retention
  expires ~220 records/s, and ~1,000/s when ingest is quiet (see the
  qualification report). Size sustained sensor ingest on PostgreSQL to
  what retention retires on your host: `/v1/health` reports retention's
  completed expiries and writer time. Or let retention catch up in quiet
  periods.

## Conformance check

`clients/python/conformance/e05_conformance.py` checks an installation
end to end with ground truth (standard library Python and `kubectl`). In
one bound namespace it creates harmless busybox pods of its own (label
`e05-conformance=<run>`) on two nodes, performs known actions and reads
the evidence back through the public API only:

- process exec and exit with status 0 and 3, sharing their exec IDs;
- a scratch-file write, read, refused read (EACCES) and rename under a
  directory the file policy watches;
- cross-node, Service (pre-NAT view) and same-node connections and the
  server's accepts (a dual-stack listener holds IPv4 peers as
  `::ffff:a.b.c.d`);
- container log bytes accounted exactly across kubelet rotations,
  including a long line split into partial fragments;
- a pods/exec request, a Secret read and a RoleBinding change in the
  audit plane;
- nothing from a pod in an unbound namespace; inventory revisions of
  every bound pod;
- residue: unique markers written into a Secret value, a process argument
  and a log line appear in no projection and no agent log, and are in raw
  custody (one audited raw read as the control). `--sensor-namespace`
  names where the agents run.

```sh
python3 clients/python/conformance/e05_conformance.py --platform https://sentry.internal:28490 \
  --ca platform-ca.pem --token verify.token --target shop --namespace shop --other-namespace sandbox \
  --node-a node-1 --node-b node-2 --scratch /var/lib/shop-watch/probe --kubeconfig kubeconfig.json \
  --environment "<cluster, runtime, CNI, kernel>" --report conformance.json
```

It changes nothing it did not create and prints the cleanup command for
its own objects; the report holds identifiers, counts and times only. On
nested nodes that share a kernel (kind) it proves the event paths on a
real kernel and runtime, not node isolation or reboot.

## For a deployment agent

A deployment agent (a person or an automated assistant acting for the
operator) follows the same commands and must not:

- edit generated objects or apply manifests by hand (apply refuses drift;
  a plan is the only input);
- install, upgrade or reconfigure Tetragon, its policies, the CNI, the API
  server or admission without the owner's separate decision;
- copy tokens or spool keys out of their Secrets, or put them in plans,
  tickets or chat;
- delete anything except through `drostctl sensor remove -confirm` or
  `drostctl sensor purge-keys -confirm` after showing its dry-run output
  to the owner.

Qualification or provider runs need the owner's written authorization
naming the cluster (context and API server), the namespaces and resources
that may be created, the cost and time bounds, and the cleanup scope —
for example:

```json
{"authorization": "sensor qualification", "cluster": "<context> @ <server>",
 "create": ["namespace drost-sentry-sensor", "ClusterRole/Binding drost-sentry-sensor-*", "sensor sources of target <t>"],
 "limits": {"nodes": 3, "hours": 8, "spend": "none"},
 "cleanup": "drostctl sensor remove -confirm, then purge-keys -confirm and the node state directories", "approved_by": "<owner>", "on": "<date>"}
```
