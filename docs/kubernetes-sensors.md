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
  API server's node): follows the API server audit log (audit).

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

## Lifecycle

```sh
drostctl sensor validate -profile sensor.json
drostctl sensor discover -profile sensor.json            # read-only facts
drostctl sensor plan     -profile sensor.json -out plan.json   # review it
drostctl sensor apply    -profile sensor.json -plan plan.json
drostctl sensor verify   -profile sensor.json -timeout 3m
drostctl sensor status   -profile sensor.json
drostctl sensor rotate   -profile sensor.json
drostctl sensor remove   -profile sensor.json -confirm
```

- **discover** reads the cluster incarnation (API server CA fingerprint and
  `kube-system` UID), the API server version, the nodes the node selector
  picks (kernel, runtime) and those it leaves without coverage, Tetragon
  DaemonSets and images, the configured observation policies, pod
  security labels and the ownership of every object a plan would touch.
- **plan** lists the sources it registers (one per node and target for the
  node planes, one per target for audit; a producer name carries a tag of
  its record kinds, so another kind set is another producer), the Secrets
  by name (tokens and spool keys are created at apply and never appear in
  a plan, a state file or a log), the generated objects and warnings, and
  binds them with a digest. An existing object the installation does not
  own (labels `app.kubernetes.io/managed-by=drostctl`,
  `drost.ai/installation=<installation>`) refuses the plan.
- **apply** recomputes the plan and refuses any difference from the
  reviewed digest (drift: a node joined, a policy changed, the profile
  changed). It registers the sources, keeps existing credentials and
  issues missing ones into the Secrets, creates spool keys once (never
  replaced), applies the objects with server-side apply (field manager
  `drostctl-sensor`), retires sources the plan no longer has (and revokes
  their credentials; their records stay) and records every object's UID
  and the previous plan in the owner-only state file. Interrupted? Run
  the same apply again: it converges.
- **verify** passes only when the DaemonSet and Deployment run their
  current generation everywhere and every planned source states each of
  its planes covered with evidence produced **after the last apply or
  rotation**: a heartbeat since then, and a probe verified since then
  where one exists (process, flow, log, audit, and file with
  `file_probe_dir`); planes without a probe must be available. Running
  pods, or coverage the previous agents earned, never pass; the output
  names each failing plane with the platform's reason (export unreadable,
  permission denied, stale, lost events, no probe since the change, …).
- **rotate** issues new sensor credentials, replaces the tokens in the
  Secrets and rolls the agents (a pod-template stamp under its own field
  manager). Old tokens stop working at once; records sealed meanwhile wait
  in the agents' encrypted spools and are delivered after the roll.
- **upgrade** is a new image digest in the profile: plan, review, apply.
  The DaemonSet rolls one node at a time; producers, spools and
  checkpoints are kept, so delivery resumes where it stopped.
- **rollback** is the previous profile, planned and applied again; the
  state file keeps the previous plan for comparison.
- **remove** (with `-confirm`; without it, it prints what it would do)
  deletes exactly the recorded objects, each only while its UID still
  matches, retires the sources and revokes the credentials. Kept: all
  evidence on the platform and the agents' state directories on the nodes
  (`/var/lib/drost-sentry/sensor-<installation>[-audit]`, holding spools
  and checkpoints; delete them yourself if the installation will not
  return).

## Privileges

The node agent (DaemonSet, every selected node incl. control-plane nodes):

| | |
| --- | --- |
| Kubernetes RBAC | `get` nodes; `list`, `watch` pods; `get` the `kube-system` namespace (cluster incarnation) |
| Host paths | Tetragon export directory (read-only); `pod_log_root` (read-only, when the log plane is on); `/var/lib/drost-sentry/sensor-<installation>` (its spool and checkpoints) |
| Process | user 0 (the export and container logs are root-owned `0600`/`0640`), all capabilities dropped, no privilege escalation, read-only root file system, `RuntimeDefault` seccomp, no host network or PID namespace |
| Network | the platform URL (TLS, verified against `platform.ca_file`); Tetragon's metrics on the node's IP |
| Secrets | its own sensor tokens and spool key (mode `0400`) |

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

## For a deployment agent

A deployment agent (a person or an automated assistant acting for the
operator) follows the same commands and must not:

- edit generated objects or apply manifests by hand (apply refuses drift;
  a plan is the only input);
- install, upgrade or reconfigure Tetragon, its policies, the CNI, the API
  server or admission without the owner's separate decision;
- copy tokens or spool keys out of their Secrets, or put them in plans,
  tickets or chat;
- delete anything except through `drostctl sensor remove -confirm` after
  showing its dry-run output to the owner.

Qualification or provider runs need the owner's written authorization
naming the cluster (context and API server), the namespaces and resources
that may be created, the cost and time bounds, and the cleanup scope —
for example:

```json
{"authorization": "sensor qualification", "cluster": "<context> @ <server>",
 "create": ["namespace drost-sentry-sensor", "ClusterRole/Binding drost-sentry-sensor-*", "sensor sources of target <t>"],
 "limits": {"nodes": 3, "hours": 8, "spend": "none"},
 "cleanup": "drostctl sensor remove -confirm, then the node state directories", "approved_by": "<owner>", "on": "<date>"}
```
