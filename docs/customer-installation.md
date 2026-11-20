# Installing Drost Sentry in front of a Compose application

This guide installs the customer Compose preview
([preview contract](preview-contract.md)) in front of an existing web
application that runs under Docker Compose, then covers day-to-day
operation. Every step is a `drostctl` command whose effect is shown before
it happens; nothing needs a source checkout, a maintainer or a command not
listed here. A deployment agent follows the same steps with
[the deployment-agent runbook](deployment-agent-runbook.md); every profile
field is in [the profile reference](customer-profile-reference.md).

What you get: clients reach your application through an independent TCP
front door and the Sentry gateway, which terminates TLS with your
certificate, captures every HTTP exchange into encrypted local custody and
enforces the controls your agents apply under standing grants. A
pre-staged restoration path lets you serve clients if Sentry fails.

## Before you start

**Host.** Eligible: Linux with Docker Engine 27.3.1 or later (below 30)
and Compose v2.24.2 or later (below 3), linux/amd64 (primary) or
linux/arm64; at least 2 CPUs, 4 GiB memory and 20 GiB free disk for
Sentry and its state, beyond what your application needs. Eligible is not
tested: the only combination independently accepted for this preview
is linux/amd64, Ubuntu 22.04.3, Docker Engine 27.3.1, Compose
2.24.2. linux/arm64 is built but not qualified on any Linux host, and
other eligible versions and distributions are unqualified until a
recorded run covers them; see the [support matrix](support-matrix.md).
`drostctl discover` reports where your host stands. Docker Desktop and
emulated platforms run for development only and never back a support
claim.

**Your application.** One Compose project with one HTTP service that
listens in plaintext on its Compose network (Sentry must be the first TLS
terminator and HTTP parser; an application terminating TLS itself is not
supported). Its Compose files and the directory you run them from. The
DNS name clients use and the port in their URLs.

**Inputs you provide** (nothing else is assumed):

| Input | Why | Where it goes |
| --- | --- | --- |
| The release directory and a trust policy obtained separately from the download ([release artifacts](release-artifacts.md#trust-policy)) | Only a verified release runs | `release.dir`, `release.trust_policy` |
| The TLS certificate, its key (mode 600) and the CA that issued it, covering the hostname. `local_ca` instead creates a labeled test CA for evaluation | Sentry presents your certificate; probes and `verify` trust the issuing CA | `tls.*` |
| If clients must present certificates: the client CA, and for `require` a client certificate and key that CA accepts, presented by Sentry's own verification probes | Client authentication is preserved on every path | `tls.client_auth`, `tls.client_ca_file`, `tls.probe_client_*` |
| An operator restoration key pair: `drostctl emergency keygen -key operator.key -public operator.pub`. Keep `operator.key` offline with the people who may restore traffic; only `operator.pub` goes into the profile | Emergency restoration works when Sentry is down | `front_door.operator_keys` |
| Capture-failure policy: `availability_preferred` (forward uncaptured, recorded as a capture gap) or `evidence_required` (reject with a Sentry 503) when the gateway cannot keep evidence | Your choice; neither opens the restoration path | `gateway.capture_failure_policy` |
| The catalog: `bbolt` (default) or PostgreSQL run by the installation from the pinned image | Evidence index and state | `catalog` |
| For an offline host: a dependency cache made on a connected host (`drostctl deps fetch`) | PostgreSQL image without registry access | `dependencies` |
| An owner (person or team) for this customization | Responsibility for the profile | `owner` |

**Permissions.** A user allowed to run `docker` (on Linux this is
equivalent to root on the host; Sentry adds no other privilege), write
access to the state directory you choose, and, for cutover, to your
application's Compose files. No `sudo`, kernel module, host networking or
privileged container is used. Network access is needed only to pull the
PostgreSQL image upstream (if you choose it and are not offline).

**Time.** The preview's goal is 30 minutes from a ready host to a verified
platform action, with at most 10 minutes of your active work.

## 1. Verify the release

Bootstrap the CLI and verify the release before anything from it runs
([release artifacts](release-artifacts.md#verify-and-install)):

```sh
drostctl release verify -dir RELEASE_DIR -policy trust-policy.json -arch all
```

The report states the class (an evaluation `local-test` bundle is not an
official release), the builder, the build provenance and what the
signature proves. `install prepare` verifies and loads the images again
itself.

## 2. Discover

```sh
drostctl discover -project YOUR_COMPOSE_PROJECT -json
```

Read-only. It reports the host (Docker and Compose versions, host class,
architecture, capacity), whether the host meets the contract
(`eligible_unqualified`, `development_only` or `ineligible`), where it
stands in the [support matrix](support-matrix.md) (`support`: the tested
tuple it matches, or eligible and unqualified), your project's
services, networks and published ports, any existing Sentry installation,
and diagnostics with a code, a message and a repair. Fix every
`unsupported` or `error` diagnostic first; there is no fallback topology.

## 3. Draft and review the profile

```sh
drostctl profile draft -project YOUR_COMPOSE_PROJECT -installation shop -owner "platform team" \
  -hostname shop.example.com -release RELEASE_DIR -trust-policy trust-policy.json \
  -operator-key operator.pub -tls-source files -tls-cert shop.crt -tls-key shop.key -tls-ca issuing-ca.pem \
  -capture-policy evidence_required -listen 0.0.0.0:443 -out customer-profile.json
```

The draft prints where every value came from (discovered, chosen,
default or adapter) and what to confirm, and refuses rather than guessing
(several services without `-service`, several networks without
`-network`, a TLS-terminating port, a certificate that does not cover the
hostname, a missing choice). Review the profile, in particular the
`target` routes and protected routes (the adapter's presets, or yours),
the `clients` grants (an `install-verifier` used by `install verify`, and
`agent` for your external agent), then:

```sh
drostctl profile validate -profile customer-profile.json
```

## 4. Plan and prepare

```sh
drostctl install plan -profile customer-profile.json -out plan.json
drostctl install prepare -profile customer-profile.json -plan plan.json
```

The plan shows the release and its class, the adapter, the application
integration, the front door placement and ports, TLS, the Compose projects
and what they own, join or leave untouched, the privileges used, the
pinned third-party components and how they are acquired, the steps, the
expected downtime (none before cutover), coverage limits and standing
grants. `prepare` runs only the reviewed plan: it verifies and loads the
release, runs a canary gateway of a changed release, acquires
dependencies, writes state, starts the front door (staging and control
ports only) and the runtime, reconciles principals, target configuration
and grants, and verifies the path through the staging port. Client traffic
does not move. Every step is checkpointed: after an interruption, run the
same command again. The plan also shows the host's standing against the
preview contract. Before its first step, `prepare` checks the host again
(platform, Docker and Compose versions, CPUs, memory and free disk): a
host that is not eligible is refused for a first installation with each
reason, before any image is loaded or pulled and before your application
is touched; an existing installation on a host that has become
ineligible (for example, less free disk) gets a warning and continues, so
it can still be repaired or rolled back.

## 5. Application change and cutover

```sh
drostctl install app-change -profile customer-profile.json -out change.json
drostctl install cutover -profile customer-profile.json -plan plan.json -app-change change.json
```

`app-change` computes the one change Sentry needs in your files, removing
the service's published HTTP port, bound to their digests and checked
with `docker compose config`; review the diff. Both this plan and the
installation plan bind, by digest only (resolved values can be secrets),
your Compose files, your project directory's `.env` file and the
service's configuration as `docker compose config` resolves it, which
includes `env_file` contents and variables exported in the shell you run
drostctl from. Changing any of them before cutover, or running cutover
from a shell with different values, refuses the reviewed plans: review
fresh ones. Make the adapter's
application settings yourself (for example Gitea's `ROOT_URL`, ntfy's
`NTFY_BASE_URL`: links must use `https://` and the client hostname). If
you prefer to edit your files yourself, pass `-app-change manual`.
`cutover` applies the change, recreates only your service, opens the
front door's client listener and verifies the path and that no published
port remains; on any failure it restores your files byte for byte and the
prior exposure. `install revert-cutover` does the same on request.

Before the first of your files is written, drostctl keeps a copy of each
file it will change and records the change in
`STATE_DIR/app-change/journal.json`, so a failure or interruption at any
later point can be undone: `revert-cutover` (or `remove
-restore-application`) restores every file that still holds the bytes
drostctl wrote and recreates your service until it publishes its port as
before. The front door may take over the very port your service
published (for example `127.0.0.1:8080` for both): cutover then changes
your service first, and a revert closes the front door's client listener
before your service takes the port back. A revert counts as complete
only when your files and your service's published port are back and your
service answers HTTP there again (it is given 60 seconds to start); until
then `status` shows the phase `reverting`, the revert can be repeated, and
`prepare` and `cutover` wait for it. If your service cannot be started
again while the front door held its port, the front door's listener is
reopened so clients keep reaching your application through Sentry.

## 6. Verify

```sh
drostctl install verify -profile customer-profile.json
```

A JSON report: the application answers through the client path with
Host and scheme intact, TLS is Sentry's, evidence is committed with the
client identity the front door asserted, Sentry's listeners are private,
your application publishes no port around Sentry, and a harmless scoped
deny under the `install-verifier` grant is applied, independently
verified, observed to stop marked requests while others pass, and
released. `-client-network NET -client-ips A,B` additionally proves two
distinct client sources from containers on a network you declared.

Each full `verify` applies one scoped action under the
`install-verifier`'s standing grant, which allows six actions an hour
(its `max_actions_per_hour`). A seventh full verify within the hour is
refused with `429 action_rate_exceeded`: that is the grant's authority
working, and verification does not relax it. `-skip-action` runs every
other check without an action; its report says `partial`, because it
does not show enforcement afresh. Use it for repeated checks, and a full
`verify` after any change that matters to enforcement.

## 7. Agents (optional)

Sentry needs no agent: capture, detection, escalation and custody run
without one. To connect yours (or a third party's, or Drost's), see
[agents and MCP](agents-and-mcp.md): `drostctl agent create` issues a
principal with a standing grant, for the HTTP API or the MCP stdio
bridge, with identical authority.

## Operations

### Transition from observation to capture

Activation requires a supported fit recomputed from the installation's
observations and a reviewed capture plan and placement receipt. Prepare the
observer first. A publisher-signed calibration applies only to its measured
capture images, host tuple, workload and storage layout. The installation
binds that calibration to a local sizing review and placement. The review
records the calibration and workload digests plus the digest of the local
workload evidence. Those files stay on the customer host. Without an accepted
calibration, the sizing report contains the observation and reference screen.

The opt-in TLS channel commitment binds a supported capture profile to
its TLS settings. An observing installation keeps the commitment disabled.
Capturing a TLS 1.3 channel commitment adds metadata to the canonical
evidence record. Access uses the audited raw evidence path and requires a
reader that supports that record. A differently configured TLS profile
requires its own matching calibration.

The embedded support matrix applies by default. For an eligible host
outside that matrix, an independently accepted host-support package may
qualify the exact measured host and capture profile. Its separate lead
acceptance and installation, operation and recovery receipts bind the
release, image manifests, OS, kernel, engine, Compose package, storage
backend and cgroup settings. Use the same package with `-host-support`
during capture preflight, sizing-report and activation. A support decision
does not supply workload capacity. Development signatures authorize only a
development rehearsal under a trusted evaluation release.

Generate the reviewed report with the same observing plan, capture plan,
placement, calibration and local workload evidence you intend to use for
activation.

The capture plan carries independently priced paths in `-required-bytes`.
Use `-physical-allocation` to supply the fit's complete `device_groups`
partition and any shared reserves. A shared reserve names its paths in
`roles` and carries one `reserve_bytes` amount. Leave those roles out of
the per-path amounts. The verifier charges each reserve once, checks the
reviewed device grouping against live placement, and compares available
space after reservations to the reviewed per-device floor. If the accepted
calibration declares a customer free-space floor, the plan must meet it.

```sh
drostctl install sizing-report -profile customer-profile.json -plan observing.json \
  -sizing-review review.json -accepted-fit fit.json -workload-evidence workload.txt \
  -capture-plan capture.json -recheck placement.json -out report.json

drostctl install activate -profile customer-profile.json -plan observing.json \
  -sizing-review review.json -accepted-fit fit.json -workload-evidence workload.txt \
  -report report.json -capture-plan capture.json -recheck placement.json -confirm INSTALLATION
```

PostgreSQL and the platform are staged before the recorded route switch.
The installer verifies the local archive and the reviewed one-hour retention
policy before switching. A new empty capture catalog receives the policy
only after a scoped dry run. The installer revokes its temporary retention
and receipt verification credentials after use.
The switch may briefly interrupt connections while Compose recreates the
serving containers. Capture is confirmed after a TLS request has a
correlated final platform receipt. Agent grants require separate review.
After confirmation, use the ordinary status, stop and prepare commands
with the active plan.

Repeat activation with the same reviewed inputs to resume an interruption.
To restore observation, run the following command with the exact profile
bound to the capture attempt.

```sh
drostctl install capture-rollback -profile customer-profile.json -confirm INSTALLATION
```

Rollback retains the capture volumes, observation store, review and receipt
files. A verified rollback permits a fresh reviewed attempt. Sentry retains
the previous checkpoint and refuses replay of an archived review.

### Status

```sh
drostctl install status -profile customer-profile.json [-json]
drostctl install doctor -profile customer-profile.json [-json]
```

`status` reports separate facts, never one "healthy": the installation
and its plan drift, the client path and front door mode, capture (policy,
producers, gaps, spool), custody (catalog, archive, disk), standing
grants, actions (verified versus applied), agent activity and the
restoration path with the platform's reconciliation of the front door's
coverage-loss audit. `doctor` checks readiness with a repair for each
problem and exits non-zero on an error.

### Rotate certificates

Put the new certificate and key (and CA, if the issuer changed) at the
paths the profile names (or, for `local_ca`, remove the issued
certificate to have a new one issued), then plan and prepare:

```sh
drostctl install plan -profile customer-profile.json -out plan.json   # shows the changed tls digests
drostctl install prepare -profile customer-profile.json -plan plan.json
```

Step `tls-current` confirms the gateway and the restoration path present
the new certificate; if a container did not pick it up it is restarted
(the front door holds new connections while the gateway restarts). A
changed issuing CA restarts the platform so its probes trust it. Renew
the probe client certificate the same way. `doctor` warns 14 days before
expiry.

### Upgrade

Unpack and verify the new release, set `release.dir` to it, raise
`revision`, then plan and prepare. The plan's release change section
names the path (the release must list the installed version in
`upgrade_from`), the catalog schema change and the canary. Before the
running installation changes, a canary gateway of the new release must
serve the application and commit evidence; a bad binary stops there with
nothing changed. Grants, controls, evidence and the profile carry over.
**An upgrade that changes the edge image is planned maintenance.** The
plan says so (`front_door_recreated`, `planned_maintenance`): the front
door and the restoration path are recreated, so the client listener
answers no new connection while they restart (at most 30 seconds on the
qualified Linux host; the qualification report has the measured
intervals), every established client connection is closed, and an
emergency restoration cannot be opened during that interval. Schedule it
in a maintenance window. When the edge image is unchanged, the front door
keeps running and holds new connections while the gateway restarts;
established connections through the old gateway are closed. Settings that survive an upgrade are
listed in [the profile reference](customer-profile-reference.md#what-survives-upgrades).

### Rollback

Set `release.dir` back to the previous release and plan and prepare; the
plan names it a rollback. A rollback below the catalog schema the data
already uses is refused: restore a backup taken under that release into
new state instead ([recovery](recovery.md#restore)).

### Emergency restoration

When the gateway or the platform fails and clients must be served, follow
the procedure in
[customer edge and restoration](e04-edge-and-restoration.md#45-procedure):

```sh
drostctl emergency activate -profile customer-profile.json -key operator.key -reason "gateway crash loop" -duration 900
# repair Sentry (status, doctor, prepare, rollback)
drostctl emergency end -profile customer-profile.json -key operator.key
```

`activate` returns when the application answers through the restoration
path, with the measured time. The path keeps your certificate, the client
certificate requirement and your application's own authentication; Sentry
captures and enforces nothing on it, and the front door records it as
coverage loss. `end` closes the path and its connections, verifies the
closure receipt, confirms a request is captured again and reconciles the
front door's audit into the platform (`drostctl emergency reconcile` does
that alone, for example after an expiry). Nothing opens the path
automatically. If the front door cannot write its state
directory, `end` reports the retirement as pending: the path is already
closed, but no receipt is issued until the retirement is on disk. Free
the disk and run the same `end` command again; it repeats the signed
retirement it kept.

### Backup and recovery

```sh
drostctl install backup -profile customer-profile.json -reason "before upgrade"
drostctl install recover -profile customer-profile.json -op stop-new-actions|resume-actions|revoke-controls|restore-policy-set -reason TEXT [-set-revision N]
```

A backup is an online, consistent snapshot written under the state
directory with a manifest naming which keys and archive it needs; copy it
off the host yourself. Restoring is into new state
([recovery](recovery.md)).

### Retention

Deletion is off until a custodian applies a policy. Add a client with the
`custodian` role to the profile (grant capabilities `retention.administer`
and `evidence.hold`), plan and prepare, and use its token
(`STATE_DIR/secrets/clients/NAME.token`) with the retention API on the
platform's loopback address ([custody operations](custody-operations.md#retention-holds-and-preservation)):
scope, dry-run plan, apply; holds and preservation.

### Support

```sh
drostctl install support-bundle -profile customer-profile.json -out support.tar.gz
```

Summaries, versions, checkpoints, generated configuration and redacted
logs. Before the bundle is kept it is scanned for this installation's
secrets (`drostctl support scan`); a finding refuses it.

### Stop, remove and purge

`install stop` stops the runtime (`-edge` also the front door; clients
then get no answer); state is kept. `install remove` removes Sentry's
projects and networks and keeps state, evidence, keys and volumes; after
a cutover it needs `-restore-application`, which reverts your files and
exposure first. `install purge -confirm NAME` deletes the state directory
and Sentry's data volumes, after `remove`, and only for that
installation. None of these touch your application's data, an adopted
PostgreSQL or any other project.

## Credentials and who owns them

| Credential | Created by | Lives in | Used for | Rotate |
| --- | --- | --- | --- | --- |
| Admin token | `prepare` | `STATE_DIR/secrets/clients/admin.token` (owner-only) | drostctl's administration of this installation | Admin API principal rotation; treat as root of the platform |
| `install-verifier`, `agent` and other client tokens | `prepare` from `clients`, or `drostctl agent create` | `STATE_DIR/secrets/clients/` or the agent directory (owner-only) | Verification and agents | `drostctl agent rotate`; profile clients by revoke and re-create |
| Operator restoration key | you, `drostctl emergency keygen` | your offline kit; only the public half in the profile | Opening and closing the restoration path | Add the new public key to `front_door.operator_keys`, plan and prepare, then remove the old |
| Front door receipt key | `prepare` | `STATE_DIR/edge/keys/` (owner-only); public half recorded at installation and given to the platform | Closure receipts and the coverage-loss audit | Replacing it starts a new audit log; reconcile the old one first |
| TLS certificate and key, probe client certificate | you (or `local_ca` for evaluation) | your paths; live copies under the state directory | TLS on both paths, verification probes | [Rotate certificates](#rotate-certificates) |
| PostgreSQL passwords (installation-run catalog) | `prepare` | `STATE_DIR/secrets/postgres/` (owner-only) | Owner (migrations only) and runtime roles | Not rotated by drostctl in the preview |
| Trust policy | you | your path | Release verification | Edit it; a new publisher key needs an out-of-band check |

The state directory holds evidence and secrets: keep it on an encrypted
volume with owner-only access, and include it in your host backups.

## Responsibilities and limits

| Area | Sentry | You |
| --- | --- | --- |
| Traffic through the front door | TLS, HTTP capture, enforcement, evidence | DNS and firewalling so clients use it |
| Traffic that bypasses the front door (other ports, inside the Compose network, other hosts) | Not seen | Close it; `install status` lists ports your application still publishes |
| The application, its data, its logins and authorization | Unchanged; not inspected beyond HTTP | Yours |
| The host, Docker, the kernel | Not protected: anyone who can run `docker` or is root can read keys and bypass everything | Hardening and access |
| Off-host durability | The local archive is on the same host | Copy backups off the host; the S3 archive and AWS KMS adapters are unqualified until an authorized AWS qualification runs |
| Workload containment, node sensors | Not provided (Kubernetes and node sensors are a later epic) | — |
| Availability of the host and the front door | Single host; restoration covers a failed gateway or platform only | High availability is out of scope for the preview |
