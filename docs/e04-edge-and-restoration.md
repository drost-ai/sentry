# Customer edge and operator restoration (E04)

This document specifies the traffic path of the customer Compose preview
([preview contract](preview-contract.md#2-reference-topology)): the
independent L4 front door, the Sentry gateway behind it, and the
pre-staged operator restoration path that carries traffic while the
gateway or the platform is down. It extends the E02 edge contract
([e02-edge-contract.md](e02-edge-contract.md), section 5) without changing
it: local evaluation profiles keep the E02 formats and behavior.

## 1. Components

| Component | Binary | Owner and lifecycle | Listens | Talks to |
| --- | --- | --- | --- | --- |
| Front door | `sentry-frontdoor` | Operator; its own Compose project, configuration, state volume and keys, separate from the Sentry runtime. Stopping, upgrading or losing the platform does not stop it | Client TCP listener(s), published on the host; control listener, published on host loopback only | Gateway PROXY v2 listener; restoration destination |
| Gateway | `sentry-gateway` | Sentry runtime project | PROXY v2 + TLS listener on the private edge network; no host port | Application by Compose service name; platform |
| Restoration path | `sentry-restoration` | Operator; same project as the front door | TLS listener on the private edge network, accepting only the front door's address; health on container loopback | Application by Compose service name |
| Platform | `sentry-platform` | Sentry runtime project | Private network; admin/agent API as the profile declares | Catalog, custody |

The front door and the restoration path link no gateway, platform,
catalog, API-client or credential code and no third-party module
(`internal/architecture.TestEdgeBinariesStayIndependent`): a defect or
outage in the Sentry runtime cannot take them down with it. They share
only PROXY v2 encoding/parsing (`internal/gateway/listener`), certificate
file handling (`internal/tlsfiles`, the gateway's own rules) and the
restoration authority (`internal/emergency`).

## 2. Normal path

1. A client opens TCP to the front door's published address.
2. The front door picks a gateway by smooth weighted round robin (weight 0
   drains a gateway; a small weight beside a large one is a canary), dials
   it, writes one PROXY v2 header whose source is the client's actual
   address and port and whose destination is the address the client
   reached, then copies bytes in both directions until both sides close.
   It never reads, parses or changes HTTP or TLS bytes.
3. A gateway that refuses the connection is skipped for one second and the
   next one tried. With no reachable gateway the front door closes the
   client connection. It never answers on the application's behalf (it
   cannot: the client is speaking TLS to the application's name).
4. The gateway's listener accepts PROXY v2 only from the front door's
   address (`trusted_senders`), records the socket peer and the asserted
   source as separate evidence, terminates TLS with the operator's
   certificate, captures, enforces and forwards by service name.

Client identity: the platform records `client:<ip>` resolved by
`proxy_protocol_v2` under the profile's trust rule. The application sees
`X-Forwarded-For` set to the address the gateway observed, which is the
front door; the client's address is Sentry evidence, not an application
header. The restoration path forwards the same way, so the application
sees no difference between the paths.

## 3. Restoration path

`sentry-restoration` terminates TLS with the same certificate and key
files as the gateway and the same client-certificate mode and CA
(`none`, `request` or `require`), offers HTTP/2 when the gateway does, and
forwards to the same application service exactly as the gateway does: the
original `Host` and query, `X-Forwarded-For/Host/Proto` asserted from what
it observed, request trailers, streamed responses (flush on every write)
and HTTP/1.1 upgrades (WebSocket). It keeps no evidence and applies no
Sentry policy. A connection from any address other than the front door's
is closed before a TLS byte is exchanged.

Customer controls that survive on the restoration path: TLS with the
reviewed certificate, required client certificates, and everything the
application or its own ingress enforces (sessions, logins, tokens,
authorization). Controls that do not: Sentry capture, detection,
escalation and every Sentry policy, including agent controls in force.
That loss is the reason the path is operator-only, expiring and recorded.

## 4. Operator restoration authority

E02 activations are HMAC tokens under an emergency key the platform shares
with the path, issued through the platform admin API, so they need the
platform. The customer preview uses an operator key instead:

- `drostctl emergency keygen` creates an Ed25519 key with role
  `operator-restoration` (`drost.sentry.signing-key.v1`, owner-only, never
  overwritten). Its public half (`drost.sentry.public-key.v1`, key id
  `op_` + 16 hex digits of the SHA-256 of the key) is installed in the
  front door's configuration. The private key stays in the operator's kit:
  it is not mounted into any container, not held by the platform and not
  available to agents, the HTTP agent API or MCP.
- The front door has its own Ed25519 key, role `frontdoor-receipts`
  (`fd_…`), for closure receipts and audit entries. Its public half is
  recorded at installation, so the operator and the platform verify
  receipts against the recorded key rather than the one a front door
  reports.

So the front door cannot mint activations, the platform cannot open the
path, and the operator can open it with the platform down.

### 4.1 Tokens

All three share the E02 envelope, `<prefix><base64url claims>.<base64url
signature over prefix || claims>`, with Ed25519 signatures and prefixes
that differ from E02's, so no token is ever accepted as the other format.
Claims are decoded strictly (unknown fields refuse) and name the signing
`key_id`, which must be trusted for the token's role. Tokens are at most
2048 bytes.

| Token | Prefix | Signed by | Claims |
| --- | --- | --- | --- |
| Activation | `dsea2.` | operator | `installation`, `target`, `restoration_id` (`rs_` + 26 base32), `generation` (> 0), `destination`, `client_auth`, `cert_sha256` (leaf certificate the destination must present), `reason` (1–256 chars), `issued_at`, `expires_at` (60 s to 4 h after issue), `key_id` |
| Retirement | `dser2.` | operator | `installation`, `target`, `restoration_id`, `generation`, `retired_at`, `key_id` |
| Closure receipt | `dsec2.` | front door | `installation`, `target`, `restoration_id`, `generation`, `cause` (`retired` or `expired`), `closed_at`, `connections_closed`, `key_id` |

### 4.2 Lifecycle at the front door

The E02 rules carry over unchanged:

- **Generations.** An activation is accepted only above the highest
  generation retired here (`retired_through`, persisted). Each
  restoration identifier is used once (persisted, the last 1000 kept).
- **One at a time.** While a restoration is open, the same activation is
  accepted again without change (a lost response is retried safely); any
  other is a conflict until the open one ends.
- **Binding checks before opening.** The activation must name this front
  door's installation, target and destination, and the destination's
  configured `client_auth`. The front door then connects to the
  destination: it must present the certificate whose SHA-256 the
  activation binds, and with `require` it must refuse a client without a
  certificate (in the TLS 1.2 handshake or by the TLS 1.3 post-handshake
  alert). Only then is the path opened, so it cannot open toward an
  unexpected endpoint or with weaker authentication than reviewed.
- **Durability order.** Opening: the state file (with the activation)
  and the `activation_accepted` audit entry are synced before the first
  connection is routed; if either write fails the path stays closed.
  Closing: routing stops and established restoration connections are
  closed first (fail closed), then the `retirement_accepted` and
  `closure` audit entries are synced, then the state file with the
  retired generation and the receipt.
- **Acknowledgement.** A retirement returns its receipt only after both
  writes succeeded. If either failed, the path is closed on the running
  front door but the answer is `503 pending`, without a receipt;
  `status` shows `state_pending`. The front door retries the writes every
  second, and the same retirement, repeated, returns the receipt once
  they are on disk (`drostctl emergency end` keeps the signed retirement
  for that). An expiry that cannot be written closes the path the same
  way and is written by the retry.
- **What is published.** Only committed restoration state leaves the
  front door: during operation, a change counts as committed once its
  audit entries and the state file are both written; at start, what the
  state file and the audit log already hold. While a change is pending,
  `GET /v1/receipts/{id}` answers `503 pending` for its closure,
  `GET /v1/audit` stops at the audit head before the change
  (`state_pending: true`), and status and metrics report the committed
  `retired_through` and audit head, with the generation retired in memory
  as `retired_through_pending`. `drostctl install status` lists the
  pending state as a problem. Once the retry writes it, every surface
  shows the closure, with the receipt the repeated retirement returns.
  Each answer takes its boundary once, under the state lock: an audit
  export reads only up to the head it took, and reports that head
  (`head_seq`, `head_sha256`) and `state_pending` from the same moment,
  so entries appended while it reads wait for the next request; status
  samples the audit head together with the pending flag.
- **Restart rule.** At start an activation in the state file resumes only
  if the audit log holds its `activation_accepted` entry and no
  `retirement_accepted` or `closure` at or above its generation. So a
  retirement whose audit entries were written but whose state write
  failed stays closed after a restart: its closure is restored from the
  audit log (or recorded then) and its receipt is served again. An
  activation whose acceptance never reached the audit log was refused and
  does not open (`activation_refused` with `at_start`). A retirement of
  which neither write reached the disk was never acknowledged, and a
  restart resumes that restoration until the operator repeats it.
- **Expiry.** At `expires_at` the path closes with cause `expired`. An
  activation found in the state file at start resumes until its expiry,
  or, if it expired while the front door was stopped, is closed at once
  with cause `expired` (`expired_while_stopped`).
- **Retirement.** A retirement at or above the open generation closes it
  (cause `retired`) with its connections and returns the receipt. A
  retirement of a restoration never opened here retires it anyway (the
  path is closed for it) with a receipt reporting zero connections. A
  repeated retirement returns the same receipt.
- **Established connections.** Restoration connections are registered
  before any byte moves and are all closed at every closure. Connections
  already going through a gateway are not moved when a restoration
  opens.

### 4.3 Control listener

Plain HTTP on the front door's control address, published on host
loopback only. It carries no authority of its own: activations and
retirements are signed; reads hold no secret.

| Request | Effect |
| --- | --- |
| `GET /v1/status[?probe=1]` | `drost.sentry.frontdoor-status.v1`: mode (`sentry` or `restoration`), the open restoration, `retired_through`, the receipt public key, gateways (weights, connections, last dial error), the destination (with `probe=1`: the certificate it presents and whether its client authentication holds), counters, audit head, `state_pending` |
| `POST /v1/activations` `{"activation": …}` | 200 opened (or already open with this token), 403 refused with the reason, 409 another restoration is open |
| `POST /v1/retirements` `{"retirement": …}` | 200 with the closure receipt, 403 refused, 503 `pending` (closed here, not yet on disk: repeat it) |
| `GET /v1/receipts/{restoration_id}` | The committed receipt; 503 `pending` while its closure is not yet written; 404 unknown |
| `GET /v1/audit?after_seq=N&limit=M` | Audit lines as strings, byte-exact, up to the head published when the request began (the committed head, with `state_pending`, while entries of an unwritten change are held back); `head_seq` and `head_sha256` name that head |
| `GET /metrics` | Prometheus text; labels are configured gateway names only |
| `GET /healthz` | Liveness for the Compose health check (`sentry-frontdoor health`) |

### 4.4 Operator commands

```text
drostctl emergency keygen    -key operator.key -public operator.pub
drostctl emergency status    -frontdoor http://127.0.0.1:PORT [-probe]
drostctl emergency activate  -frontdoor URL -key operator.key -cert app.crt -reason TEXT [-duration S]
                             [-verify-url https://app.example/health -verify-addr HOST:PORT -verify-ca ca.pem
                              -verify-cert client.crt -verify-key client.key]
drostctl emergency end       -frontdoor URL -key operator.key -frontdoor-key frontdoor.pub
drostctl emergency audit     -frontdoor URL -frontdoor-key frontdoor.pub
drostctl emergency reconcile -profile customer-profile.json
```

With `-profile customer-profile.json` every command takes the front door
control URL, the front door receipt key recorded at installation, the
reviewed certificate, the verification request through the address
clients use (and the qualification client certificate when the
application requires one) from the installation; the operator supplies
only `-key` and `-reason`.

`activate` reads the front door (with a destination probe), refuses when a
restoration is open or the destination presents another certificate than
the reviewed `-cert` file, signs the next generation, keeps the signed
token in a pending file until the front door confirms it (running the same
command again after an interruption re-sends the same token instead of
minting a new generation), and with `-verify-url` requests the
application through the front door until it answers without a 5xx. It
reports `command_to_verified_traffic_seconds`. `end` signs the retirement
of the open restoration (also kept pending until confirmed) and verifies
the closure receipt against the front door key recorded at installation.
With `-profile`, `end` then checks the return to Sentry deliberately: the
front door routes to the gateway, a request through the client path
becomes local-durable evidence with the client identity the front door
asserted, and the front door audit is reconciled into the platform
(section 5.1); it fails while any of that is incomplete.

Measured on the CP-05 prototype (`TestE04RestorationPrototypeWithRealProcesses`,
native processes on the development Mac, gateway and platform killed with
SIGKILL): 0.025 s from the operator command to a verified 200 through the
restoration path. The 60-second goal (contract) is from the operator's
command; detecting the failure and deciding to restore are operator time
and are reported separately. Compose drills on an installed customer
application are in the qualification report.

### 4.5 Procedure

The one supported restoration procedure for a customer installation:

1. **Detect.** `drostctl install status -profile P` (or `doctor`) reports
   the front door unable to reach the gateway (`gateways_down`,
   `connections_without_route`), the gateway or platform container down,
   and the application not answering through the client path. Nothing
   restores traffic by itself (section 6).
2. **Decide and restore.** `drostctl emergency activate -profile P -key
   operator.key -reason "..." [-duration 900]`. The command returns when
   the application answers through the restoration path, with the
   measured command-to-traffic time. Clients keep the same address, the
   same certificate and the same client-certificate requirement; the
   application's own logins and authorization still apply. Sentry
   captures and enforces nothing on this path.
3. **Repair Sentry** while the path is open (`drostctl install status`,
   `doctor`, restart or roll back the runtime: `drostctl install prepare`,
   `drostctl install prepare -release DIR` for a rollback).
4. **Return.** `drostctl emergency end -profile P -key operator.key`:
   new connections go to the gateway, established restoration connections
   are closed, the closure receipt is verified, a request is confirmed as
   captured evidence and the front door audit is reconciled. If the
   platform is still down, end the restoration without `-profile` (it
   needs only the front door) and run `drostctl emergency reconcile
   -profile P` when the platform is back.
5. Expiry ends the restoration without any command: at `expires_at` the
   front door closes the path and its connections, also when it was
   stopped across that time. Reconcile afterwards as in step 4.

Assumptions that must hold: the host, Docker and the front door's edge
project are running; the restoration path container is healthy (status
shows `restoration path ready`); the operator holds the restoration key
and reaches the host. A failed host or a failed front door is not
covered by this procedure.

## 5. Coverage-loss audit

The front door appends `drost.sentry.frontdoor-audit.v1` entries to
`audit.jsonl` in its own state directory, outside the platform:

- Each entry carries `seq` (consecutive from 1), `prev_sha256` (SHA-256 of
  the previous line), time, installation, target, `kind`, the restoration
  and generation where relevant, a detail object and an Ed25519 signature
  by the front door key. `VerifyChain` checks signatures, numbering and
  chaining; any edited, removed or reordered entry fails.
- Kinds: `frontdoor_started`, `activation_accepted`, `activation_refused`,
  `retirement_accepted`, `retirement_refused`, `closure` (with the signed
  closure receipt), `restored_connection` (client address and port, start
  and end, bytes in each direction, `captured_by_sentry: false`),
  `restored_connections_summary` (restored connections of one restoration
  beyond the per-second recording budget, default 50/s, counted rather
  than itemized) and `route_unavailable` (client connections the front
  door closed because neither a gateway nor an open restoration could take
  them, counted per 10 seconds with the last dial error: neither captured
  nor served).
- Lifecycle entries are synced before the operation returns; connection
  entries within one second. A torn final line from a crash is cut at the
  next start and reported in that start entry.

### 5.1 Reconciliation into the platform

The audit log is the coverage-loss record while the platform is down.
When it is back, `drostctl emergency reconcile -profile P` (also run by
`end -profile`) imports it:
`POST /v1/admin/targets/{target}/frontdoor-audit` with a document of
`log_id` and `lines` (byte-exact, at most 500 per request; see
`FrontDoorAuditImport` in `api/openapi.json`).

- **Trust.** The platform verifies every entry and every closure receipt
  against the front door receipt key in its own configuration
  (`frontdoors[].receipt_key_file`, the public key drostctl recorded at
  installation and copied into the platform's secrets), never against a
  key an import or a front door presents. Entries must name the configured
  installation and the target. Anything that does not verify refuses the
  whole request; nothing is applied.
- **Position.** A log is identified by `log_id`, the SHA-256 of its first
  line, so a front door that lost its state and started a new log is a new
  log, never confused with the reconciled one. The platform keeps its head
  per log (sequence and line hash). An import continues at head + 1, or
  starts at or before the head and contains the head line, whose hash must
  match; lines up to the head are skipped, so a request repeated after a
  lost response changes nothing. A gap or a different history is
  `conflict`. drostctl first checks that the front door still holds the
  head entry byte for byte and reports a changed or truncated log instead
  of skipping it.
- **Records.** Each `activation_accepted` becomes a
  `drost.sentry.operator-restoration.v1` record with coverage `lost` from
  the activation time: installation, generation, destination, client
  authentication, the bound certificate digest, reason, operator and front
  door key ids, issue, activation and expiry times. `retirement_accepted`
  makes it `closure_pending`; a `closure` whose receipt verifies and
  matches the entry (restoration, generation, cause, connections closed)
  makes it `restored`, keeping the receipt, the cause (`retired` or
  `expired`, and `expired_while_stopped`) and the connections closed.
  Each coverage change is journaled as `coverage.changed` (subject
  `coverage`, the `rs_` identifier, `origin: operator_frontdoor`).
- **Traffic.** Restored connections are counted on the record (recorded
  and unrecorded connections, bytes each way, first start and last end)
  with `captured_by_sentry: false`. No observation, transaction or other
  evidence is created from the audit: bypassed traffic is never reported
  as captured. `route_unavailable` counts are kept per log as
  `unrouted_connections`.
- **Reads.** `GET .../frontdoor-audit[?log_id=]` returns the head and the
  target's restorations not yet restored; `GET
  .../operator-restorations` lists the records. `drostctl install status`
  shows how far the platform has reconciled and the coverage not restored;
  it reports a problem when the front door has retired a generation the
  platform does not know, and `doctor` names the repair.

A platform from a release that does not list `frontdoors` in its
`platform_config_features` cannot reconcile; status says so and the
front door keeps the log until a later release reconciles it.

## 6. Failure and trust boundaries

- **No automatic bypass.** Nothing but a valid operator activation opens
  the restoration path: not a capture fault, not a gateway failure, not
  the platform. Availability-preferred capture, enforcement failure
  policy and operator restoration are separate controls.
- **Single host.** The front door, restoration path, gateway and platform
  share the host. Restoration covers a failed gateway or platform, not a
  failed host or a failed front door.
- **Trusted computing base.** Host administrators and anyone who can run
  `docker` can read keys, change routing and bypass everything; no
  isolation from them is claimed.
- **Control listener.** Loopback only. Anyone on the host who can reach it
  can read status and the audit (client addresses), not open the path.
- **Key compromise.** A stolen operator key can open the path until its
  public key is removed from the front door configuration; each opening
  is in the audit log and in the front door's status. Rotation is adding
  the new public key, then removing the old one.

## 7. Compatibility

| Format | Version | Readers / writers | Notes |
| --- | --- | --- | --- |
| Restoration tokens | `dsea2.`/`dser2.`/`dsec2.` (new) | `sentry-frontdoor`, `drostctl emergency`, platform reconciliation | E02 `dsea1.`/`dser1.`/`dsec1.` HMAC tokens are unchanged and used only by local profiles; neither format is accepted as the other |
| Signing key / public key files | `drost.sentry.signing-key.v1`, `drost.sentry.public-key.v1` (new) | drostctl, front door | Role-tagged; a key of one role never loads as another |
| Front door configuration | `drost.sentry.frontdoor-config.v1` (new) | `sentry-frontdoor` | Generated by drostctl and bound to the plan |
| Front door state | `state.json` (unversioned, owner-only, strict decoding) | `sentry-frontdoor` only | Survives front door upgrades within the preview; a reader refuses unknown fields |
| Front door audit | `drost.sentry.frontdoor-audit.v1` (new) | front door (writer), drostctl and platform (readers) | Append-only; never rewritten except cutting a torn final line. `route_unavailable` and per-restoration summaries were added in CP-11; readers skip kinds they do not know |
| Audit import, records | `FrontDoorAuditImport` request, `drost.sentry.operator-restoration.v1`, `drost.sentry.frontdoor-reconciliation.v1` (new) | platform API, drostctl | Published in the API reference; E02 `drost.sentry.emergency-restoration.v1` records are unchanged and separate |
| Platform configuration `frontdoors` | optional field of `drost.sentry.platform-config.v1` (new) | platform | Rendered only for releases listing `frontdoors` in `platform_config_features` |
| Front door status | `drost.sentry.frontdoor-status.v1` (new) | drostctl | Readers ignore unknown fields |
| Restoration path configuration | `drost.sentry.restoration-config.v1` (new) | `sentry-restoration` | Generated by drostctl |
| Gateway TLS configuration | unchanged | gateway, restoration path | The certificate-file code moved to `internal/tlsfiles`; behavior and JSON fields are identical |
