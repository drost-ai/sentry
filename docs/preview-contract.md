# Customer Compose preview contract

This document freezes what the Drost Sentry customer Compose preview is,
what it supports, how it is qualified and what it does not claim. It was
written before any E04 installation measurement (ticket CP-01) and changes
only by a dated entry in [Amendments](#amendments). A row here is a claim to
be proven, not a statement that it already passed: results, with the exact
code head, artifact digests, environment and run, are in the qualification
report `docs/qualification/e04-compose-preview.md`.

The tables in [Frozen matrix](#frozen-matrix) are generated from
[`internal/preview/contract.json`](../internal/preview/contract.json), the
machine-readable copy that `drostctl` and the qualification tooling read.
`go test ./internal/preview` fails if this document and that file disagree,
if a claim contradicts the capability table the platform build reports at
`GET /v1/capabilities`, or if the contract weakens a frozen claim
(fixture applications, unpinned or modified images, relaxed budgets,
promoted AWS or AI claims, automatic restoration).

## 1. What the preview is

A customer with an existing Docker Compose web application on one Linux
host can:

1. obtain release artifacts and verify them against a publisher trust
   policy they obtained independently, without Go or a source checkout;
2. discover their host and application without changing anything;
3. draft a typed profile from what was discovered plus their own choices
   (hostname, certificates, storage, capture policy, grants);
4. review an exact plan naming every artifact, input, owner, privilege,
   port and network change, the application change, downtime and rollback;
5. prepare Sentry without moving application traffic;
6. approve and apply the traffic cutover separately;
7. verify application behavior, real client identity, capture, custody,
   the closed origin path and a controlled platform action;
8. connect an external agent with its own credentials and grants through
   the public HTTP API or the MCP stdio bridge;
9. operate, rotate certificates and credentials, upgrade, roll back,
   restore traffic during a Sentry failure and remove the installation
   with documented commands.

The platform observes and escalates; external agents investigate and act
through standing grants; the platform enforces scope, impact, ownership
and expiry, and verifies effects. Approving the installation plan and the
grants is a deployment decision made once: it does not turn into a human
approval for each agent action. Sentry contains no model, prompt or
reasoning loop and makes no model call on the request path. With no agent
connected the platform still captures, detects, escalates and keeps
custody; it does not hold traffic while an agent investigates.

## 2. Reference topology

```text
                      +-------------------- one Linux host ---------------------+
client --TCP 443-->   | sentry-frontdoor  --PROXY v2-->  sentry-gateway  --HTTP--> application
                      |  (L4 only)         (private)      (TLS, capture,          (customer
                      |       |                            enforcement)            Compose
                      |       |  operator activation only                          project,
                      |       +--------------------------> sentry-restoration -->  unchanged
                      |                                    (TLS, same cert and     image)
                      |                                     client-auth rules)
                      |   sentry-platform (API, catalog, custody)   [state volumes]
                      +----------------------------------------------------------+
```

- **Front door.** An L4 TCP proxy operated separately from the Sentry
  platform: its own Compose project, configuration, state and lifecycle,
  so stopping, upgrading or losing the platform does not stop it. It
  forwards bytes; it never parses or normalizes HTTP. Toward the gateway
  it sends a restricted PROXY v2 header carrying the client's actual
  source address.
- **Gateway.** The first customer-controlled HTTP parser and TLS
  terminator on the normal path. It accepts PROXY v2 only from the front
  door's address, keeps the socket peer and the asserted source as
  separate evidence, captures every transaction with its full semantics
  and enforces controls before forwarding.
- **Application.** The customer's own service, reached by its stable
  Compose service name on its own network, never by container IP. Its
  image and source are not changed. Removing a published port, when it
  has one, is a customer configuration change shown and approved
  separately (see [Ownership](#ownership)).
- **Restoration path.** A pre-staged TLS terminator that forwards to the
  same application with the same certificate and client-certificate
  requirements. The front door sends traffic there only under an operator
  activation that names the installation, application, duration and
  restoration identity, and expires. It works with the gateway or the
  platform down. Traffic on it is not captured or enforced by Sentry and
  is recorded as coverage loss outside the platform, reconciled when the
  platform returns. It is never activated automatically, including on a
  capture fault, and it is not an agent capability: it is not exposed
  through the HTTP agent API or MCP.

Declared trust boundary: the host, its kernel and Docker, and anyone who
can run `docker` on it, are inside the trusted computing base. The
perimeter claim is about clients reaching the host's network interfaces:
the only listener that reaches the application is the front door. A
private Compose service name alone is not treated as proof of a closed
perimeter; published ports and network membership are inspected and
probed.

Single-host limits: the front door, gateway, platform and local custody
share the host. Losing the host loses service until it is rebuilt from
operator backups; the restoration path protects against a failed gateway
or platform, not a failed host or front door.

## 3. Supported and unavailable capabilities

The [capability table](#capabilities) lists each claim with one scope:

- `preview`: inside the supported customer preview, to be proven by E04
  qualification evidence. `pending` marks a claim whose implementing
  ticket has not landed yet; no pending claim may remain in the final
  candidate.
- `evaluation`: exists for local evaluation and development profiles
  (`drostctl local`, local-profile v1 and v2, the synthetic fixture
  application). These remain supported for their declared local scope;
  a customer profile never inherits their loopback listeners or fixture.
- `unqualified`: code exists but is neither qualified nor offered.
- `unavailable`: absent; a request for it fails with a specific
  diagnostic instead of being accepted and ignored.

Notable boundaries:

- **Storage and custody.** The catalog is bbolt, PostgreSQL 17.11 run by
  the installation, or customer-supplied PostgreSQL 17 adopted by
  reference. The local archive is on the same host and is not off-host
  durability. The S3 archive and AWS KMS adapters remain unqualified until
  E03 SC-17 runs in an explicitly authorized AWS environment; the preview
  does not depend on or claim them.
- **Capture.** Full semantic HTTP capture with truthful completeness
  continues unchanged: no hidden body cap, sampling or wire-exact claim.
  The operator chooses the capture-failure policy explicitly. Neither
  policy activates the restoration path; availability-preferred capture,
  enforcement failure behavior and operator emergency restoration are
  three different controls.
- **Environments.** One rootful Docker Engine host with Compose v2,
  IPv4. Docker Desktop, rootless Docker, Podman, Windows and macOS hosts,
  IPv6, HTTP/3, cleartext HTTP/2, Kubernetes, cloud load balancers, CDNs,
  ACME and multi-host or high-availability control planes are not part of
  the preview.
- **Agents.** The MCP stdio bridge carries one configured machine
  principal's authority over the same public HTTP API. A shared remote MCP
  service is not offered. Deterministic qualification clients prove the
  platform milestone only, not any AI behavior.

## 4. Platforms and environments

`linux/amd64` is the primary platform and `linux/arm64` the secondary.
Each is eligible only on a Linux host or a Linux VM running Docker Engine
natively, inside the frozen [Docker Engine and Compose ranges](#platforms).
A platform/version/distribution combination is claimed as supported only
after a recorded run on it; an eligible combination without a run is
reported as `eligible, unqualified`, and an ineligible one is refused
before any change. What this release's runs actually cover, per platform and
exact host tuple (built, development-tested, builder- or
customer-qualified), is the [support matrix](support-matrix.md).

Every run is labeled with its [host class](#host-classes):

- a run on a Linux host or Linux VM is runtime evidence for its
  architecture and can back a support claim (a VM is reported as a VM);
- a run inside Docker Desktop's VM is runtime evidence for development
  and is labeled as such, but never backs a customer support claim;
- an emulated run or a cross-build is not runtime evidence for the
  emulated or target architecture.

## 5. Qualification applications

Two unrelated upstream web applications stand in for customer
applications. They run from their published images, pinned by digest,
with no source or image changes; the Sentry fixture is not one of them.
Gitea exercises form login with CSRF and session cookies, authenticated
pages, its REST API, and attachment upload and download. ntfy exercises
access tokens, its publish/poll API, attachment upload and download, and
streaming subscriptions over newline-delimited JSON, server-sent events
and WebSocket. Both generate links from the request's Host and scheme, so
they show whether those survive the path. Example Compose projects are in
[`examples/customer-apps/`](../examples/customer-apps); the synthetic
credentials in them are qualification values only.

Drost does not redistribute either image. The operator pulls them from
their upstream registry by digest. Their operating-system packages carry
their own licenses, including copyleft ones, and their obligations stay
with the upstream distributor.

## 6. Installation budgets and evidence

The preview's usability goals are frozen [budgets](#budgets): from a
ready environment to a verified scoped platform action in at most 30
minutes, with at most 10 minutes of active human work, zero core source
edits, zero undocumented privileged commands and zero builder
intervention. Independent acceptance needs three fresh installations
operated by someone other than the builder, covering both applications.

The clock starts when the declared prerequisites are present; waits for
those prerequisites, downloads and approvals are still recorded and
reported in the total. Each run writes the
[evidence ledger](#evidence-ledger), including failed attempts,
interventions and support contacts. A run over budget is a failed run; the
budget is not relaxed after measuring. Builder rehearsals are engineering
evidence and never count as independent installations.

## 7. Compatibility

- `drostctl local` and local-profile v1/v2 are unchanged and remain the
  local evaluation and development path.
- The customer path uses new, separately versioned profile, plan and
  manifest formats. Every changed public or persisted format is listed
  with its reader/writer pairs, upgrade order and rollback limits in the
  qualification report's compatibility ledger.
- E01–E03 guarantees carry forward unchanged, including archive/capture
  separation, restore-incarnation receipts (executors acknowledge the
  current incarnation or receive an upgrade-required result), retention
  and cost reservation.

## Revisions

- **2026-11-16.1.** The eligible storage drivers are `overlay2` and
  `overlayfs`. `overlayfs` is the snapshotter of Docker's containerd image
  store, which Docker Engine 29 uses by default and which this contract's
  Docker range already includes. Before this revision, a default Docker 29
  host was refused at installation. `drostctl release load` verifies the
  loaded image identities with either store.

  Pinned dependency acquisition (`install prepare`, `drostctl deps`)
  verifies a pulled image with either store. The image's ID must be the
  pinned configuration digest on the classic store, or the pinned platform
  manifest digest on the containerd store. An offline cache made with the
  other store can load into the containerd store under a new manifest
  digest; that image is refused, not trusted. The first host with it, the
  deployed-topology host (Ubuntu 26.04, Docker 29.1.3, containerd 2.2.2),
  is eligible and unqualified until its recorded runs pass. Nothing else
  in the contract changed: its other claims remain those frozen on
  2026-10-28 against the baseline commit below.

## Frozen matrix

<!-- BEGIN GENERATED: internal/preview/contract.json -->

Contract `drost.sentry.preview-contract.v1`, version `2026-11-16.1`, frozen 2026-11-16 against published commit `1f91e6166af95fedfd864953a66345fa769a7a16`.

### Platforms

| Platform | Role | Docker Engine | Compose | Kernel | Docker mode | cgroup | Storage driver | Addresses | Eligible host classes |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| `linux-amd64` | primary | >= 27.3.1, < 30.0.0 | >= 2.24.2, < 3.0.0 | >= 5.15 | rootful | v2 | overlay2, overlayfs | ipv4 | linux_host, linux_vm |
| `linux-arm64` | secondary | >= 27.3.1, < 30.0.0 | >= 2.24.2, < 3.0.0 | >= 5.15 | rootful | v2 | overlay2, overlayfs | ipv4 | linux_host, linux_vm |

Distributions: a distribution is claimed only after a recorded run on it; other distributions meeting these requirements are eligible but unqualified.

### Host classes

| Class | Description | Runtime evidence | Can back a support claim |
| --- | --- | --- | --- |
| `linux_host` | Linux installed on physical hardware or a cloud instance, Docker Engine running natively | yes | yes |
| `linux_vm` | Linux guest on a hypervisor (KVM, Hyper-V, VMware, Parallels and similar), Docker Engine running natively in the guest; reported as a VM | yes | yes |
| `docker_desktop_vm` | The Linux VM managed by Docker Desktop on macOS or Windows | yes | no |
| `emulated` | Foreign-architecture user-space emulation (QEMU binfmt, Rosetta) | no | no |
| `cross_build` | Built for an architecture without being run on it | no | no |

### Capacity

Minimum 2 CPUs, 4096 MiB memory and 20 GiB free disk; recommended 4 CPUs and 8192 MiB. Requirements for Sentry plus one qualification application on the host; the customer application's own needs are added. Evidence volume growth depends on traffic and retention and is the operator's capacity decision.

### Capabilities

| Capability | Scope | Ticket | Platform capability | Note |
| --- | --- | --- | --- | --- |
| `deployment.verified_artifacts` | preview | CP-02 | — | Versioned linux/amd64 and linux/arm64 CLI archives and OCI images, verified against an independently configured trust policy before execution or loading |
| `deployment.dependency_manifest` | preview | CP-03 | — | Pinned dependency identities, ownership, delivery mode and component obligations; online, cache and offline acquisition with the same identities |
| `deployment.discovery` | preview | CP-04 | — | Read-only discovery of the host, Compose projects, services, networks, published ports, TLS, storage and existing installations |
| `deployment.customer_profiles` | preview | CP-04 | — | Typed, versioned customer profiles with secret references and owned adapter manifests; no Sentry fixture in a customer deployment |
| `deployment.reference_front_door` | preview | CP-05 | — | Independently operated L4 TCP front door sending restricted PROXY v2 to the Sentry gateway; no HTTP parsing or normalization |
| `deployment.plan_prepare_cutover` | preview | CP-06 | — | Reviewed plans binding every material input; checkpointed, idempotent prepare; separately authorized cutover |
| `deployment.app_change_plans` | preview | CP-06 | — | Customer application changes only through an owner-approved change plan bound to the recorded source digest |
| `deployment.closed_origin_bypass` | preview | CP-07 | — | Application published ports and alternate origin routes closed for the declared perimeter, checked by inspection and probes |
| `deployment.operator_diagnostics` | preview | CP-08 | — | Human and JSON status, doctor diagnostics, metrics and privacy-safe support bundles |
| `deployment.upgrade_rollback` | preview | CP-09 | — | N-1 to N upgrade keeping customer overrides and authority; binary rollback only between compatible formats; data restore separate |
| `deployment.scoped_removal` | preview | CP-09 | — | Stop and uninstall remove only identified Sentry-owned runtime resources; purge is a separate reviewed operation |
| `deployment.emergency_restoration` | preview | CP-11 | `deployment.operator_restoration` | Operator-authorized TLS restoration path, pre-staged, usable with the gateway or platform down; coverage loss recorded outside the platform and reconciled into it on return |
| `capture.semantic_http` | preview | — | `evidence.semantic_http` | Full semantic HTTP capture with truthful completeness; no wire-exact claim, hidden body cap or sampling |
| `capture.tls_gateway` | preview | — | `capture.tls_direct_edge` | TLS terminated by the Sentry gateway with operator-supplied certificate files, rotation and declared client-certificate requirements |
| `capture.http2` | preview | — | `capture.http2` | HTTP/2 over TLS at the gateway |
| `capture.proxy_protocol_v2` | preview | — | `capture.proxy_protocol_v2` | Restricted PROXY v2 from the reference front door only; socket peer and asserted source kept as distinct evidence |
| `capture.http_upgrade` | preview | — | `capture.http_upgrade` | HTTP/1.1 Upgrade (WebSocket) relayed and both directions recorded |
| `capture.streaming_responses` | preview | — | `evidence.incremental_stream_segments` | Long-lived streaming responses (server-sent events, newline-delimited JSON) captured as live segments |
| `evidence.catalog_bbolt` | preview | — | `evidence.local_durable` | Embedded bbolt catalog on the platform host |
| `evidence.catalog_postgresql_owned` | preview | — | `evidence.catalog_postgresql` | PostgreSQL 17.11 run by the installation from the pinned image |
| `evidence.catalog_postgresql_customer` | preview | — | `evidence.catalog_postgresql` | Customer-supplied PostgreSQL 17, adopted by reference and never re-owned; non-local servers need verify-full TLS |
| `evidence.archive_local` | preview | — | `evidence.archive_local` | Local versioned archive on the same host; not off-host durability |
| `evidence.retention` | preview | — | `evidence.retention` | Opt-in custodian-applied retention policies and holds |
| `actions.gateway_request_deny` | preview | — | `actions.gateway_request_deny` | Expiring scoped deny under standing grants, verified by independent probes and the application-side effect |
| `actions.source_predicate` | preview | — | `actions.source_predicate` | Source-scoped controls over front-door-asserted client identities |
| `api.http_public` | preview | — | `api.events_cursor` | Public HTTP API for evidence, events, assessments, previews, actions and verification |
| `api.mcp_stdio` | preview | CP-10 | `api.mcp_stdio_bridge` | MCP stdio bridge over the public HTTP API, one configured principal per bridge process |
| `deployment.local_evaluation_profiles` | evaluation | — | `deployment.compose_dev` | Existing drostctl local profiles (local-profile v1/v2, native and Compose, fixture application) stay supported for local evaluation and development |
| `deployment.direct_tls_without_front_door` | evaluation | — | — | Clients connecting to the gateway directly have no pre-staged restoration path; local evaluation only |
| `deployment.l7_proxy_in_front` | evaluation | — | `capture.trusted_l7_header` | One trusted L7 proxy in front of Sentry is exercised only with a local fixture; not part of the customer preview |
| `deployment.private_ingress_upstream` | unqualified | — | — | Forwarding to an existing cleartext private ingress instead of the application service is eligible but not exercised in E04 |
| `deployment.upstream_tls` | unqualified | — | — | Verified TLS from the gateway to the application exists (E02) but no E04 qualification application uses it |
| `capture.ipv6` | unqualified | — | `capture.ipv6` | IPv4 only; IPv6 is parsed but not qualified |
| `evidence.archive_s3` | unqualified | — | `evidence.archive_s3` | S3 archive adapter; unqualified until E03 SC-17 runs in an authorized AWS environment |
| `evidence.key_provider_aws_kms` | unqualified | — | `evidence.key_provider_aws_kms` | AWS KMS key provider; unqualified until E03 SC-17 |
| `deployment.customer_operated_l4` | unavailable | — | — | A customer or provider L4 load balancer in place of the reference front door needs its own adapter proposal and qualification |
| `deployment.docker_desktop_host` | unavailable | — | — | Docker Desktop is a development environment, not a supported customer host |
| `deployment.rootless_docker` | unavailable | — | — | Rootless Docker and Podman are not supported |
| `deployment.non_linux_host` | unavailable | — | — | Windows and macOS hosts are not supported |
| `deployment.multi_host` | unavailable | — | — | No multi-host, high-availability control plane or host-failure survival |
| `deployment.kubernetes` | unavailable | — | `deployment.kubernetes` | Kubernetes and workload containment are E06 |
| `deployment.cloud_load_balancer` | unavailable | — | — | No cloud load balancer, CDN or managed ingress is qualified |
| `deployment.acme` | unavailable | — | — | No ACME, DNS or certificate issuance; the operator supplies certificate files |
| `deployment.official_hosted_release` | unavailable | — | — | Official hosted CI signing and attestations require an authorized hosted run; local test-key and customer-built bundles are labeled evaluation artifacts |
| `capture.http3` | unavailable | — | `capture.http3` | HTTP/3 and QUIC are not offered |
| `capture.h2c` | unavailable | — | `capture.h2c` | Cleartext HTTP/2 is not offered |
| `capture.protocol_stream` | unavailable | — | `evidence.protocol_stream` | No pre-parser decrypted stream or packet capture |
| `evidence.remote_archive` | unavailable | — | `evidence.remote_archive` | No qualified off-host archive |
| `actions.workload_containment` | unavailable | — | `actions.workload_containment` | E06 |
| `actions.interim_hold` | unavailable | — | `actions.interim_hold` | No automatic hold while an agent investigates |
| `api.mcp_remote` | unavailable | — | — | A shared remotely reachable MCP service is not offered |
| `telemetry.node_sensors` | unavailable | — | `evidence.kernel_process_flow_audit` | Kernel, process, flow and audit sensors are E05 |
| `agents.ai_reasoning` | unavailable | — | `agents.ai_reasoning` | Sentry contains no model, prompt or reasoning; agents are external principals and their judgment is evaluated in E07 |

### Topologies

| Topology | Scope | Path | Client identity | Perimeter |
| --- | --- | --- | --- | --- |
| `reference-l4` | preview | client → sentry-frontdoor (L4, PROXY v2) → sentry-gateway (TLS, HTTP capture, enforcement) → application service on its Compose network | PROXY v2 source asserted by the reference front door, restricted to its address; the socket peer is kept as separate evidence | Only the front door publishes host ports for the application; the application and the gateway's PROXY v2 listener publish none |
| `operator-restoration` | preview | client → sentry-frontdoor (L4) → sentry-restoration (TLS, same certificate and client-auth requirements) → application service on its Compose network | Not observed by Sentry: traffic on this path is outside capture and enforcement and is recorded as coverage loss | Active only under an operator activation with an expiry; never activated automatically on a capture fault |
| `direct-tls` | evaluation | client → sentry-gateway (TLS) → application | Socket peer | No restoration path; local evaluation profiles only |
| `customer-l4` | unavailable | client → customer or provider load balancer → sentry-gateway | Requires an adapter that restricts PROXY v2 to the customer's balancer | Not qualified |

### Protocols

Offered to clients: HTTP/1.1 over TLS; HTTP/2 over TLS (ALPN h2); WebSocket over HTTP/1.1 Upgrade; Server-sent events and other long-lived HTTP/1.1 or HTTP/2 responses.

Unavailable: HTTP/3 and QUIC; Cleartext HTTP/2 (h2c); WebSocket over HTTP/2 (RFC 8441); Cleartext HTTP from clients; IPv6 (unqualified).

TLS terminates at sentry-gateway (normal path) and sentry-restoration (operator path); minimum versions 1.2 or 1.3; client certificates none, request, require. Operator-supplied files referenced by path, owner-only; a labeled local qualification CA is available for evaluation only.

### Storage

| Option | Scope | Owner | Note |
| --- | --- | --- | --- |
| `bbolt` | preview | installation | Catalog file and sealed blobs under the installation's state volume |
| `postgresql-owned` | preview | installation | `docker.io/library/postgres:17.11-bookworm@sha256:858bb5e98eed02eb8cafbcdc007f9a65d1b613972028944a8ec2133ccaf80d27`. Run by the installation's own Compose project; its volume is installation data and survives stop, rollback and uninstall |
| `postgresql-customer` | preview | customer | Customer PostgreSQL 17 referenced by an owner-only DSN file; never created, migrated destructively, re-owned or removed by drostctl |
| `archive-local` | preview | installation | Same-host archive directory; not off-host |
| `archive-s3` | unqualified | customer | E03 SC-17 gate |

Capture-failure policy: one of `availability_preferred` or `evidence_required`, chosen explicitly. The operator chooses the gateway capture-failure policy explicitly in the profile. Neither value activates the restoration path; emergency restoration is a separate operator action.

### Ownership

| Class | Examples | Method |
| --- | --- | --- |
| `sentry_owned` | Sentry services, networks, generated configuration, state volumes, owned PostgreSQL | Generated typed structures, ownership manifest, reviewed plans |
| `customer_owned` | Application, its volumes, database, ingress and existing networks | Read or reused by explicit reference; changed only by a separately reviewed change plan; never silently adopted or removed |
| `customer_values` | Domains, routes, upstream identity, certificates, retention, grants | Versioned profile with secret references, schema and upgrade rules |
| `supported_adapter` | Reference front door, application profiles | Named owner, pinned version, declared capabilities and privileges, conformance command |
| `unsupported` | Anything outside the matrix | Specific unsupported result before mutation, or a separately scoped adapter proposal |

### Qualification applications

**Gitea v28.1.0** (`gitea`): https://github.com/go-gitea/gitea. License: MIT. LICENSE at tag v28.1.0 read: MIT (Copyright 2016 The Gitea Authors, 2015 The Gogs Authors). The image is Alpine 3.24.2 based and carries OS packages under their own licenses (including GPL-2.0-only, GPL-3.0-or-later and LGPL); Drost does not redistribute this image.

- Image: `docker.io/gitea/gitea:28.1.0-rootless@sha256:b1a90409ae9afcd5a5725404c3639da7245248848b99e35332968891290b953e` (released 2026-10-06; acquired directly from upstream; unmodified)
- `linux/amd64`: `sha256:a68557a8b1572e87fba119b6a9b93fa244f6cd3fa3609fb08018e197be639335`
- `linux/arm64`: `sha256:5a495e6645e37740d05348f88a90952e1d67a335bd54bb5fa1a4a5dd207a5f9e`
- Service port 3000; behaviors `session_auth`, `api`, `upload`, `download`
- Exercised: Form login with CSRF token and session cookie, authenticated pages, REST API with basic or token authentication, release asset upload (multipart) and download with digest comparison, links generated from Host and scheme
- Example project: `examples/customer-apps/gitea/compose.yaml`

**ntfy v2.30.0** (`ntfy`): https://github.com/binwiederhier/ntfy. License: Apache-2.0 OR GPL-2.0-only. Dual licensed: LICENSE (Apache-2.0) and LICENSE.GPLv2 at tag v2.30.0 read; image label org.opencontainers.image.licenses "Apache-2.0, GPL-2.0"; the Apache-2.0 option is the one relied on. The image is Alpine 3.24.2 based with 16 OS packages under their own licenses; Drost does not redistribute this image.

- Image: `docker.io/binwiederhier/ntfy:v2.30.0@sha256:8563a39da2f5a47360618b2ab9200239c76b37f4145f6d627d9ab4368abd23f0` (released 2026-10-12; acquired directly from upstream; unmodified)
- `linux/amd64`: `sha256:fbdc720484cca95d544d50f76ad9e62d6e2f8a6912860e4afcf5210ae4764077`
- `linux/arm64`: `sha256:dd5cb099293378bb84d269975ad4f9bde5644a4af14a0d19224e4f28908fa694`
- Service port 8080; behaviors `token_auth`, `api`, `upload`, `download`, `streaming`, `websocket`
- Exercised: Access tokens issued through the account API, publish and poll API, attachment upload and download with digest comparison, newline-delimited JSON and server-sent event subscriptions, WebSocket subscription
- Example project: `examples/customer-apps/ntfy/compose.yaml`

Required combined behaviors: `session_auth`, `api`, `upload`, `download`, `streaming`.

### Budgets

| Budget | Value |
| --- | --- |
| Ready environment to verified scoped platform action | <= 30 minutes |
| Active human work | <= 10 minutes |
| Independent fresh installations (lead qualification) | 3, covering 2 applications |
| Core source edits / undocumented privileged commands / builder interventions | 0 / 0 / 0 |
| Clock starts | environment_ready: the declared prerequisites are present and the operator holds the declared permissions |
| Clock stops | verified_action: a scoped platform action reached the verified state and its effect was observed independently at the application |
| Relaxation | none: a run over budget is recorded as a failed run, with every wait, attempt and intervention retained |
| Builder rehearsals | Builder rehearsals are engineering evidence (CP-14/CP-15) and never count as independent installs (CP-17) |

Declared prerequisites (the environment is ready when all hold):

- An eligible Linux host (platforms, capacity) with the operator able to run docker (equivalent to root on that host)
- The customer application running as a Compose project on that host
- TLS certificate and private key files for the application's hostname, readable only by the operator, plus a client CA file when client certificates are required
- The publisher trust policy (public key and allowed artifact classes) obtained independently of the artifact download
- Network access to the artifact location and the pinned upstream registries, or an offline bundle already on the host
- Client name resolution for the application's hostname to the front door address

### Evidence ledger

Every run records a `drost.sentry.install-ledger.v1` document with: `run_id`, `run_class`, `operator`, `application`, `platform`, `host_class`, `environment`, `contract_version`, `artifacts`, `environment_ready_at`, `verified_action_at`, `finished_at`, `phases`, `ready_to_verified_seconds`, `total_elapsed_seconds`, `active_human_seconds`, `prerequisite_wait_seconds`, `download_wait_seconds`, `approval_wait_seconds`, `attempts`, `failures`, `interventions`, `core_source_edits`, `undocumented_privileged_commands`, `builder_interventions`, `support_contacts`, `resources_owned`, `resources_preserved`, `verified_action`, `budget_result`.

Run classes `independent`, `builder_rehearsal`; phase kinds `active_human`, `automated`, `wait_prerequisite`, `wait_download`, `wait_approval`; phases `obtain_artifacts`, `verify_artifacts`, `discover`, `draft_profile`, `review_plan`, `approve_plan`, `prepare`, `review_app_change`, `approve_app_change`, `cutover`, `verify_install`, `onboard_agent`, `scoped_action`, `verify_action`.

### Separate gates

| Gate | Owner | Status | Note |
| --- | --- | --- | --- |
| `e03-sc17-aws` | E03 SC-17 | open | Real AWS S3/KMS provider qualification; needs explicit authorization of account, region, prefix, permissions, cost and cleanup |
| `hosted-ci-signing` | E04 CP-12 / release | open | Official hosted CI execution, signing identity and attestations; local runs and test keys do not satisfy it |
| `legal-publication` | Drost | open | Final BSL, SDK, trademark and contribution terms; no license is granted by this repository |
| `independent-install` | E04 CP-17 | open | Three independently operated fresh installs across both applications |
| `node-sensors` | E05 | open | Kernel, process, flow and audit sensors |
| `kubernetes-containment` | E06 | open | Kubernetes deployment and workload containment |
| `ai-evaluation` | E07 | open | Actual customer and commercial AI agent evaluation; deterministic clients prove the platform milestone only |

<!-- END GENERATED -->

## Amendments

An amendment is added here with its date, reason and the evidence that
prompted it; it never silently changes a frozen budget or claim.

- **2026-10-28 (before any measurement).** The second capture-failure
  policy value was written as `capture_required`; the gateway's existing
  policy is named `evidence_required`. The value is corrected to the
  existing name and a test now ties the contract's values to the gateway's
  constants. No claim, scope or budget changed.

- **2026-11-25 (licensing enactment).** Trinity Cloud Inc. dba Drost enacted
  the Apache License, Version 2.0 (`LICENSE`, `NOTICE`, `LICENSING.md`) for
  Drost Sentry in place of the earlier unpopulated BSL 1.1 placeholder. The
  frozen E04 baseline table above is retained verbatim as historical record;
  current release gate status is governed by [release-gates.md](release-gates.md).
