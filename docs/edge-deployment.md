# Edge deployment with drostctl (E02 profiles)

This runbook installs, verifies, changes and rolls back the E02 edge profiles
on one host with `drostctl`, using only the files in this repository. It is
written for an operator or a deployment agent working within a bounded
remit: every step is a `drostctl` command whose effect is shown in a
reviewable plan first. Nothing here provisions cloud resources, changes
host firewall/DNS/systemd, or touches Docker resources the profile does not
own.

The profiles are local qualification setups, not production installations:
listeners bind loopback (or a private Compose network), evidence stays
`local_only`, and the proxies are labeled fixture simulations.

## Profiles

| Profile | File | Mode | Clients connect to | Client identity |
| --- | --- | --- | --- | --- |
| `direct-tls` | `deploy/edge/direct-tls/profile.json` | native | the gateway's TLS listener | TCP peer of the gateway |
| `direct-tls` (two sources) | `deploy/compose/edge-profile.json` | compose | the gateway container (TLS) | TCP peer; two client containers at declared addresses |
| `proxy-v2` | `deploy/edge/proxy-v2/profile.json` | native | the PROXY v2 sender fixture | PROXY v2 source asserted by an allowed sender |
| `l7-append` | `deploy/edge/l7-append/profile.json` | native | the L7 proxy fixture | rightmost `X-Forwarded-For` element from a trusted proxy that presents the origin token |

`deploy/edge/manifest.json` lists each profile's adapters, provenance and
limits. The edge contract is in [e02-edge-contract.md](e02-edge-contract.md).

A v2 profile (`drost.sentry.local-profile.v2`) is a v1 profile plus an
`edge` section:

- `profile`: `direct-tls`, `proxy-v2` or `l7-append`.
- `tls` (required for `direct-tls`): `source` `local_ca` (drostctl issues a
  local test CA and certificates under the state directory; not for
  production) or `files` (`cert_file`, `key_file`, optional `client_ca_file`,
  relative to the profile); `client_auth` `none`, `request` or `require`;
  `min_version` `1.2` or `1.3`.
- `trust`: `rule_id`, `revision` and, for the proxy profiles,
  `trusted_senders` (IPv4 CIDR prefixes). The target configuration and the
  gateway configuration both carry this rule; a new revision revalidates
  source controls.
- `proxy.listen` (proxy profiles): where the fixture proxy listens.
- `protocols`: `http2` (over TLS only), `http3` and `h2c` (must be `false`;
  they are unavailable), `upstream_alt_svc` `strip` (default posture: an
  upstream cannot advertise a path around the gateway) or `pass`.
- `body_inspection`: the target's body-clause bounds (see
  [actions](actions.md#body-controls-e02)).
- `live_disabled`: one record per transaction instead of live segments.
- `diagnostics.delivery_trace`: each gateway appends one JSON line per
  delivered record to `delivery-trace.jsonl` in its state directory
  (owner-only): sequence, evidence ID, kind, stage, blob count and bytes,
  and the observed, completed, sealed, picked, upload, commit,
  `local_durable_at` and delivered times. It holds no evidence content. It
  is a measurement aid (the E03 delivery baseline uses it), off by default.
- `recovery.emergency_key`: issue the platform's emergency activation key.
  Placing a copy at the operator's pre-staged path executor is the
  operator's step; `drostctl local restoration` runs the restoration
  procedure (preflight key check, start, end, reissue, confirm closure,
  list; an interrupted start, end or reissue completes when the same
  command is run again; see
  [gateway policies](gateway-policies.md#canary-rollback-and-emergency-restoration-e02)).
- `two_source` (compose only): `subnet` (a private IPv4 prefix no other
  Docker network uses), `client_a`, `client_b`.

## Prerequisites

- Go toolchain from `go.mod` to build the binaries: `make build` (writes
  `bin/`).
- Compose mode only: Docker with Compose v2 (qualified with Docker 20.10.14
  and Compose v2.5.0 on linux/arm64). The image build uses the pinned
  `golang:1.27.3-bookworm` base image.
- Free loopback ports for the profile's listeners. Edit the `listen` fields
  if another installation uses them.

## Install and verify

```sh
make build
bin/drostctl local validate -profile deploy/edge/direct-tls/profile.json
bin/drostctl local plan     -profile deploy/edge/direct-tls/profile.json -out plan.json
```

Review the plan before applying it. Check:

- **`edge profile …; clients connect to …`**: the address clients use.
- **`tls`**: where TLS terminates, the certificate source and path, client
  authentication, and minimum version.
- **`trust`**: the rule, revision, how the client identity is determined, and
  the trusted senders or proxies.
- **`protocols`**: HTTP/1.1 and HTTP/2 offered; h2c and HTTP/3 unavailable;
  the Alt-Svc posture; CONNECT refused.
- **`body inspection`**: bounds, mode and matcher.
- **`capture failure policy`** and **`live publication`**.
- **`recovery`** and **`bypass`**: in native mode the fixture origin is
  reachable on host loopback around the gateway (a development fixture). In
  Compose mode the origin is not published.
- **`executes …` / `binds …`**: the binary, build-context, manifest and TLS
  file digests the plan binds. A later change to any of them is drift, and
  `start` refuses it.
- **`not performed`**: what drostctl will not do.

Then:

```sh
bin/drostctl local apply  -profile deploy/edge/direct-tls/profile.json -plan plan.json
bin/drostctl local start  -profile deploy/edge/direct-tls/profile.json
bin/drostctl local verify -profile deploy/edge/direct-tls/profile.json
```

`apply` refuses a plan that no longer matches the profile, binaries or
state, and never overwrites keys or credentials. `verify` prints a JSON
report and fails unless every check passed. Its checks:

- `gateway_forwarded`, `upstream_received` and `evidence_committed`;
- `edge_request_forwarded` (through the profile's client path);
- `tls_terminated_by_gateway` and `http2_negotiated` (TLS profiles);
- `client_certificate_required` (`client_auth: require`);
- `no_alt_svc_advertised`;
- `client_identity_recorded`: the platform recorded the request under the
  profile's resolution method, trust rule and revision;
- `direct_origin_refused` (`proxy-v2`, `l7-append`): a request sent to the
  gateway listener itself, around the proxy, is refused (the PROXY v2
  listener drops a connection without a header from an allowed sender; the
  L7 listener answers a Sentry 403 `origin_not_admitted` to anything but an
  authenticated trusted proxy) and the application never receives it.

Compose two-source:

```sh
bin/drostctl local plan   -profile deploy/compose/edge-profile.json -out plan.json
bin/drostctl local apply  -profile deploy/compose/edge-profile.json -plan plan.json
bin/drostctl local start  -profile deploy/compose/edge-profile.json
bin/drostctl local verify -profile deploy/compose/edge-profile.json
```

`verify` also runs the `client-a` and `client-b` containers (Compose
profile `clients`, `--rm`). It checks `two_source_clients_ran` and
`two_sources_distinct`: both containers' addresses were recorded as
resolved, distinct sources. The project is `drost-sentry-<installation>`,
with its own image tag, network and state directory (`.state-edge`), so it
never replaces or touches the E01 Compose project or any other container.

Measured on the development Mac (2026-10-25 PT):

| Step | Time |
| --- | --- |
| Native profiles, plan to verified | 0.9–1.8 s |
| Compose, apply + start, with cached images | 14 s |
| Compose, verify including both client containers | 2 s |

The run log is in `docs/qualification/e02-runs/compose-two-source.log`.

## Change and roll back

A change is a profile edit, a fresh plan, a reviewed apply and a restart:

```sh
# edit the profile, e.g. edge.trust.revision 1 -> 2
bin/drostctl local plan    -profile <profile> -out plan.json   # shows "update config"
bin/drostctl local apply   -profile <profile> -plan plan.json
bin/drostctl local restart -profile <profile>
bin/drostctl local verify  -profile <profile>
```

To roll back, restore the previous profile content (from version control)
and run the same four commands. Evidence, keys and credentials are kept
across changes. Policy rollback without a restart is
`bin/drostctl local recover -profile <profile> -op restore-policy-set -set-revision N -reason "..."`
(see [gateway policies](gateway-policies.md)).

`bin/drostctl local stop -profile <profile>` stops the processes (native) or
runs `docker compose down` for the profile's own project (Compose). It
removes only that project's containers and network and keeps the state
directory and image.

## Preflight errors and alternatives

| Error mentions | Meaning | Supported alternative |
| --- | --- | --- |
| `HTTP/3 is unavailable` | `protocols.http3: true` | HTTP/2 over TLS |
| `cleartext HTTP/2 is unavailable` | `protocols.h2c: true` | `http2` with `tls` |
| `HTTP/2 is offered over TLS only` | `http2` without `tls` | add `tls`, or set `http2: false` |
| `needs edge.tls` | `direct-tls` without TLS | `tls.source: local_ca` or `files` |
| `edge.tls.cert_file: ... no such file` | missing operator certificate | supply the files, or use `local_ca` |
| `needs edge.trust.trusted_senders` | proxy profile without trusted senders | the proxies' IPv4 CIDR prefixes |
| `IPv6 is not qualified` | IPv6 listener or sender | IPv4 loopback or private IPv4 |
| `is supported in native mode` | proxy profile in Compose | native mode, or `direct-tls` in Compose |
| `needs compose mode` | `two_source` in native mode | the Compose profile; natively, the source tests in `internal/gateway` use a second host address where the host has one |
| `overlaps Docker network` | the two-source subnet is in use | another private /24 |
| `drift` | binary, build input, manifest or TLS file changed after apply | review a fresh plan and apply it |

No error is resolved by silently lowering coverage. A missing capability is
reported, never emulated.

## Limits

- Local profiles only: no ACME, no provider load balancers, CDNs or ingress
  controllers, no Kubernetes, no control-plane high availability.
- The PROXY v2 sender and L7 proxy are fixture simulations; they qualify the
  gateway's listeners, not any product.
- HTTP/3, h2c and IPv6 are not offered or qualified.
- The native profiles exercise one client address (loopback). Two actual
  sources are exercised by the Compose profile, and natively by the
  `internal/gateway` source tests where the host has a second IPv4 address.
