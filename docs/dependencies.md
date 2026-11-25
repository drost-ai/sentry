# Dependency and license inventory

Policy: Apache-2.0, MIT, permissive BSD and PostgreSQL-style licenses are
acceptable in principle after checking the exact terms of the actual artifact.
Copyleft, source-available and unknown terms are not approved by default. A
dependency is reviewed per exact version; a family name is not approval.

`internal/architecture.TestShippedBinariesLinkOnlyReviewedModules` fails the
build if any binary links a module that is not listed under "Linked into
binaries" below. Regenerate the linked list with `make deps`.

## Toolchain

| Component | Version | License | Use | Notes |
| --- | --- | --- | --- | --- |
| Go toolchain and standard library | go1.27.4 | BSD-3-Clause (Go project LICENSE) | Compiler, runtime, standard library linked into every binary | Pinned via `toolchain go1.27.4` in `go.mod` |
| Python | 3.14.7 (developer host) | PSF-2.0 | Runs the independent contract client and qualification harness; standard library only | Not shipped inside any Go binary |

## Developer tools (not linked, not in go.mod)

| Tool | Version | License | Use | Notes |
| --- | --- | --- | --- | --- |
| `golang.org/x/vuln/cmd/govulncheck` | v1.8.0 | BSD-3-Clause (LICENSE verified in the module archive, Copyright 2009 The Go Authors) | `make vuln`: known-vulnerability scan of the module's reachable code (EC-14 qualification step) | Run with `go run` at the pinned version from the module proxy; it and its own requirements (`x/mod`, `x/sync`, `x/telemetry`, `x/tools`, `go-cmp`, `go-cmdtest`, `renameio`) are not added to `go.mod` and are linked into no Sentry binary. It downloads the Go vulnerability database (vuln.go.dev) at run time, so its result depends on the database snapshot it reports; a clean result is not proof that no unknown vulnerability exists. |

## Linked into binaries

| Module | Version | SPDX | Linked packages | Review |
| --- | --- | --- | --- | --- |
| `github.com/drost-ai/sentry` | this repository | Apache-2.0 ([LICENSE](../LICENSE), [NOTICE](../NOTICE), [LICENSING](../LICENSING.md)) | `cmd/...`, `internal/...` | Owned by Trinity Cloud Inc. dba Drost |
| `go.etcd.io/bbolt` | v1.5.0 (2026-06-03) | MIT | `go.etcd.io/bbolt`, `bbolt/errors`, `bbolt/internal/common`, `bbolt/internal/freelist` | MIT text verified in the module archive (Copyright 2013 Ben Johnson). The library package imports only the standard library and `golang.org/x/sys`. Its `go.mod` also lists cobra, testify, gofail, x/perf and x/tools for its own CLI/tests/tools; those are not linked into Sentry binaries. |
| `golang.org/x/sys` | v0.45.0 (required by bbolt v1.5.0) | BSD-3-Clause | `golang.org/x/sys/unix` (and `windows` on Windows builds) | BSD-3-Clause text verified in the module archive (Copyright 2009 The Go Authors). |
| `github.com/jackc/pgx/v5` | v5.11.0 (2026-09-07) | MIT | `pgx/v5`, `pgconn` (and its `ctxwatch`, `internal/bgreader`), `pgproto3`, `pgtype`, `pgxpool`, `internal/*` | E03 SC-03 PostgreSQL catalog; `sentry-platform` only. MIT text verified (Copyright 2013-2021 Jack Christensen). Archive `h1:IzBBtyK9AHqf98cctWFifYSci2hgQR/cd56wB4p+ogg=`. |
| `github.com/jackc/pgpassfile` | v1.0.0 | MIT | `pgpassfile` | Required by pgx (password file parsing; Sentry passes the DSN from its own secret file). MIT text verified. |
| `github.com/jackc/pgservicefile` | v0.0.0-20240606120523-5a60cdf6a761 | MIT | `pgservicefile` | Required by pgx (service file parsing). MIT text verified. |
| `github.com/jackc/puddle/v2` | v2.2.2 | MIT | `puddle/v2`, `internal/genstack` | Connection pool behind `pgxpool`. MIT text verified. |
| `golang.org/x/sync` | v0.22.0 (2026-07-01; required by golang.org/x/text v0.41.0, see below; bbolt v1.5.0 requires v0.20.0 and pgx v0.17.0) | BSD-3-Clause | `semaphore` | Used by puddle. BSD-3-Clause text verified (Copyright 2009 The Go Authors). Raised from v0.20.0 with x/text (E03 SC-16). |
| `golang.org/x/text` | v0.41.0 (2026-08-11) | BSD-3-Clause | `cases`, `language`, `secure/precis`, `unicode/norm`, `transform`, … | SASLprep of SCRAM passwords in pgconn. BSD-3-Clause text verified (Copyright 2009 The Go Authors). Raised from v0.29.0 in E03 SC-16: `make vuln` found GO-2026-6629 (panic parsing crafted input in `secure/precis`, fixed in v0.41.0) and GO-2026-5970 (infinite loop on invalid input, fixed in v0.39.0), both reachable from `pgcat.Open` through pgx's SCRAM authentication. |
| `github.com/aws/aws-sdk-go-v2` | v1.47.3 | Apache-2.0 | `aws`, `aws/arn`, `aws/defaults`, `aws/middleware`, `aws/protocol/{query,restjson,xml}`, `aws/ratelimit`, `aws/retry`, `aws/signer/v4`, `aws/transport/http`, `internal/*` | E03 SC-06/SC-07 S3 archive and KMS key adapters; `sentry-platform` only. Apache-2.0 LICENSE.txt and NOTICE.txt (Copyright Amazon.com, Inc.; Copyright 2014-2015 Stripe, Inc.) verified; `internal/sync/singleflight` carries the Go project's BSD-3-Clause text. The NOTICE accompanies any distribution of the binary. |
| `github.com/aws/aws-sdk-go-v2/service/s3` | v1.114.3 | Apache-2.0 | `service/s3`, `service/s3/types`, `service/s3/internal/*` | S3 archive adapter. LICENSE.txt verified. |
| `github.com/aws/aws-sdk-go-v2/service/kms` | v1.61.4 | Apache-2.0 | `service/kms`, `service/kms/types` | KMS key provider. LICENSE.txt verified. |
| `github.com/aws/aws-sdk-go-v2/config`, `credentials` | v1.33.9, v1.20.9 | Apache-2.0 | `config`, `config/internal/ini`, `credentials`, `credentials/{ec2rolecreds,endpointcreds,processcreds,ssocreds,stscreds,logincreds}` | Credential sources selected in the profile (default chain or an owner-only static file; optional role assumption). LICENSE.txt verified. |
| SDK-internal modules | `aws/protocol/eventstream` v1.7.22, `feature/ec2/imds` v1.20.3, `internal/configsources` v1.5.6, `internal/endpoints/v2` v2.8.6, `internal/v4a` v1.5.6, `service/internal/accept-encoding` v1.13.21, `service/internal/checksum` v1.11.7, `service/internal/presigned-url` v1.14.6, `service/internal/s3shared` v1.20.6, `service/signin` v1.10.4, `service/sso` v1.38.4, `service/ssooidc` v1.43.4, `service/sts` v1.51.4 | Apache-2.0 | Required by the clients above | Each module's LICENSE.txt verified (Apache License 2.0). |
| `github.com/aws/smithy-go` | v1.28.5 | Apache-2.0 | `smithy-go` and its `encoding`, `middleware`, `transport/http`, `ptr`, `waiter`, … packages | Apache-2.0 LICENSE and NOTICE (Copyright Amazon.com, Inc.) verified; `internal/sync/singleflight` and `transport/http/protocol/internal/json/internal/stdlib` carry the Go project's BSD-3-Clause text. |

The release inventory records the upstream module license separately from the
SPDX conclusion for incorporated code. The AWS SDK core and Smithy packages
contain Go-derived BSD-3-Clause code. The Segment JSON codec also contains
Go-derived BSD-3-Clause code. Their applicable archives carry the reviewed
nested license files and source notices under `licenses/`.

The Go distribution includes the Go license, a patent grant and attribution
within individual source files. The release builder checks source and excerpt
digests before including these notices, including the amd64 memory-copy
attribution on amd64. The Go standard library's SPDX conclusion is
`NOASSERTION` pending review of its incorporated terms.

`sentry-frontdoor` and `sentry-restoration` (E04) link no third-party
module at all (`internal/architecture.TestEdgeBinariesStayIndependent`).
Release builds (`scripts/release`, [release artifacts](release-artifacts.md))
read the reviewed module set from `deploy/dependencies/inventory.json` and
refuse to package a binary that links anything else; each artifact carries
the license and notice files of exactly the modules its binaries link.

### MCP stdio bridge (E04 CP-10), `sentry-mcp` only

Reviewed 2026-10-28 at these exact versions (archives from the Go module
proxy; `internal/architecture.TestMCPBridgeBoundary` keeps them out of every
other binary). Versions are the newest release at least two weeks old on
that date.

| Module | Version (published) | SPDX | Archive hash (`go.sum` h1) | Review |
| --- | --- | --- | --- | --- |
| `github.com/modelcontextprotocol/go-sdk` | v1.8.0 (2026-09-04) | Apache-2.0 AND MIT | `h1:KIvahhYqwtbeniWVPs3TcXEA7b8jEtwfBpOTAI+Urx4=` | The official MCP Go SDK. Its LICENSE states the project's transition: new and relicensed contributions under Apache-2.0, contributions not yet relicensed under MIT; both texts are in the file and ship with the binary. Documentation is CC-BY-4.0 and is not linked. Negotiates MCP 2026-07-28, 2025-11-25, 2025-06-18, 2025-03-26 and 2024-11-05. |
| `github.com/google/jsonschema-go` | v0.4.3 (2026-04-17) | MIT | `h1:/DBOLZTfDow7pe2GmaJNhltueGTtDKICi8V8p+DQPd0=` | Tool schema types and validation in the SDK. |
| `github.com/segmentio/encoding` | v0.5.4 (2026-03-10) | MIT | `h1:OW1VRern8Nw6ITAtwSZ7Idrl3MXCFwXHPgqESYfvNt0=` | JSON codec used by the SDK. |
| `github.com/segmentio/asm` | v1.1.3 (2021-12-08) | MIT | `h1:WM03sfUOENvvKexOLp+pCqgb/WDjsi7EK8gIsICtzhc=` | Required by segmentio/encoding (Go assembly, no cgo). |
| `github.com/yosida95/uritemplate/v3` | v3.0.2 (2022-04-19) | BSD-3-Clause | `h1:Ed3Oyj9yrmi9087+NczuL5BwkIc4wvTb5zIM+UJPGz4=` | URI templates (MCP resources; the bridge offers none). |
| `golang.org/x/oauth2` | v0.35.0 (2026-01-12) | BSD-3-Clause | `h1:Mv2mzuHuZuY2+bkyWXIHMfhNdJAdwW3FuWeCPYN5GVQ=` | Linked through the SDK's auth helpers; the stdio bridge performs no OAuth. |
| `golang.org/x/time` | v0.15.0 (2026-02-11) | BSD-3-Clause | `h1:bbrp8t3bGUeFOx08pvsMYRTCVSMk89u4tKbNOZbp88U=` | Rate limiting inside the SDK. |

The SDK's `go.mod` also lists golang-jwt, go-cmp and x/tools for its own
auth, tests and tools; they are not compiled into `sentry-mcp`.

bbolt and x/sys are linked into `sentry-platform` (catalog) and, from PF-05,
`sentry-gateway` (producer spool index); `drostctl` and `sentry-fixture` must
not link them. pgx and its dependencies are linked into `sentry-platform`
only (E03 SC-03); `internal/architecture` forbids them, and the catalog
packages, in `sentry-gateway` and `drostctl`. The AWS SDK modules are
likewise linked into `sentry-platform` only (E03 SC-07); `sentry-fixture`
(including its test-only S3/KMS protocol fixture) links no third-party
module. `go.sum` also lists modules that bbolt's own `go.mod` requires
for its CLI, tests and tools (cobra, pflag, testify, gofail, x/perf, x/tools,
yaml.v3, go-spew, go-difflib, mousetrap, go-moremath); they are part of the
module graph only and are not compiled into any Sentry binary.

## Reviewed for E03, linked when first used

These exact versions were reviewed during E03 SC-01
([custody contract](e03-custody-contract.md#13-dependencies-and-reference-artifacts)).
Each moves into the "Linked into binaries" table, with the binaries that
link it, in the ticket that first imports it. Versions were chosen as the
newest release at least two weeks old on 2026-10-26. License texts were read
in the module archives fetched from the Go module proxy, whose `go.sum`
hashes are listed.

| Module | Version | SPDX | Archive hash (`go.sum` h1) | Review |
| --- | --- | --- | --- | --- |
| `github.com/jackc/pgx/v5` | v5.11.0 (2026-09-07) | MIT | `h1:IzBBtyK9AHqf98cctWFifYSci2hgQR/cd56wB4p+ogg=` | Linked since SC-03 (see above). Uses the standard library's crypto for SCRAM; no x/crypto. |
| `github.com/aws/aws-sdk-go-v2` | v1.47.3 (2026-10-09) | Apache-2.0 | `h1:HRoT/MkNi3bjO5xF4dCzLzvVmkvRGHj3/cLINDnJejk=` | Apache-2.0 LICENSE.txt and NOTICE.txt (Copyright Amazon.com, Inc.; Copyright 2014-2015 Stripe, Inc.). `internal/sync/singleflight` carries the Go project's BSD-3-Clause text. The NOTICE must accompany distributed binaries. |
| `github.com/aws/aws-sdk-go-v2/service/s3` | v1.114.3 (2026-10-09) | Apache-2.0 | `h1:NyeuyXkZL476uoAowNActm4XJO1QPKf7aassgXHpiqA=` | Same SDK license. Pulls SDK-internal modules: `aws/protocol/eventstream` v1.7.22, `internal/configsources` v1.5.6, `internal/endpoints/v2` v2.8.6, `internal/v4a` v1.5.6, `service/internal/accept-encoding` v1.13.21, `service/internal/checksum` v1.11.7, `service/internal/presigned-url` v1.14.6, `service/internal/s3shared` v1.20.6 (each Apache-2.0 LICENSE.txt). |
| `github.com/aws/aws-sdk-go-v2/service/kms` | v1.61.4 (2026-10-09) | Apache-2.0 | `h1:vW7497x7W6ucLJAqDt96jIdO4+IWLMB3p98UubwjdqM=` | Same SDK license. |
| `github.com/aws/aws-sdk-go-v2/config`, `credentials` | v1.33.9, v1.20.9 (2026-10-09) | Apache-2.0 | recorded in `go.sum` when linked | Default credential chain and STS assume-role. Pull `feature/ec2/imds` v1.20.3, `service/sso` v1.38.4, `service/ssooidc` v1.43.4, `service/sts` v1.51.4, `service/signin` v1.10.4 (each Apache-2.0). |
| `github.com/aws/smithy-go` | v1.28.5 | Apache-2.0 | `h1:OqbqKtzY9NUnr2yAe9+hiTdFb20tNaK/lI0PMOGXX9k=` | Apache-2.0 LICENSE and NOTICE (Copyright Amazon.com, Inc.). `internal/sync/singleflight` and `transport/http/protocol/internal/json/internal/stdlib` carry the Go project's BSD-3-Clause text. |

PostgreSQL itself is a separately running server, never linked:

| Artifact | Pin | License | Use |
| --- | --- | --- | --- |
| `postgres:17.11-bookworm` (Docker official image) | index digest `sha256:858bb5e98eed02eb8cafbcdc007f9a65d1b613972028944a8ec2133ccaf80d27` (published 2026-10-21) | PostgreSQL License for the server; the Debian base image's packages under their own licenses | Engineering Compose profile (`deploy/compose/engineering-profile.json`: the `postgres` service of a compose-managed catalog, rendered with this exact digest) and Linux qualification runs. Pulled by digest at `drostctl local start`; not redistributed by this repository, and no Sentry binary links it. |
| PostgreSQL on the developer host | Homebrew `postgresql@17` 17.4 here (17.11 is current) | PostgreSQL License | Native test harness only; each run records the server version it used. |

## Public TLS trust data in OCI images

The runtime, edge, and sensor scratch images carry the unmodified
[versioned curl extract of Mozilla's public server-auth roots](https://curl.se/docs/caextract.html)
at `/etc/ssl/certs/ca-certificates.crt`. Go uses that standard Linux path
for system trust. The release build reads only the vendored bytes and
verifies the checksum, root count, and license file in the reviewed
`public_ca_roots` dependency inventory. Go modules, local build-machine
trust, the CLI's use of its host trust, and service-specific private CA
settings are separate.

This specific certificate data is identified as MPL-2.0 in the signed
dependency inventory and SPDX SBOM. Its exact corresponding NSS source
form and digest are included in the image's `/licenses/mozilla-ca-roots/SOURCE.txt`
alongside the MPL text. The parent image's product terms are recorded
separately in `/licenses/LICENSE`, `/licenses/NOTICE` and `/licenses/LICENSING.md`.

To rotate the bundle, select a dated curl archive and verify its
published SHA-256. Match the decoded certificate set to the pinned
Mozilla NSS source using curl's offline extractor in a separate review.
Review removals as well as additions and update the vendored bundle,
version, source form, SHA-256s and root count in the same commit.
Rebuild and verify both architecture artifacts and their inventory and
notices. The ordinary build has no network fetch or build-machine trust
import. The PEM extract has Go/Linux certificate-pool semantics; it
does not reproduce all of Firefox's browser-specific trust constraints.

## Runtime components of customer installations (E04 CP-03)

A customer installation can run third-party software Drost does not
build: today only the PostgreSQL image of a Compose-managed catalog.
Each such component is pinned in a dependency manifest,
`drost.sentry.dependency-manifest.v1`
([internal/deps/runtime-dependencies.json](../internal/deps/runtime-dependencies.json)),
which every release carries as its signed document `runtime-dependencies`
and drostctl follows for installations of that release (a release without
one uses the copy built into drostctl, and the plan says so).

| Component | Pin | Contents and licenses | Owner |
| --- | --- | --- | --- |
| `postgresql` | `docker.io/library/postgres` index `sha256:858bb5e9…ccaf80d27` (tag 17.11-bookworm, informational); linux/amd64 manifest `sha256:ec4dfc65…33a94bb`, configuration `sha256:e4bdd2f9…05a52618`; linux/arm64 manifest `sha256:f97ca603…7076f8e`, configuration `sha256:8942ba4a…4bf44559be` | PostgreSQL 17.11 (Debian package 17.11-1.pgdg12+2): PostgreSQL License; gosu 1.19: Apache-2.0; Debian 12 base packages under their own licenses, including GPL-2.0, GPL-3.0 and LGPL-2.1 | The installation, when `catalog.postgresql.compose` is set (its volume is installation data) |

**Acquisition.** Never by tag. `drostctl install prepare` (step
`dependencies`) makes each required component available under a local
tag (`drost-sentry-dep-postgresql:17.11-bookworm-<arch>-<config>`) that
the Compose project runs with `pull_policy: never`, so Compose itself
fetches nothing:

- an image the engine already holds is used only when it is the pinned
  image. Its ID must be the pinned configuration digest on the classic
  image store, or the pinned platform manifest digest on Docker's
  containerd image store (preview contract 2026-11-16.1);
- `dependencies.acquisition: upstream` (default) pulls the platform
  manifest digest from the origin and checks the pulled image's ID the
  same way;
- `dependencies.acquisition: offline` never contacts a registry: a missing
  component is loaded from `dependencies.cache_dir`, or the step stops
  with the commands to run. An unavailable or unverifiable pin always
  stops the operation; nothing is substituted.

**Customer cache (offline hosts).** `drostctl deps fetch -out DIR` pulls
each pinned platform image by digest from upstream and archives it with
`docker save` plus an index (`drost.sentry.dependency-cache.v1`). The index
is a convenience, not a trust root: `drostctl deps verify -cache DIR`
(no Docker needed) and every load check each archive against the
manifest itself, as one image whose configuration has the pinned digest,
platform and architecture and whose every layer hashes to its diff ID.
`drostctl deps load -cache DIR` loads only a verified archive.
`drostctl deps status -profile P` shows what the installation requires
and whether the engine holds it.

**Delivery and obligations.** Direct upstream: the customer obtains the
image from Docker Hub under its terms. Customer cache: the customer makes
the copy from upstream and carries it; Drost ships nothing. Drost
redistribution (hosting or shipping the image in a Drost bundle): **not
offered**. It would make Drost a distributor of the image's GPL/LGPL
Debian packages and require version-matched source fulfillment
(corresponding source for each package at the exact version, kept
available for the required period). That is a legal gate, not something
this preview provides; the manifest states it per component.

**Adopted services.** A customer-supplied PostgreSQL 17 (DSN files) is
not acquired or owned: drostctl never pulls, stops, upgrades, re-owns or
deletes it, and Sentry uses only its own schema and roles. Docker Engine
and Compose are the customer's; `drostctl discover` reports their
versions against the preview's supported range and nothing installs or
changes them. Installer privileges (Docker access, the owner DSN used by
the one-off migration) are separate from the runtime credentials the
platform holds (the runtime role only).

## Kernel collector (E05 sensors)

The node sensor reads Tetragon's JSON export and metrics; Tetragon itself
is a separate program the customer installs and owns (direct customer
acquisition from upstream by digest, values in
[deploy/sensor/tetragon-values.yaml](../deploy/sensor/tetragon-values.yaml)).
The resolved inventory of the pinned release is
[deploy/dependencies/collector-tetragon-v1.7.1.json](../deploy/dependencies/collector-tetragon-v1.7.1.json)
(`drost.sentry.collector-inventory.v1`, reviewed 2026-10-29 from the
linux/amd64 images pulled by digest):

| Component | Pin | Contents and licenses |
| --- | --- | --- |
| `quay.io/cilium/tetragon` | index `sha256:afc9458b…6b84a02`, linux/amd64 configuration `sha256:1d3ace67…249f79af` | Alpine 3.24.1 (29 packages: GPL-2.0-only, GPL-2.0-or-later, GPL-3.0-or-later, LGPL-2.1-or-later, MPL-2.0 AND MIT, MIT, Apache-2.0, BSD, Zlib, X11); `tetragon`, `tetra` (Go 1.26.7; project Apache-2.0); `bpftool`, `gops`; 94 BPF objects (83 `Dual BSD/GPL`, 7 cgroup trackers `GPL`, 4 without a license section); no license or notice files in the image |
| `quay.io/cilium/tetragon-operator` | index `sha256:cd8b71f6…b591379`, linux/amd64 configuration `sha256:2564992d…80e9705` | one static Go binary (Go 1.26.7) |
| Go modules of the three Go binaries | 105 modules at the build-info versions | Apache-2.0 (46), MIT (31), BSD-3-Clause (23), BSD-2-Clause (2), ISC (1), Apache-2.0 AND MIT (1), MPL-2.0 (`github.com/hashicorp/golang-lru/v2` v2.0.7) |

**Obligations.** Direct customer acquisition is the supported route:
Sentry ships none of these files, and the agent only reads Tetragon's
export and metrics. Drost redistribution is **not offered**: the image
carries GPL/LGPL packages, GPL-only BPF objects and an MPL-2.0 module and
ships no notices, so redistribution would need corresponding source and
notices (a legal gate, as for PostgreSQL above). The sentry-sensor image
itself contains only the static `sentry-sensor` binary (this repository's
code, the Go standard library, bbolt and x/sys).

## Container images (Compose development path)

| Image | Pin | Role | Shipped in runtime image | Review |
| --- | --- | --- | --- | --- |
| `golang:1.27.4-bookworm` | `sha256:4fa7c968ba93f1635670522dbb01a2c78150443e1385746924566079f36570ea` | Build stage only (compiles the binaries) | No | Build tool; its Debian packages are not copied into the runtime stage |
| `scratch` | — | Runtime base | Yes (empty) | Contains no packages; the runtime image holds only the three static Sentry binaries |

The runtime image therefore contains only this repository's code plus the Go
standard library, bbolt and x/sys as linked above. These images are local
development artifacts and are not published.
