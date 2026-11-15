# Implementation decisions

Decisions made while implementing the local platform foundation (E01). Each
entry records the choice, the reason and anything that needs Product/Engineering
Lead review. Entries are append-only; a superseded decision is marked, not
deleted. Times are Pacific Time (PT).

## IMP-001 — Go toolchain 1.27.3

- Date: 2026-10-24.
- Choice: `go 1.27.0` language version with `toolchain go1.27.3` in `go.mod`;
  the Makefile exports `GOTOOLCHAIN=go1.27.3`.
- Reason: Go 1.27.3 and 1.26.10 are the supported stable lines on this date.
  The locally installed Go 1.24.3 and cached 1.25.x toolchains are out of
  support. Go 1.27.3 was already present in the local module cache and runs on
  darwin/arm64; `GOTOOLCHAIN=auto` fetches it from the Go proxy elsewhere.
- Limit: only 1.27.3 is exercised. 1.26.x is not claimed.
- Superseded 2026-11-15: `toolchain go1.27.4` (and `GOTOOLCHAIN=go1.27.4`,
  build image `golang:1.27.4-bookworm`). `govulncheck` at the
  capacity-4c8g-r1 candidate found GO-2026-6859 (an HTTP/1 server crash, a
  `MaxBytesReader` header race in `net/http`) reachable from the gateway and
  platform servers in go1.27.3; go1.27.4 fixes it.

## IMP-002 — One module, separate binaries per authority

- Choice: `sentry-platform`, `sentry-gateway`, `sentry-fixture` and `drostctl`
  are separate commands in one module. Authority separation is enforced by
  credentials at runtime and by `internal/architecture` tests at build time
  (for example, the gateway binary cannot link the catalog, auth, API, action
  or detection packages).
- Reason: the contract allows one codebase with multiple command modes but
  requires distinct credentials and authority. Separate binaries make the
  boundary visible in the build graph, not only in configuration.

## IMP-003 — E01 gateway uses Go net/http, not Caddy (lead review requested)

- Choice: the E01 gateway is built on `net/http` and `httputil.ReverseProxy`.
  Capture and policy enforcement are ordinary `http.Handler` middleware so a
  Caddy `caddyhttp.MiddlewareHandler` adapter can host the same code later.
- Reason: Caddy v2 pulls on the order of 150 transitive modules, each needing
  per-artifact license review before it can be linked. The E01 profile is a
  local direct edge with HTTP/1.1 and optional test TLS, which `net/http`
  supports directly. The predecessor capture middleware wrote plaintext body
  files and drained bodies without bounds; it is not reusable as-is.
- Lead review: the implementation contract asks for "the audited existing
  Caddy capture direction where practical". This decision judges it not
  practical for E01 without unreviewed dependency growth, and keeps the adapter
  direction open. Production edge/protocol qualification remains E02.

## IMP-004 — bbolt v1.5.0 single-owner catalog

- Choice: `go.etcd.io/bbolt` v1.5.0 (MIT) for the platform catalog and the
  gateway's producer spool index, behind store interfaces.
- Reason: permissive, pure Go, transactional with fsync on commit, already used
  by the predecessor. One process owns each database file; no sharing between
  replicas or processes. The production catalog remains a later PostgreSQL
  adapter.

## IMP-005 — Standard-library cryptography only

- Choice: AES-256-GCM, HKDF-SHA-256, SHA-256 and `crypto/rand` from the Go
  standard library. No third-party cryptography and no custom primitives.
- Reason: reviewed standard primitives are required; the standard library
  provides all of them.

## IMP-006 — JSON configuration and profiles

- Choice: local profiles and component configuration are JSON with strict
  decoding (unknown fields rejected).
- Reason: avoids a YAML dependency and its review; strict decoding lets
  unsupported configuration fail before any mutation.

## IMP-007 — The gateway forwards the request query exactly

- Date: 2026-10-24.
- Choice: the reverse proxy restores the client's raw query after
  `httputil.ReverseProxy` re-encodes queries that contain `;` or invalid
  percent-escapes.
- Reason: a capture gateway must not silently change application input; the
  stdlib behavior would drop parameters (for example `host=127.0.0.1;id`) so
  the application and the evidence would disagree. Sentry's own policy matching
  canonicalizes queries strictly and treats `;` and invalid escapes as
  indeterminate (deny policies match, exemptions do not), so enforcement stays
  conservative. Detection parses such queries leniently, as an application
  might.
- Test: `internal/gateway` `TestGatewayForwardsQueryExactly`.

## IMP-003 disposition — accepted for E01

- Date: 2026-10-25.
- Lead disposition: accepted at `11c93c7` for the local HTTP/1.1 foundation.
  The native and Compose development profiles use the same public contracts.
  No Caddy, HTTP/2, HTTP/3 or pre-parser capture qualification is inferred.
- E02 must qualify its pinned adapter/protocol choices with real traffic and
  record coverage explicitly; a wholesale proxy rewrite is not a prerequisite
  unless the required behavior cannot be implemented and verified otherwise.
