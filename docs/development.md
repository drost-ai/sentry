# Development

## Prerequisites

- Go: the module pins `toolchain go1.27.4`. Any Go 1.21+ `go` command with
  `GOTOOLCHAIN=auto` (the default) downloads and uses it; the Makefile exports
  `GOTOOLCHAIN=go1.27.4`.
- Python 3.12+ (standard library only) for the independent contract client and
  qualification harness.
- Docker with Compose v2 is optional and only needed for the Compose
  development path.

No private repository, model provider account or cloud credential is needed.

## Commands

| Command | Purpose |
| --- | --- |
| `make build` | Build `bin/sentry-platform`, `bin/sentry-gateway`, `bin/sentry-fixture`, `bin/drostctl` |
| `make test` | Unit and in-process integration tests |
| `make race` | Tests with the race detector |
| `make check` | gofmt check, `go vet`, `go mod tidy -diff`, tests |
| `make vuln` | Known-vulnerability scan with the pinned `govulncheck` v1.8.0 (needs network: module proxy and vuln.go.dev; see [dependencies](dependencies.md)) |
| `make deps` | List linked third-party packages and modules |

## Repository layout

| Path | Contents |
| --- | --- |
| `cmd/` | One directory per binary |
| `internal/` | Platform packages; see [architecture](architecture.md) |
| `api/`, `schemas/` | Public OpenAPI and JSON Schemas (PF-02) |
| `clients/python/` | Independent standard-library contract client (PF-11) |
| `deploy/compose/` | Linux Compose development packaging (PF-10) |
| `docs/` | Developer, API, decision and qualification documentation |

Runtime state, keys, credentials and captured evidence live under ignored
directories (`.sentry-local/`, `qualification-runs/`) and are never committed.

## Test package resources

`make test`, `make race` and `make check` run at most four test packages at once.
At least sixteen packages use real PostgreSQL fixtures; each package process
starts its own durable cluster and databases on the same disk. Unbounded
package concurrency can consume short public-API deadlines while those clusters
contend for IO. Override the declared budget with
`make check TEST_PACKAGE_PARALLELISM=N` when deliberately testing another setup.
This limits package processes, not a test's own traffic, capture workers,
assertions, request deadlines or PostgreSQL durability.

The 2026-11-08 default-parallel check at `136807a` failed the aged operator
setup's two-second raw capture deadline. Its retained observations show writer
queue waits and a PostgreSQL file-extension wait; they do not prove contention
is the sole cause or explain older holds failures. All 73 test packages (plus
25 packages without tests) pass uncached at four package workers, with the
unchanged workload and assertions. That is a functional result under a declared
local resource budget, not a sustained-capacity qualification. The independent
VPS workload keeps its separate 4 CPU/8 GiB limit and every existing guard.
