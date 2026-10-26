# Development

## Prerequisites

- Go: the module pins `toolchain go1.27.3`. Any Go 1.21+ `go` command with
  `GOTOOLCHAIN=auto` (the default) downloads and uses it; the Makefile exports
  `GOTOOLCHAIN=go1.27.3`.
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
