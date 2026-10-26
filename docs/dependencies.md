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
| Go toolchain and standard library | go1.27.3 | BSD-3-Clause (Go project LICENSE) | Compiler, runtime, standard library linked into every binary | Pinned via `toolchain go1.27.3` in `go.mod` |
| Python | 3.14.7 (developer host) | PSF-2.0 | Runs the independent contract client and qualification harness; standard library only | Not shipped inside any Go binary |

## Developer tools (not linked, not in go.mod)

| Tool | Version | License | Use | Notes |
| --- | --- | --- | --- | --- |
| `golang.org/x/vuln/cmd/govulncheck` | v1.8.0 | BSD-3-Clause (LICENSE verified in the module archive, Copyright 2009 The Go Authors) | `make vuln`: known-vulnerability scan of the module's reachable code (EC-14 qualification step) | Run with `go run` at the pinned version from the module proxy; it and its own requirements (`x/mod`, `x/sync`, `x/telemetry`, `x/tools`, `go-cmp`, `go-cmdtest`, `renameio`) are not added to `go.mod` and are linked into no Sentry binary. It downloads the Go vulnerability database (vuln.go.dev) at run time, so its result depends on the database snapshot it reports; a clean result is not proof that no unknown vulnerability exists. |

## Linked into binaries

| Module | Version | SPDX | Linked packages | Review |
| --- | --- | --- | --- | --- |
| `github.com/drost-ai/sentry` | this repository | Not yet licensed (see [LICENSING](../LICENSING.md)) | `cmd/...`, `internal/...` | Drost-owned code |
| `go.etcd.io/bbolt` | v1.5.0 (2026-06-03) | MIT | `go.etcd.io/bbolt`, `bbolt/errors`, `bbolt/internal/common`, `bbolt/internal/freelist` | MIT text verified in the module archive (Copyright 2013 Ben Johnson). The library package imports only the standard library and `golang.org/x/sys`. Its `go.mod` also lists cobra, testify, gofail, x/perf and x/tools for its own CLI/tests/tools; those are not linked into Sentry binaries. |
| `golang.org/x/sys` | v0.45.0 (required by bbolt v1.5.0) | BSD-3-Clause | `golang.org/x/sys/unix` (and `windows` on Windows builds) | BSD-3-Clause text verified in the module archive (Copyright 2009 The Go Authors). |

bbolt and x/sys are linked into `sentry-platform` (catalog) and, from PF-05,
`sentry-gateway` (producer spool index); `drostctl` and `sentry-fixture` must
not link them. `go.sum` also lists modules that bbolt's own `go.mod` requires
for its CLI, tests and tools (cobra, pflag, testify, gofail, x/perf, x/tools,
yaml.v3, go-spew, go-difflib, mousetrap, go-moremath); they are part of the
module graph only and are not compiled into any Sentry binary.

## Container images (Compose development path)

| Image | Pin | Role | Shipped in runtime image | Review |
| --- | --- | --- | --- | --- |
| `golang:1.27.3-bookworm` | `sha256:972b4110ba0f47539a975c31e52c64765e1ff19f2d74469ae4a595c6676e80a5` | Build stage only (compiles the binaries) | No | Build tool; its Debian packages are not copied into the runtime stage |
| `scratch` | — | Runtime base | Yes (empty) | Contains no packages; the runtime image holds only the three static Sentry binaries |

The runtime image therefore contains only this repository's code plus the Go
standard library, bbolt and x/sys as linked above. These images are local
development artifacts and are not published.
