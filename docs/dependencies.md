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

## Linked into binaries

| Module | Version | SPDX | Linked packages | Review |
| --- | --- | --- | --- | --- |
| `github.com/drost-ai/sentry` | this repository | Not yet licensed (see [LICENSING](../LICENSING.md)) | `cmd/...`, `internal/...` | Drost-owned code |

Planned additions selected in PF-01 and recorded here before they are linked:

| Module | Version | SPDX | Expected linked packages | Review |
| --- | --- | --- | --- | --- |
| `go.etcd.io/bbolt` | v1.5.0 (2026-06-03) | MIT | `go.etcd.io/bbolt` | MIT text verified in the module archive (Copyright 2013 Ben Johnson). The library package imports only the standard library and `golang.org/x/sys`. Its `go.mod` also lists cobra, testify, gofail, x/perf and x/tools for its own CLI/tests/tools; those are not linked into Sentry binaries. |
| `golang.org/x/sys` | v0.45.0 (required by bbolt v1.5.0) | BSD-3-Clause | `golang.org/x/sys/unix` (and `windows` on Windows builds) | BSD-3-Clause text verified in the module archive (Copyright 2009 The Go Authors). |

## Not used

No container base images are shipped by PF-01. Compose development images are
inventoried in PF-10 when they are introduced.
