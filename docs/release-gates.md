# Release gates

A public release of Drost Sentry needs every gate below satisfied. Gates
are decisions and evidence outside the code: no installer prompt, flag or
local build satisfies one. The hosted release workflow
(`.github/workflows/release.yml`) reads this table and refuses to publish
while any gate is `open` (`go run ./scripts/releasegates docs/release-gates.md`).
A gate changes to `satisfied` only in a reviewed commit that names its
evidence. Intentional changes to the required gate IDs or table schema
need release-owner review and a matching policy version change in
`scripts/releasegates/policy.go`. Gate evidence and status can change within
the current policy.

<!-- release-gate-policy: v1 -->

| Gate | Decision or evidence required | Owner | Status | Evidence |
| --- | --- | --- | --- | --- |
| G-01 | Product license: final Business Source License 1.1 parameters for the platform and Apache-2.0 for API definitions and SDKs drafted, reviewed and enacted ([LICENSING.md](../LICENSING.md)) | Drost (legal) | open | No license is granted today |
| G-02 | Trademark: use of "Drost" and "Drost Sentry" in artifacts, images and documentation cleared | Drost (legal) | open | — |
| G-03 | Contributor terms for outside contributions decided | Drost (legal) | open | — |
| G-04 | Official release signing key generated and held only in the protected `release-build` environment; its public key published independently of any release download | Drost (release) | open | Only local test keys exist (class `local-test`) |
| G-05 | The hosted release workflow has run on `main`, its build provenance attestation verifies (`gh attestation verify`) and the artifacts reproduce from a clean checkout | Drost (release) | open | Workflow logic exercised locally only; never executed on a hosted runner |
| G-06 | Third-party components: final review of every linked module and its notices at the release commit (docs/dependencies.md), including the MCP Go SDK's mixed Apache-2.0/MIT terms | Drost (engineering, legal) | open | Engineering review recorded per version; legal sign-off pending |
| G-07 | Redistribution of third-party images: Drost does not redistribute the PostgreSQL image (customers acquire it from upstream or their own cache); offering it in a Drost bundle needs version-matched source fulfillment first | Drost (legal) | open | Not offered |
| G-08 | Known vulnerabilities: `make vuln` clean (or each finding dispositioned) at the release commit | Drost (engineering) | open | Clean at candidate ff82986 ([evidence](qualification/e04-runs/cp17-final/vuln-online.log)). 2026-11-15: go1.27.3 affected by GO-2026-6859 at `3d6521e`; toolchain moved to go1.27.4 (`b56c050`), clean ([evidence](qualification/vuln-20261115/README.md)); re-run at the official release commit |
| G-09 | Independent acceptance of the release candidate (E04 CP-17) | Drost (lead) | satisfied | E04 CP-17 accepted for the declared local preview scope; [rc.25 final evidence](qualification/e04-runs/cp17-final/README.md) |
| G-10 | Observation-only customer sizing before production activation: a planned product capability, not provided by the current installer (which offers hardware discovery and static minimum and recommended resources only). Before supported full-stack production activation Sentry must observe the customer's workload without retaining traffic (proposed default: seven completed representative days; elapsed time alone never passes), produce a sizing report and installation profile from versioned full-stack calibration, and require an explicit operator transition into full capture. It supplements, and never replaces, the product's own fresh, aged, fault and recovery qualification | Drost (product, engineering) | open | Requirement recorded 2026-11-13 (owner; planning item 1418). Design: [sizing-observation.md](sizing-observation.md) (2026-11-15); not implemented |
| G-11 | Capacity qualification of the supported configuration `capacity-4c8g-r1` ([supported configuration](supported-configuration.md)): fresh and aged reference runs and their repeats, the protection lifecycle's order, the standalone burst, producer-stall and finite-overload fault-and-recovery runs and a catalog crash under load, each assessed from its sealed evidence by the independent assessors with no waived check, and the complete matrix accepted by a reviewer other than the implementer | Drost (engineering, lead) | satisfied | Independent engineering acceptance by Codex, 2026-11-16: product `1f831ec`, Go 1.27.4, exact `capacity-4c8g-r1` matrix. Original package/output seals verified; all three binaries independently rebuilt byte-for-byte; eight assessments independently recomputed with `0616909`; crash offer ledger checked. [Acceptance decision and evidence](qualification/capacity-4c8g-r1/independent-review-20261116/README.md). Scope excludes whole-release acceptance, G-10, deployed topology/platform crash, S3-at-load, other profiles and 500 HTTP/s. |
