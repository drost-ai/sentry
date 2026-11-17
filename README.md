# Drost Sentry

Drost Sentry is a proposed customer-deployed, near-real-time AI-directed defensive platform for web applications. It observes activity, escalates evidence to AI agents, and lets those agents investigate, decide, enforce and reassess using authority delegated by the customer.

The platform is designed to support customer-built and third-party commercial agents through the same evidence and action interfaces as Drost's optional proprietary agent.

Planned delivery stages:

- **Compose preview:** encrypted local evidence, public agent API, and an independently implemented agent exercising expiring gateway controls.
- **Kubernetes release:** qualified EKS deployments, node/runtime telemetry, customer-owned archive storage, gateway virtual patches and workload containment.

These are delivery milestones. The accepted local platform described below implements part of that scope; this repository is not yet a qualified public release or a published license grant.

The intended platform license is Business Source License 1.1, with Apache-2.0 API definitions and SDKs, subject to final terms and rights review. Third-party dependencies may use Apache-2.0, MIT, permissive BSD or PostgreSQL-style terms, provided their actual integration and distribution obligations preserve Drost's chosen licensing and proprietary-code boundary.

Product planning is maintained locally in the ignored product-planning directory and is not included in this repository. No proprietary agent code, customer evidence, private operational configuration or prior repository history is included.

## Local platform and edge (accepted)

E01 was accepted on 2026-10-25 at implementation commit `11c93c7` after
independent lead review. It provides a runnable local developer/evaluation
profile. E02 was accepted on 2026-10-26 at `deed353` (runtime `7223507`)
after independent lead review. It adds semantic HTTP/1.1 and HTTP/2 capture,
live evidence segments, trusted-proxy attribution and origin admission,
bounded body policies, multiple gateway instances, current-scope verification
and an operator-controlled emergency restoration contract.

Both acceptances cover declared local profiles. Production custody, customer
release packaging, provider/Kubernetes deployment and AI judgment remain
unqualified. The independent contract clients are deterministic test harnesses.

## Evidence custody (implemented; final qualification tracked)

E03 adds PostgreSQL alongside the local bbolt catalog, bounded durable
producer delivery, encrypted archive segments, local and S3/KMS adapters,
custody-aware grants, scoped retention, independent preservation, and
migration/backup/restore tooling. The two remaining code-review findings
were independently verified closed at `4598492`.

The consolidated E03 handoff at `4598492` has now been reviewed and its
local engineering scope accepted. Actual AWS S3/KMS qualification remains
a separate gate; local archives and protocol fixtures do not prove off-host
AWS durability. E04 packages the platform for customer Compose applications.

## Customer Compose preview (E04, in progress)

E04 turns the platform into an installable preview for an existing Docker
Compose web application on one Linux host: verified artifacts, read-only
discovery, typed customer profiles, a reviewed plan, an independent L4 front
door, a pre-staged operator restoration path and public agent onboarding
(HTTP and an MCP stdio bridge). Its scope, platforms, qualification
applications and installation budgets were frozen before measurement.

- [Preview contract](docs/preview-contract.md): supported and unavailable capabilities, platforms, applications, budgets and the evidence ledger (`drostctl preview contract`).
- [Installing Drost Sentry](docs/customer-installation.md): first installation in front of a Compose application, then status, certificates, upgrades, rollback, emergency restoration, backup, retention, support and removal.
- [Customer profile reference](docs/customer-profile-reference.md), [integration adapters](docs/adapters.md) and the [deployment-agent runbook](docs/deployment-agent-runbook.md).
- [Release artifacts](docs/release-artifacts.md) (verification, provenance, CI and publication) and [release gates](docs/release-gates.md).
- [Customer edge and restoration](docs/e04-edge-and-restoration.md), [agents and MCP](docs/agents-and-mcp.md).

- [Custody operations](docs/custody-operations.md): configuration, storage and recovery.
- [E03 qualification](docs/customer-evidence.md#early-compose-foundation): checked heads, independent review and outstanding gates.

- [Development](docs/development.md): build and test commands.
- [Local deployment](docs/local-deployment.md): `drostctl local` lifecycle, native demo (`scripts/demo-native.sh`) and Linux Compose.
- [Architecture](docs/architecture.md): components, authority and package boundaries.
- [Capabilities](docs/capabilities.md): what is implemented, planned or unavailable.
- [Dependencies](docs/dependencies.md) and [provenance](docs/provenance.md).
- [Decisions](docs/decisions.md): implementation choices and items for lead review.
- [Edge deployment](docs/edge-deployment.md): local TLS, PROXY v2 and authenticated L7 profiles.
- [E02 qualification](docs/customer-evidence.md#early-compose-foundation): accepted edge scope, review corrections and retained limitations.
- [E01 qualification](docs/customer-evidence.md#early-compose-foundation): integrated scenario, acceptance mapping, measured limits.
- [Licensing status](LICENSING.md).
