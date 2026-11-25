# Drost Sentry

Drost Sentry is a customer-deployed, near-real-time AI-directed defensive platform for web applications, owned by **Trinity Cloud Inc. dba Drost**. It observes activity, escalates evidence to AI agents, and lets those agents investigate, decide, enforce and reassess using authority delegated by the customer.

The platform is designed to support customer-built and third-party commercial agents through the same evidence and action interfaces as Drost's optional proprietary agent.

Delivery scope:

- **Linux Compose (`0.5.0`):** verified single-host Docker Compose deployment (`linux/amd64`), encrypted local evidence custody with PostgreSQL 17 (`capacity-4c8g-r1`), observation-only customer sizing and capture transition, operator emergency restoration, and public agent HTTP + MCP interfaces.
- **Kubernetes / Cloud (separate future milestone):** EKS deployment acceptance, node/runtime telemetry acceptance, sustained S3 archival, and workload containment remain outside the `0.5.0` Compose release scope.

Drost Sentry is licensed under the **Apache License, Version 2.0** ([LICENSE](LICENSE), [NOTICE](NOTICE), [LICENSING.md](LICENSING.md)), `Copyright 2026 Trinity Cloud Inc. dba Drost`. Third-party dependencies keep their own licenses and notices ([docs/dependencies.md](docs/dependencies.md)).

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
