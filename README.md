# Drost Sentry

Drost Sentry is a proposed customer-deployed, near-real-time AI-directed defensive platform for web applications. It observes activity, escalates evidence to AI agents, and lets those agents investigate, decide, enforce and reassess using authority delegated by the customer.

The platform is designed to support customer-built and third-party commercial agents through the same evidence and action interfaces as Drost's optional proprietary agent.

Planned delivery stages:

- **Compose preview:** encrypted local evidence, public agent API, and an independently implemented agent exercising expiring gateway controls.
- **Kubernetes release:** qualified EKS deployments, node/runtime telemetry, customer-owned archive storage, gateway virtual patches and workload containment.

These are design milestones, not currently available features. This repository is not yet an installable release or a published license grant.

The intended platform license is Business Source License 1.1, with Apache-2.0 API definitions and SDKs, subject to final terms and rights review. Third-party dependencies may use Apache-2.0, MIT, permissive BSD or PostgreSQL-style terms, provided their actual integration and distribution obligations preserve Drost's chosen licensing and proprietary-code boundary.

Product planning is maintained locally in the ignored product-planning directory and is not included in this repository. No proprietary agent code, customer evidence, private operational configuration or prior repository history is included.

## Local platform foundation (accepted)

E01 was accepted on 2026-10-25 at implementation commit `11c93c7` after
independent lead review. It provides a runnable local developer/evaluation
profile; production and Kubernetes qualification remain later work.

- [Development](docs/development.md): build and test commands.
- [Local deployment](docs/local-deployment.md): `drostctl local` lifecycle, native demo (`scripts/demo-native.sh`) and Linux Compose.
- [Architecture](docs/architecture.md): components, authority and package boundaries.
- [Capabilities](docs/capabilities.md): what is implemented, planned or unavailable.
- [Dependencies](docs/dependencies.md) and [provenance](docs/provenance.md).
- [Decisions](docs/decisions.md): implementation choices and items for lead review.
- [E01 qualification](docs/qualification/e01-platform-foundation.md): integrated scenario, acceptance mapping, measured limits.
- [Licensing status](LICENSING.md).
