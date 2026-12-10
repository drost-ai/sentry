# Drost Sentry

**Drost Sentry** is a customer-deployed, wire-speed HTTP security gateway and AI-governed runtime defense platform owned by **Trinity Cloud Inc. dba Drost**. It sits inline in front of web applications to evaluate bespoke detections and virtual patches under strict mechanical safety bounds—without embedding LLM reasoning or model credentials inside the data plane.

Drost Sentry is the open-source enforcement and detection plane for **[Drost Loop](https://github.com/drost-ai/loop)**, and supports customer-built and third-party agents through the same public HTTP, schema, and MCP interfaces ([agents and MCP](docs/agents-and-mcp.md)).

Go 1.27 · Linux (`amd64` / `arm64`) and macOS (development) · Apache-2.0 ([LICENSE](LICENSE), [NOTICE](NOTICE), [LICENSING.md](LICENSING.md))

---

## Operating Modes

### 1. Shield / Hit-Only Mode (`capture_mode: "hit_only"` — Default for Drost Loop)

Designed for immediate, low-overhead production deployment alongside [Drost Loop](https://github.com/drost-ai/loop):

- **Zero routine traffic storage:** Evaluates virtual patches (`gateway.request_deny`) and finding-linked custom detection rules (`POST /v1/detection-rules`) purely in memory—including bounded pre-forward body inspection (`payload_bytes.v1`)—with zero disk spool or database writes on benign requests.
- **Sanitized route-shape telemetry:** Exposes rolling in-memory route metadata (`GET /v1/targets/{target}/route-shapes` — methods, canonical paths, status classes, query-key names; never values, headers, cookies, or bodies) so defense-synthesis agents verify route specificity without recording customer traffic.
- **Offline predicate parity (`sentry-match`):** Ships `cmd/sentry-match` so synthesis sandboxes compile and test candidate predicates against Sentry's exact `http-canon.v1` canonicalization and RE2 complexity limits offline before rollout.
- **Mechanical blast-radius gates:** Enforces standing-grant authority, protected-route exemptions, Impact Preview (`POST /v1/actions/preview`), `simulate`-to-`enforce` promotion, lease-bounded expiry, and out-of-band operator emergency restoration.

Read [Shield Mode and Drost Loop integration](docs/shield-mode-and-loop.md) to get started.

### 2. Full Capture & Encrypted Custody Mode (`capture_mode: "full"` — Optional)

For deployments requiring deep forensic replay, compliance retention, or historical traffic-window Impact Preview:

- Semantic HTTP/1.1 and HTTP/2 capture with bounded body policies ([gateway capture](docs/gateway-capture.md)).
- Encrypted archive segments, PostgreSQL 17 or local `bbolt` catalog custody, scoped retention, and independent legal/incident holds ([custody operations](docs/custody-operations.md), [evidence storage](docs/evidence-storage.md)).
- Observation-only workload sizing and operator-gated capture transitions ([sizing observation](docs/sizing-observation.md)).

---

## Delivery Scope

- **Linux Docker Compose & Standalone Gateways:** Single-host and edge-proxied Compose deployments (`sentry-frontdoor`, `sentry-gateway`, `sentry-platform`, `sentry-restoration`, `drostctl`, `sentry-mcp`, `sentry-match`) with pre-staged emergency bypass ([Installing Drost Sentry](docs/customer-installation.md), [local deployment](docs/local-deployment.md), [edge deployment](docs/edge-deployment.md)).
- **Kubernetes / Cloud Roadmap:** Kubernetes sensor contracts ([Kubernetes sensors](docs/kubernetes-sensors.md)) and cloud archive adapters ([AWS environment plan](docs/aws-environment-plan.md)) are implemented behind explicit provider qualification gates.

---

## Documentation

- **Shield Mode & Drost Loop:** [Shield Mode and Drost Loop integration](docs/shield-mode-and-loop.md), [actions](docs/actions.md), [detection](docs/detection.md), [gateway policies](docs/gateway-policies.md), [identity and grants](docs/identity-and-grants.md).
- **Installation & Operations:** [Installing Drost Sentry](docs/customer-installation.md), [customer profile reference](docs/customer-profile-reference.md), [integration adapters](docs/adapters.md), [customer edge and restoration](docs/e04-edge-and-restoration.md), [recovery](docs/recovery.md).
- **APIs & Contracts:** [Public API guide](docs/api.md), [generated API reference](docs/api-reference.md), [OpenAPI 3.1 spec](api/openapi.json), [agents and MCP](docs/agents-and-mcp.md).
- **Architecture & Security:** [Architecture](docs/architecture.md), [capabilities](docs/capabilities.md), [decisions](docs/decisions.md), [preview contract](docs/preview-contract.md), [support matrix](docs/support-matrix.md), [supported configuration](docs/supported-configuration.md).
- **Development & Release Custody:** [Development](docs/development.md), [release artifacts](docs/release-artifacts.md), [release gates](docs/release-gates.md), [dependencies](docs/dependencies.md), [provenance](docs/provenance.md).

## License

Drost Sentry is owned by **Trinity Cloud Inc. dba Drost** (`Copyright 2026 Trinity Cloud Inc. dba Drost`) and is licensed under the **Apache License, Version 2.0** ([LICENSE](LICENSE), [NOTICE](NOTICE), [LICENSING.md](LICENSING.md)). Third-party dependencies keep their own permissive licenses and notices ([docs/dependencies.md](docs/dependencies.md)).
