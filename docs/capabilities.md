# Capability matrix — local platform foundation

Status values: `implemented` (built and tested in this repository),
`planned` (scheduled within E01, not yet built), `unavailable` (outside E01;
the platform reports it as unavailable and never fakes success).

This table is updated as each ticket lands. The running platform reports the
same facts at `GET /v1/capabilities` once PF-02/PF-07 land.

| Area | Capability | Status | Ticket / note |
| --- | --- | --- | --- |
| Build | Clean public build, reviewed dependencies, boundary tests | implemented | PF-01 |
| Contracts | Versioned schemas, OpenAPI, examples, canonical identity and canonicalization | implemented | PF-02 (`api/`, `schemas/`, [api.md](api.md)); served by the platform from PF-07 |
| Evidence | Encrypted local-durable evidence, journal, checkpoints, crash recovery | implemented (library) | PF-03 ([evidence-storage](evidence-storage.md)); served through the API from PF-05/PF-07 |
| Evidence | Remote archive commit (S3/GCS) | unavailable | E03 |
| Identity | Admin/producer/reader/defender/executor principals, tokens, standing grants | implemented | PF-04 ([identity-and-grants](identity-and-grants.md)) |
| Identity | OIDC console login | unavailable | Later |
| Capture | Semantic HTTP/1.1 capture through a real gateway, streams, upgrades, local TLS, capture-failure policies | implemented | PF-05 ([gateway-capture](gateway-capture.md)) |
| Capture | HTTP/2, HTTP/3, PROXY protocol, trusted proxies | unavailable | E02 |
| Capture | Decrypted protocol stream / transport capture | unavailable | E02 |
| Detection | Generic deterministic HTTP findings, stable incident revisions, durable escalation, safe request features | implemented | PF-06 ([detection](detection.md)) |
| Telemetry | Kernel/process/flow/audit sensors | unavailable | E05 |
| API | Observation/evidence/feature/event queries, raw access (audited), incidents, assessments, independent cursors | implemented | PF-07 ([api](api.md)); Python client in `clients/python` |
| API | MCP transport | unavailable | Out of E01 |
| Actions | Typed expiring metadata deny/exemption, standing-grant authorization, impact preview, protected targets, combined budgets, ledger, recovery | implemented | PF-08 ([actions](actions.md)) |
| Actions | Executor dispatch/ack, local gateway enforcement with skew-safe leases, policy cache, probe verification, release verification, rollback | implemented | PF-09 ([gateway-policies](gateway-policies.md)) |
| Actions | Body-content virtual patches | unavailable | E02 |
| Actions | Workload network containment | unavailable | E06 |
| Deployment | drostctl local lifecycle (validate/plan/apply/start/stop/status/verify/recover), native processes, Linux Compose dev packaging | implemented | PF-10 ([local-deployment](local-deployment.md)); Compose executed on this host |
| Deployment | Kubernetes, cloud infrastructure | unavailable | E06 |
| AI | Model/provider integration, reasoning, autonomous agent | unavailable | Never in this repository; agents are external |
