# Drost Sentry

### The gateway that lets AI agents defend your application, under limits they cannot argue with.

Drost Sentry sits inline in front of your web application. Agents ask it for virtual patches and detection rules. Sentry decides whether they may have them, enforces them in memory on every request, checks with its own probes that they took effect, and lets every one of them expire.

No model, and no model credential, is ever in the request path.

![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue) ![Go 1.27](https://img.shields.io/badge/go-1.27-blue) ![Linux amd64 | arm64](https://img.shields.io/badge/linux-amd64%20%7C%20arm64-lightgrey)

```mermaid
flowchart LR
    C["Client"] --> G["<b>sentry-gateway</b><br/>decides in memory"]
    G -- "forwards" --> A["Your application"]
    G -. "403 from Sentry" .-> C
    AG["Agents<br/>Drost Loop, yours, third-party"] -- "preview, request, revoke" --> P["<b>sentry-platform</b><br/>grants, limits, ledger"]
    P -- "policy sets" --> G
    P -- "signed probes" --> G
    O["Operator"] -- "grants, protected scope, restore" --> P
```

---

## Why it exists

An agent can now write a targeted rule for a specific flaw in your application faster than any team can ship a fix. Writing the rule was never the hard part. The hard part is letting software you do not fully trust deny traffic to something you care about.

Sentry is that part. It gives an agent a narrow, expiring, revocable authority, checks every request the agent makes against limits the operator set, and verifies the outcome itself.

---

## What makes it different

- **Agents ask. Sentry decides.** Every action runs under a standing grant: which target, which capabilities, simulate or enforce, how long, how many at once, how many an hour, how much traffic it may touch, how large a predicate may be. An agent cannot widen its own grant.
- **Preview before effect.** An impact preview says what a policy would touch before it exists: protected scope, requests the operator labelled benign, and its share of recent traffic. Then simulate, then enforce.
- **Verified by Sentry, not by the agent.** After a policy is applied, Sentry sends signed, single-use probes through the real listener: one the policy must deny and a control it must pass. Probes are never forwarded to your application. Where two policies deny the same request, each is verified for what it does itself.
- **Everything expires.** A policy carries a lease that the gateway checks on its own clock for every request, whether or not the platform or the agent is still there. Revocation and operator restoration need no restart.
- **Your protected routes stay yours.** The protected scope is set in the target's configuration, never by an agent. It is carved out of every agent policy when a request is evaluated, and a policy that names it outright is refused.
- **Nothing on the request path but the decision.** No platform, model, store or network call happens between a request arriving and the gateway deciding it.
- **It says what it could not decide.** A body too long to inspect, an encoding a clause was not written for, a multipart body two frameworks would read differently: each is recorded as undecided, with the reason, and the policy says in advance whether that denies or passes.

---

## A predicate language for real applications

A policy names where a request goes and what it carries, and nothing else. No scripts, no callbacks.

```json
{
  "methods": ["POST"],
  "route": {"path": {"op": "prefix", "value": "/api/orders/", "ascii_case_insensitive": true}},
  "body": {
    "representation": "payload_bytes.v1",
    "max_inspect_bytes": 65536,
    "on_indeterminate": "deny",
    "json": [{"path": "note", "op": "not_regex", "value": "^[A-Za-z0-9 .,-]{0,80}$"}]
  }
}
```

That policy denies a `POST` under `/api/orders/`, in whatever case the path is written, whose `note` field is anything but short plain text.

- **Hold a field to a shape instead of listing attacks.** `not_regex`, `not_equals`, `absent` and `longer_than` on headers, query parameters and the fields of a multipart, JSON or form body. An allowlist does not have to guess the next spelling of an attack.
- **Bodies read the way your framework reads them.** One clause group reads a body according to its content type. A multipart body that different parsers would split differently is left undecided, so a field cannot hide between two readings.
- **Uploads of any size.** A named part of a multipart upload is decided as the body arrives, and the file beside it goes by.
- **A path in whatever case.** For an application or proxy that routes `/Api` and `/api` alike, one policy covers every way of writing the path.
- **Bounded by construction.** Patterns are RE2 with a complexity budget. Body inspection has a byte limit (64 KiB by default, 1 MiB at most). A gateway that does not know a policy's language version refuses the policy and never enforces part of it.

---

## Know what the gateway will do before you ask it

`sentry-match` is Sentry's canonicaliser, compiler and matcher as a standalone program with no network. Give it a predicate and a file of requests, and it answers exactly as a gateway would, with the reason for anything it could not decide.

```bash
sentry-match -target my-app -predicate candidate.json -requests samples.jsonl
```

An agent, a CI job or a person can test a patch against attacks and legitimate traffic before a single request to the platform. [Drost Loop](https://github.com/drost-ai/loop) refuses to install anything it has not decided this way.

---

## Two ways to run

### Shield mode (`capture_mode: "hit_only"`)

For putting protection in front of an application with as little footprint as possible.

- **No routine traffic is stored.** Patches and detection rules are evaluated in memory. A request that matches nothing leaves no record on disk.
- **Route shapes without the traffic.** The gateway keeps a rolling in-memory summary of methods, paths, status classes and, for each field, its name, lengths and kinds of character. It never holds a value: no parameter, header, cookie or body content. Agents use it to see what a route looks like without anyone recording your users.
- **Detection rules tied to findings.** A request that matches a rule is captured and raises an incident that carries the finding it belongs to.

Start with [Shield Mode and Drost Loop integration](docs/shield-mode-and-loop.md).

### Full capture and encrypted custody (`capture_mode: "full"`)

For forensic replay, retention requirements and impact previews over real traffic history.

- Semantic HTTP/1.1 and HTTP/2 capture with bounded body policies ([gateway capture](docs/gateway-capture.md)).
- Encrypted archive segments, PostgreSQL 17 or local `bbolt` catalog custody, scoped retention, and independent legal and incident holds ([custody operations](docs/custody-operations.md), [evidence storage](docs/evidence-storage.md)).
- Observation-only workload sizing and operator-gated capture transitions ([sizing observation](docs/sizing-observation.md)).

---

## Built for agents, yours included

Sentry is the enforcement plane for [Drost Loop](https://github.com/drost-ai/loop), which turns red-team findings into patches and has each one attacked again. It is not tied to it. Customer-built and third-party agents use the same public interfaces:

- An HTTP API with an [OpenAPI 3.1 description](api/openapi.json) and a JSON Schema for every contract ([API guide](docs/api.md), [generated reference](docs/api-reference.md)).
- An MCP server, `sentry-mcp` ([agents and MCP](docs/agents-and-mcp.md)).
- A capability list the platform reports about itself, so an agent knows what this deployment implements and what it does not ([capabilities](docs/capabilities.md)).

---

## Deploy

- **Linux, Docker Compose or standalone gateways.** Single-host and edge-proxied deployments of `sentry-frontdoor`, `sentry-gateway`, `sentry-platform`, `sentry-restoration`, `drostctl`, `sentry-mcp` and `sentry-match`, with a pre-staged emergency bypass ([installing Drost Sentry](docs/customer-installation.md), [local deployment](docs/local-deployment.md), [edge deployment](docs/edge-deployment.md)).
- **Kubernetes and cloud.** Kubernetes sensor contracts ([Kubernetes sensors](docs/kubernetes-sensors.md)) and cloud archive adapters ([AWS environment plan](docs/aws-environment-plan.md)) are implemented behind explicit provider qualification gates.

Go 1.27. Linux (`amd64`, `arm64`); macOS for development.

---

## Documentation

- **Shield mode and Drost Loop:** [Shield Mode and Drost Loop integration](docs/shield-mode-and-loop.md), [actions](docs/actions.md), [detection](docs/detection.md), [gateway policies](docs/gateway-policies.md), [identity and grants](docs/identity-and-grants.md).
- **Installation and operations:** [Installing Drost Sentry](docs/customer-installation.md), [customer profile reference](docs/customer-profile-reference.md), [integration adapters](docs/adapters.md), [customer edge and restoration](docs/e04-edge-and-restoration.md), [recovery](docs/recovery.md).
- **APIs and contracts:** [Public API guide](docs/api.md), [generated API reference](docs/api-reference.md), [OpenAPI 3.1 spec](api/openapi.json), [agents and MCP](docs/agents-and-mcp.md).
- **Architecture and security:** [Architecture](docs/architecture.md), [capabilities](docs/capabilities.md), [decisions](docs/decisions.md), [preview contract](docs/preview-contract.md), [support matrix](docs/support-matrix.md), [supported configuration](docs/supported-configuration.md).
- **Development and release custody:** [Development](docs/development.md), [release artifacts](docs/release-artifacts.md), [release gates](docs/release-gates.md), [dependencies](docs/dependencies.md), [provenance](docs/provenance.md).

## License

Drost Sentry is owned by **Trinity Cloud Inc. dba Drost** (`Copyright 2026 Trinity Cloud Inc. dba Drost`) and is licensed under the **Apache License, Version 2.0** ([LICENSE](LICENSE), [NOTICE](NOTICE), [LICENSING.md](LICENSING.md)). Third-party dependencies keep their own permissive licenses and notices ([docs/dependencies.md](docs/dependencies.md)).
