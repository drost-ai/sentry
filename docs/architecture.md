# Sentry platform architecture

This describes the accepted E01/E02 local platform and the reviewed E03
custody implementation. Final E03 qualification is tracked separately from
its code-review closure; production, AWS and Kubernetes claims remain gated.

## Architecture overview

![Drost Sentry: traffic, evidence, agent decisions and authorized enforcement](diagrams/sentry-architecture.svg)

[Open the full-size SVG](diagrams/sentry-architecture.svg).

The diagram combines the implemented local foundation with the intended
customer traffic placement. Dashed customer edge components require further
qualification; the footer distinguishes implemented storage from the customer preview
and Kubernetes work ahead. The gateway uses Go's `net/http`,
`httputil.ReverseProxy` and `crypto/tls`. E02 qualified semantic HTTP/1.1 and
HTTP/2 capture, live evidence segments, authenticated proxy attribution, bounded
body policies and multiple gateway instances. The isolated Caddy prototype
completed its feasibility gate; Caddy is not a shipped runtime dependency and
enhanced protocol-stream capture remains unavailable.
The public agent interface is implemented, while Drost's proprietary agent
and customer agents run separately. The E01 qualification client is
deterministic test infrastructure, not an AI agent.

## Components and authority

```mermaid
flowchart LR
    Client[HTTP client traffic] --> GW
    subgraph GWP[sentry-gateway process]
        GW[Capture + policy middleware] --> RP[Reverse proxy]
        GW --> Spool[(Encrypted producer spool)]
        Spool --> Producer[Producer uploader]
        Exec[Executor policy sync] --> GW
    end
    RP --> Fixture[sentry-fixture upstream]
    Producer -- producer credential --> API
    Exec -- executor credential --> API
    subgraph PP[sentry-platform process]
        API[Public + producer + executor + admin API]
        API --> Store[(Encrypted evidence + PostgreSQL or bbolt catalog)]
        Store --> Detect[Deterministic detection consumer]
        Detect --> Store
        API --> Actions[Action authorization + ledger]
        Actions --> Store
        Verifier[Verification prober]
        Store --> Archiver[Durable archive work]
    end
    Archiver --> Archive[(Encrypted local archive / S3 adapter)]
    Verifier -- signed probe --> GW
    Defender[External defender client] -- defender credential --> API
    Admin[drostctl] -- admin credential --> API
```

| Component | Holds | Can do | Cannot do |
| --- | --- | --- | --- |
| `sentry-platform` | Evidence key, catalog, admin credential hash | Own evidence/catalog, authenticate every principal, detect, authorize and record actions, compile policies, verify outcomes | Forward application traffic |
| `sentry-gateway` | Spool key, producer token, executor token, probe key | Forward traffic, capture into its own encrypted spool, upload records, receive authorized policies and enforce them locally | Open the platform catalog, administer, read evidence through the API, create actions |
| `sentry-fixture` | Nothing from Sentry | Serve synthetic routes; report which requests reached it | Read Sentry state |
| `drostctl` | Admin token (owner-only file) | Validate/plan/apply local profile, manage processes, administer through the admin API | Write the catalog directly |
| External defender client | Defender token | Read scoped evidence, submit assessments, request actions within its standing grant | Change grants, reach admin/producer/executor routes |

## Package boundaries

```mermaid
flowchart TD
    contract[internal/contract<br/>canonical types, IDs, errors, routes]
    schema[internal/schema<br/>JSON Schema + OpenAPI]
    seal[internal/seal<br/>encrypted streaming blobs, key files]
    store[internal/store<br/>bbolt catalog, journal, cursors]
    auth[internal/auth<br/>principals, tokens, grants]
    detect[internal/detect<br/>features, rules, incidents]
    action[internal/action<br/>ledger, impact, budgets, compile]
    api[internal/api<br/>HTTP handlers]
    platform[internal/platform<br/>process assembly]
    gateway[internal/gateway/...<br/>capture, spool, producer, policy, executor]
    apiclient[internal/apiclient]
    localctl[internal/localctl<br/>drostctl lifecycle]
    fixture[internal/fixture]

    contract --> schema
    store --> contract
    store --> seal
    auth --> store
    detect --> store
    action --> store
    action --> auth
    api --> auth
    api --> detect
    api --> action
    platform --> api
    gateway --> contract
    gateway --> seal
    gateway --> apiclient
    apiclient --> contract
    localctl --> apiclient
    localctl --> contract
```

The `internal/architecture` tests enforce the boundaries that matter for
authority: the gateway binary does not link `store`, `auth`, `api`, `action`,
`detect` or `platform`; `drostctl` does not link `store`, `gateway` or bbolt;
the fixture links no Sentry runtime package. All binaries link only reviewed
modules (see [dependencies](dependencies.md)), and no model/provider SDK or
predecessor import is permitted anywhere in the module.

## Explicitly not in this repository

AI model or provider integrations, prompts, investigation strategies,
autonomous reasoning loops and any private agent-core. Sentry validates
delegated authority and executes typed actions; external agents decide. The
deterministic client under `clients/python` is a conformance harness, not an
agent.
