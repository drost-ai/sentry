# Connecting agents: HTTP and the MCP stdio bridge

Sentry observes, escalates, enforces and verifies; agents investigate and
decide. Any agent (your own, a third party's or Drost's) connects the same
way: as a machine principal with a standing grant, through the public HTTP
API or through `sentry-mcp`, an MCP server that maps the same API onto MCP
tools. Neither path carries administrative, deployment or retention
authority, and Sentry contains no model, prompt or reasoning loop. With no
agent connected, capture, detection, escalation and custody continue.

A permitted action needs no human approval per request: the grant you
issue is the approval. The platform enforces the grant's scope, impact
limits, durations, rates and ownership, and verifies each control's effect
independently.

## Onboard an agent

```sh
drostctl agent create -profile customer-profile.json -name triage -dir ./agents/triage
```

This creates a `defender` principal and a standing grant on the profile's
target and writes, owner-only:

| File | Holds |
| --- | --- |
| `token` | The agent's bearer token (shown nowhere else; keep it readable by the agent's user only) |
| `agent.json` | `drost.sentry.agent-connection.v1`: platform URL, token file, principal and grant identity, capabilities |
| `sentry-mcp.json` | The bridge configuration (`drost.sentry.mcp-bridge-config.v1`): references, never the token itself |
| `mcp-client-example.json` | An `mcpServers` entry to paste into an MCP client |

Default grant: `evidence.raw_read`, `assessment.submit`, `action.preview`,
`action.gateway.request_deny`, modes `simulate` and `enforce`, controls up
to 900 s, 3 concurrent, 30 per hour, previewed impact at most 0.3, denied
when the impact baseline is insufficient, citing local-durable evidence at
most 30 minutes old. Narrow or widen it with `-capabilities`, `-modes`,
`-max-duration`, `-max-concurrent`, `-max-actions-per-hour` and
`-max-impact`, or create a read-only agent with `-role reader`.

Other operations:

```sh
drostctl agent list   -profile customer-profile.json
drostctl agent test   -profile customer-profile.json -name triage -bridge /path/to/sentry-mcp
drostctl agent rotate -profile customer-profile.json -name triage      # the old token stops at once
drostctl agent revoke -profile customer-profile.json -name triage -reason "agent retired"
```

`test` checks the HTTP API with the agent's token and, with `-bridge`,
starts the bridge and completes `initialize`, `tools/list` and one tool
call over stdio. Revoking ends the grant and the principal; controls the
agent created stay until they expire or are released, like any control.

The platform API listens on host loopback in the preview. An agent on
another host reaches it through a tunnel you operate (for example SSH port
forwarding); a shared remote MCP endpoint is not offered.

## The MCP stdio bridge

```json
{"mcpServers": {"drost-sentry": {"command": "sentry-mcp", "args": ["serve", "-config", "/path/agents/triage/sentry-mcp.json"]}}}
```

`sentry-mcp` ships in the CLI archive. Your MCP client starts it as a
subprocess; it speaks MCP on stdin and stdout. One bridge process serves
one principal, the one its configuration names. The model can choose
neither the credential nor the platform URL: both come from the
configuration file, which no tool reads or changes.

At start the bridge authenticates and refuses any principal that is not a
`reader` or `defender`. It advertises only the tools that principal's role
and grants allow:

| Tool | HTTP operation | Advertised when |
| --- | --- | --- |
| `sentry_whoami`, `sentry_capabilities`, `sentry_list_grants`, `sentry_health` | `GET /v1/whoami`, `/v1/capabilities`, `/v1/grants`, `/v1/health` | always |
| `sentry_read_events` | `GET /v1/events` (cursor, limit, `wait_seconds` long poll, types, target) | always |
| `sentry_query_observations`, `sentry_get_observation` | `POST /v1/observations/query`, `GET /v1/observations/{id}` | always |
| `sentry_query_request_features` | `POST /v1/request-features/query` | always |
| `sentry_get_custody`, `sentry_get_transaction` | `GET /v1/evidence/{id}/custody`, `GET /v1/transactions/{id}` | always |
| `sentry_list_incidents`, `sentry_get_incident`, `sentry_get_incident_revision`, `sentry_get_assessment` | incident and assessment reads | always |
| `sentry_list_actions`, `sentry_get_action`, `sentry_get_action_events` | action reads | always |
| `sentry_query_sensor_observations`, `sentry_get_sensor_observation` | `POST /v1/sensor/observations/query` (planes, kinds, time, node, pod, container, exec ID, audit ID, cursor), `GET /v1/sensor/observations/{id}` | always |
| `sentry_sensor_coverage` | `GET /v1/sensor/coverage` (per source and plane: state, heartbeats, probes, losses, gaps, history) | always |
| `sentry_read_raw_evidence` | `POST /v1/evidence/{id}/access`, then one body part, at most `max_raw_bytes` (default 256 KiB) base64 encoded | grant has `evidence.raw_read` |
| `sentry_read_raw_sensor_evidence` | `POST /v1/sensor/evidence/{id}/access`: the sealed sensor record with its source bytes (argv, log content, audit original), refused above `max_raw_bytes` | grant has `evidence.raw_read` |
| `sentry_submit_assessment` | `POST /v1/assessments` | defender with `assessment.submit` |
| `sentry_submit_investigation` | `POST /v1/investigations`: the agent's record of how it investigated an incident (steps, outcome, counts) | defender with `assessment.submit` |
| `sentry_list_investigations`, `sentry_get_investigation` | `GET /v1/incidents/{id}/investigations`, `GET /v1/investigations/{id}`: investigation records without their steps | always |
| `sentry_read_investigation` | `POST /v1/investigations/{id}/access`: one record with its steps, audited | grant has `evidence.raw_read` |
| `sentry_preview_action` | `POST /v1/actions/preview` | defender with `action.preview` |
| `sentry_create_action`, `sentry_verify_action`, `sentry_release_action` | `POST /v1/actions`, `/verify`, `/revoke` | defender with an action capability |

There is no shell, URL fetch, file, database, administration, principal,
grant, retention, hold, preservation or deployment tool.

Behavior matches the HTTP API because every call is the HTTP API call:

- **Authority.** The platform authorizes each call under the configured
  principal's grants; the bridge adds none.
- **Documents.** Tool arguments are the public request documents
  (`drost.sentry.action-request`, observation queries, predicates);
  unknown arguments and fields are refused.
- **Errors.** A platform refusal is a tool error carrying the platform's
  error code, message and HTTP status (`idempotency_conflict`,
  `cursor_expired`, `raw_read_not_granted`, `query_too_large`, ...).
- **Idempotency.** `idempotency_key` works across interfaces: the same key
  and request over HTTP returns the action created over MCP.
- **Cursors and restores.** Event cursors are passed through; one issued
  before a restore point answers `cursor_expired` exactly as over HTTP.
- **Limits.** A limit above the platform's bound is refused by the platform;
  above the bridge's own `max_results` (default 100) the bridge refuses with
  `query_too_large`. Long polls are bounded by `max_wait_seconds`
  (default 20). Nothing is truncated silently except raw bytes, whose
  result says `truncated`.
- **Cancellation.** Cancelling a tool call cancels the platform request it
  is waiting on.

Protocol: the bridge uses the official MCP Go SDK v1.8.0 and negotiates MCP
2026-07-28, 2025-11-25, 2025-06-18, 2025-03-26 or 2024-11-05 with the
client. Qualified clients: the SDK's own client (Go tests) and an
independent generic client written from the specification
(`tests/preview/mcpclient.py`, negotiating 2025-11-25). A specific model or
vendor client is a documentation-level integration, not a qualification:
how well any agent reasons is outside what this platform proves.

`sentry-mcp check -config FILE` authenticates and prints the tools the
principal gets, without starting a session.

## Qualification

`tests/preview/agent_parity.py` drives an independent HTTP client and the
generic MCP client under one agent's grant through evidence, events,
assessment, preview, an idempotent action, its verification, its effect at
the application and its release, and compares limits, errors and
permissions (see the qualification report).
