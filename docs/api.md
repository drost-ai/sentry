# Sentry public contract (API v1)

This document explains the semantics of the v1 contract. The exact routes,
schemas and error codes are generated from `internal/contract`:

- [`api/openapi.json`](../api/openapi.json) — OpenAPI 3.1 (JSON Schema 2020-12 dialect).
- [`schemas/`](../schemas) — standalone JSON Schemas for each document format.
- [`api/examples/`](../api/examples) — synthetic examples validated by tests.
- [API reference](api-reference.md) — generated route, error and capability tables.

The Go types are the single source of truth. The same generated schema that is
published validates every JSON request body at runtime before semantic checks,
so the published contract and enforcement cannot diverge. Tests fail if a
tracked artifact is stale.

## Versioning and compatibility

- The HTTP API major version is in the path (`/v1`). A breaking change needs `/v2`.
- Every document carries a `format` string naming its exact schema version
  (for example `drost.sentry.action-request.v1`). Readers reject formats they do
  not know; nothing is silently relabeled. A new format version is a new string.
- All objects reject unknown properties (`additionalProperties: false`). Within
  a format version, the platform only adds optional response fields; clients
  should ignore response fields they do not use. Request formats never gain
  optional fields that change authority within a version: new privileges need
  new capabilities or formats.
- Enumerations may gain values in a later minor revision. Clients must treat an
  unknown `archive` state as *not remotely committed*, an unknown action state as
  *not verified*, and an unknown event type as ignorable.
- Unknown action types and predicate operators are rejected
  (`schema_violation`); they are never ignored.
- The predicate language and canonicalization rules have their own version
  strings (`drost.sentry.metadata-predicate.v1`, `drost.sentry.http-canon.v1`)
  recorded in features, policies and gateway decisions.
- E02 added `v2` formats for producer records, action requests, target
  configuration and executor acknowledgments. Their `v1` schemas are frozen
  (generated from `internal/contract/v1`, unchanged from E01) and `v1`
  documents keep their exact meaning; see the compatibility table in
  [e02-edge-contract.md](e02-edge-contract.md#6-compatibility-and-migration).
- There are no predecessor (security-gateway) readers in this repository.
  Predecessor evidence formats are not accepted or relabeled as Sentry formats.

## Authentication and roles

Every route requires `Authorization: Bearer <token>`. Tokens are
`sst_<role>_<43 base64url chars>` (256 random bits). The platform stores only
SHA-256 digests. Each principal has one role:

| Role | Purpose | Routes |
| --- | --- | --- |
| `admin` | Bootstrapped out of band; manages principals, grants, target configuration and recovery | `/v1/admin/*` |
| `producer` | Gateway capture uploader bound to one target and producer name | `/v1/producer/*` |
| `executor` | Gateway policy executor bound to one target | `/v1/executor/*` |
| `reader` | Projected (and, if granted, raw) evidence reads | Public read routes |
| `defender` | Reader routes plus assessments and actions within standing grants | Public read and action routes |

Reader/defender authority comes entirely from admin-issued **standing grants**:
target scope, capabilities, modes and constraints. Any active grant on a target
implies projected reads (observations, features, incidents, events, actions).
Raw evidence, assessments, previews and each action type need explicit
capabilities. A defender with a matching grant executes valid actions without
per-action human approval; it can never change its own grant.

References are resolved only inside the caller's scope: an ID belonging to a
target outside every active grant returns `not_found`, so IDs are not an
existence oracle; naming an out-of-scope target explicitly returns
`target_out_of_scope`.

## Identity construction

- Operator names (installation, target, producer, route IDs) match
  `^[a-z0-9][a-z0-9-]{0,62}$`. No path separators or dots are possible.
- A producer **epoch** (`^[0-9a-z]{16,32}$`, 128 random bits) is created
  whenever a producer's spool sequence space is created. Within an epoch,
  sequences start at 1 and increase by one.
- **Evidence ID**: `"ev1_" + hex(SHA-256(F(domain) F(installation) F(target)
  F(producer) F(epoch) F(decimal sequence)))[0:32]`, where
  `F(s) = decimal byte length + ":" + s` and domain is
  `drost.sentry.evidence-id.v1`. The length prefixes make the encoding
  injective. Golden vector: (`local-demo`, `demo-web`, `gw-1`,
  `aaaaaaaaaaaaaaaaaaaaaaaaaa`, 42) →
  `ev1_6bd7b54c686e61cb4fadfcfe68b6e4a7` (verified independently in Python).
- The same identity committed twice with identical content is a duplicate
  (`duplicate: true`, same evidence ID); with different content it is rejected
  with `identity_conflict`.
- Other IDs are a two-letter prefix plus 26 base32 characters: random 128-bit
  values (principals `pr_`, grants `gr_`, actions `ac_`, policies `po_`,
  previews `ip_`, assessments `as_`, probes `pb_`, blobs `bl_`, request IDs
  `rq_`) or domain-separated SHA-256 derivations where stability across
  restarts is required (incidents `in_`, match handles `mh_`).
- **Event IDs** are `je_` + the 16-hex-digit journal sequence. **Cursors** are
  `c1_<8 hex installation tag>_<16 hex sequence>`; a cursor from another
  installation is `cursor_invalid`. A restored platform (E03) issues
  `c2_<8 hex installation tag>_<16 hex restore tag>_<16 hex sequence>`,
  bound to the restore that began its recovery history. A cursor of a
  history it does not continue (one backup restored twice, a discarded
  restore) is `cursor_expired`, whatever its position.

## Durability and completeness

Two independent axes:

- **Completeness** (`complete` / `incomplete` + reasons) describes whether the
  transaction was captured in full. A record can be integrity-valid and
  capture-incomplete (client abort, drain time limit, early block before the
  body was sent, capture failure).
- **Durability**: `producer_sealed` (fsync'd in the gateway's encrypted spool)
  then `local_durable` (blob files fsync'd and catalog transaction committed on
  the platform host). The archive state is always `local_only` in E01. There
  is no remote archive, and `remote_committed` is never reported.

Body accounting fields have exact meanings: `received_bytes` read from the
sender, `forwarded_bytes` delivered to the next hop, `retained_bytes` stored as
evidence, `declared_length` the sender's Content-Length (−1 if absent). Full
capture has no silent size cap; the only limits are explicit, recorded drain
time/byte limits on bodies the upstream did not consume and bounded draining
of requests Sentry itself denied.

## Canonicalization (`drost.sentry.http-canon.v1`)

Shared by the gateway's policy evaluator and the platform's features, route
matching and impact preview, so they always agree.

Path: origin-form only (`*` is kept as `*`); raw `\`, NUL/control bytes and
`;` path parameters make the path **indeterminate**; percent-escapes are decoded
exactly once, and encoded `/`, `\`, NUL/control bytes, invalid escapes,
residual escapes after decoding (double encoding) and invalid UTF-8 make it
indeterminate; empty segments are collapsed; `.`/`..` are removed per RFC 3986
§5.2.4 (`..` at the root stays at the root). Comparison is byte-exact and
case-sensitive. Route `prefix` selectors end in `/`; `/api/` matches
`/api/x` but not `/api`.

Query: split on `&`; `+` is a space; escapes decoded once. Any `;`, invalid
escape, NUL in a name, more than 256 parameters or more than 16 KiB makes the
query indeterminate. Names are case-sensitive; repeated names are kept in
order. Headers: names are case-insensitive (policies use lowercase); each
header line value is compared exactly; comma-joined lists are not split.

An indeterminate request is never a silent non-match. Each compiled policy
declares `on_indeterminate`, and the gateway records the indeterminate result in
the decision evidence. When the indeterminate component (path or query) is
referenced by a predicate clause and every other clause matches, deny policies
compile to `match` (fail closed within the deny's own scope) and exemption
policies compile to `no_match` (an exception never widens access on ambiguous
input). Impact previews count such observations as matched.

## Request features and match handles

`POST /v1/request-features/query` returns a projection that is safe for any
principal with projected read:

- Method, approved route IDs (operator-configured exact/prefix selectors), a
  path handle and path shape; never the raw path.
- Header and query names when they match a strict token grammar; otherwise a
  name handle.
- Values only for operator-allowlisted headers whose value matches a strict
  grammar (for example `content-type`); every other value is an opaque handle
  `mh_...` plus a shape (length, character class, metacharacter flags).
- Handles are HMAC-derived per target with a platform-held key: stable for the
  same value on the same target (useful for correlation), not computable by
  clients, and resolvable only by the platform when compiling a policy. A
  handle authorizes an equality match; it is not a way to read the value.

## Predicate language (`drost.sentry.metadata-predicate.v1`)

Clauses are ANDed; at least one is required:

- `methods`: up to 8 uppercase tokens (any-of).
- `route`: exactly one of `route_id` (approved selector) or `path_handle`
  (exact canonical path from a feature).
- `headers`, `query`: up to 8 conditions each, `present` or `equals` with
  exactly one of `value` (printable ASCII ≤ 256 bytes) or `value_handle`.
  `equals` matches if any occurrence of the name equals the value.

The platform compiles predicates to the gateway form, where every equality
value becomes a salted SHA-256 digest; policy sets and gateway caches contain
no literals. Body content, regular expressions, code and remote lookups are not
part of the language and are rejected.

## Actions

`POST /v1/actions` with `gateway.request_deny` or `gateway.policy_exemption`.
The platform checks, in order: role, grant revision (current, active, in
validity window), target scope, capability, mode, duration, predicate validity
and condition count, citations (in scope, freshness, durability), the cited
preview (same predicate digest, unexpired), protected routes/methods/samples,
impact limits, insufficient-baseline policy, per-grant and target-wide
concurrency/rate budgets (one transaction, so concurrent clients cannot evade a
combined limit), ownership (exemptions and revocations of another owner's
control need `action.release_others`) and idempotency (same key + same request
→ same action, or the same persisted denial; same key + different request →
`idempotency_conflict`).

The action record separates four things: `request` (the client's claim,
including its prose reason), the authorization outcome (`state`, `denial`),
`applied` (the executor's acknowledgment that the gateway installed the policy
revision) and `verification` (an independent HTTP probe through the gateway
listener). Acknowledgment never sets `verified`. In `simulate` mode the gateway
records `would_deny` decisions and forwards traffic; verification is
`not_applicable`.

Temporary controls expire at `expires_at`, enforced locally by the gateway even
if the platform or the client is unreachable. Renewal is a new action citing
the old one (`renews`); it consumes the same budgets. No automatic interim hold
is ever created.

## Ordering

Observation queries return records in `observed_at` order (request start at
the gateway). The event journal is in commit order: a transaction that takes
longer to complete or upload (for example one with large bodies) can commit
after a later, smaller one. Clients that need both should key on evidence IDs,
not positions.

## Events

`GET /v1/events?cursor=&limit=&wait=&types=&target=` reads the durable journal
filtered to the caller's scope. Each client keeps its own cursor; reads never
consume events for anyone else. Delivery is at-least-once: re-reading from an
older cursor returns the same `event_id`s, which clients must process
idempotently. `wait` long-polls up to 30 s. A cursor below the retained floor is
`cursor_expired` (410).

## Investigation records

An agent can record how it investigated an incident: `POST /v1/investigations`
with the incident revision, how it ended (`assessed`, `no_assessment` or
`failed`), its counts of model and tool calls, and up to 512 steps: what it was
asked, reasoned, said, ran and what came back. Recording needs
`assessment.submit`. The platform checks the incident, the assessment the
record names and the limits: a step's text is at most 8,192 characters, a
request at most 1 MiB, and an incident keeps at most 64 records. It verifies
nothing in the steps, and a record authorises nothing.

The steps quote evidence, so they are handled as evidence is. They are sealed
at rest like an assessment's summary, and one route returns them:
`POST /v1/investigations/{investigation_id}/access` needs `evidence.raw_read`,
takes a reason, and is audited as `investigation.read` whether it is allowed
or denied. `GET /v1/incidents/{incident_id}/investigations` and
`GET /v1/investigations/{investigation_id}` return a record without its steps
to any reader of the target.

Each record appends an `investigation.recorded` event. Like the sensor events
it is opt-in: only an event read that names it in `types` returns it. The
capability is `agents.investigation_records`; a client asks the capability
table before it names the event, because an older platform refuses a `types`
value it does not know.

## Unavailable capabilities

Routes and capabilities that are not implemented are documented as
unavailable and return `capability_unavailable` (501), never placeholder
success. See the capability table in the [reference](api-reference.md).
