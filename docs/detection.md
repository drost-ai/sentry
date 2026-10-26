# Deterministic detection and escalation

Implemented in `internal/features` (safe projection, match handles) and
`internal/detect` (rules, incidents, escalation). There is no model, prompt or
reasoning code: rules are fixed, versioned functions, and the platform's job
is to give external agents timely, evidence-linked signals plus the ability to
query activity no rule flagged.

## Live path

```
gateway seals record (producer_sealed)
  -> platform commits record + observation.recorded event (local_durable)
  -> detector consumes the journal from its checkpoint
  -> incident state, incident.revised and escalation.raised events and the
     new checkpoint commit in one transaction
```

There is no archive wait (there is no archive). The detector reads committed
observations directly and wakes on every journal append. Because its
consequences and checkpoint commit together, a crash or restart never repeats
or skips an escalation, and duplicate producer deliveries never reach it (they
produce no journal event).

Measured on the development Mac through the real gateway (5 runs of
`TestLiveEscalationMaterialAndEnvelopeRevisions`): observed→escalation
41–51 ms, local_durable→escalation 9–14 ms. "Observed" is request start, so the
first number includes the transaction itself, spool sealing (fsync), upload and
commit. These are developer observations for the local envelope, not SLOs and
not agent decision latency.

## Rules (`drost.sentry.http-rules.v1`)

| Rule | Class | Severity | Looks at |
| --- | --- | --- | --- |
| `http.path_traversal` | attempt | medium | Dot segments above the root or encoded/overlong dots in the path; `../` in query/body values |
| `http.command_injection` | attempt | high | Shell separators followed by common command tokens in query/body values |
| `http.sql_injection` | attempt | high | Tautologies, `UNION SELECT`, timing functions, stacked `DROP`, comment terminators |
| `http.sensitive_file_probe` | reconnaissance (attempt if the upstream answered 2xx) | low / medium | Generic sensitive paths (`.env`, `.git/`, `.ssh/`, `id_rsa`, `wp-config.php`, `server-status`, `/etc/passwd` in path or values) |
| `http.scanner_burst` | reconnaissance | low | ≥ 10 distinct paths answered 403/404/405 by the upstream for one source within 60 s |
| `http.server_output_disclosure` | consequence | critical | Command or account-database output in an upstream response that does not appear in the request |
| `http.reflected_output_marker` | reflection | info | The same output text, but echoed from the request: a false-positive control; it never opens an incident by itself |

Rules see bounded prefixes of bodies (64 KiB, separate from capture, which is
never capped). Queries are parsed leniently for detection (splitting on `&`
and `;`, as an application might), whereas policy matching uses the strict
canonical form. Sentry-generated responses and verification probes are never
treated as application behavior. No rule names a particular route, vendor,
fixture or challenge.

Benign controls (`TestBenignTrafficProducesNoSignals`) include ordinary
searches, apostrophes, the words "select", "uid" and "gid", semicolons without
commands and normalizable `..` that stays below the root.

## Incidents and revisions

- One incident per (target, source key) while the source stays active (no
  gap longer than 30 minutes in observation time). The source key is the
  direct peer (`peer:<ip>`); NAT and shared addresses are an explicit
  uncertainty.
- `incident_id` is derived from target, source, rule-set version and the first
  evidence ID, so replaying the same input yields the same IDs.
- **Material** changes increment `revision` and escalate: a new incident, a new
  rule, a new consequence, or a severity increase. Every other update
  (more evidence for an existing rule) increments only `envelope_revision`
  and emits `incident.revised` with `material: false`. Exact material
  revisions are immutable (`GET .../revisions/{n}`); the current pointer
  includes later envelope updates.
- Each revision lists signals with facts, bounded evidence references (64 per
  incident, 32 per signal, with the total count), uncertainties
  ("source identity is direct peer only", "no process/flow/kernel/audit
  evidence", "consequence inferred from response content, not proof of
  execution", incomplete responses) and the unavailable evidence planes. It
  never claims an actor, host escape or process causality.
- Facts are bounded tokens: matched component (`path`, `query`, `body`),
  opaque handles, statuses and counts. They never contain request values.
- The revision digest covers semantic content (not processing time).
  `TestDeterministicReplayAndRestartStability` commits the same records to
  independent stores with the same installation key, with and without a
  restart in the middle, and requires identical digests and escalation counts.

## Escalation policy

| Change | Result |
| --- | --- |
| Material revision (any severity) | `escalation.raised` with reason, severity and timing |
| Envelope-only update | `incident.revised` (`material: false`), no escalation |
| Ordinary activity, no rule | Observation only; queryable through the API |
| Reflection without an existing incident | Nothing |

No automatic hold or block is created by escalation. Agents decide; actions
go through the standing-grant action path.

## Request features

`internal/features` stores a projection for every HTTP record at commit time:
projected method (standard tokens only), approved route IDs, a path handle and
shape, header/query names (when token-like) with value handles and shapes,
values only for operator-allowlisted headers matching a strict grammar, and
body metadata (content type, received/inspected bytes, character class and
metacharacter flags). Handles are HMACs under an installation subkey, scoped
by target; the sealed handle table lets the platform compile equality
predicates without clients seeing values. Queries containing `;` or invalid
escapes are projected as indeterminate with no parameters, rather than
guessed. `TestProjectionsKeepSeededSecretsOut` seeds secrets in a query, an
`Authorization` header and a cookie and checks features, observations and
incidents contain none of them.

## Source grouping (E02)

Incidents, features and observations group by the transaction's source
key: `peer:<ip>` for a direct client (as in E01), `client:<ip>` for a client
resolved through a restricted PROXY v2 sender or an authenticated trusted
L7 proxy, and for unresolved clients `unresolved:<connection_id>` or, on a
trusted L7 listener (which pools many clients onto one connection),
`unresolved:<connection_id>/<stream_seq>`. Two clients behind one proxy are
two sources; unresolved clients are never merged under the proxy's address.
Each incident states how its source was resolved in its uncertainties
(`source_identity_is_direct_peer_only…`,
`source_identity_asserted_by_trusted_proxy…`,
`source_identity_unresolved_grouped_per_connection`). Historical records keep
the identity they were recorded with; a trust-rule change does not
reinterpret them.

