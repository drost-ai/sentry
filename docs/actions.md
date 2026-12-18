# Actions, standing grants and safety limits

Implemented in `internal/action` (authorization, ledger, preview, policy
sets, recovery), `internal/policy` (the matcher shared with the gateway) and
`internal/api` (routes). Gateway enforcement and verification are described in
[gateway-policies](gateway-policies.md).

An external agent decides what to do; Sentry checks delegated authority and
executes. Authorization is mechanical: it never judges whether an incident is
real, and the agent's `reason` and citations are recorded verbatim as its
claim. Nothing the agent says can label its own predicate as low impact.

## Flow

1. `POST /v1/actions/preview` — the platform compiles the proposed predicate
   and computes impact (below). No side effects. Returns `preview_id`, valid
   for 5 minutes.
2. `POST /v1/actions` — typed request citing the grant revision, evidence,
   optionally an exact incident revision, and the preview. One catalog
   transaction performs every check below, then compiles the policy, installs
   it in the target's desired policy set and appends ledger events. A valid
   request under a standing grant is authorized immediately; there is no
   per-action human approval.
3. Executors fetch the desired set; the gateway enforces locally
   ([gateway-policies](gateway-policies.md)).

## Checks (in order)

| Check | Denial code |
| --- | --- |
| Operator suspended new actions on the target | `actions_suspended` |
| Grant is the caller's, current revision, active, within its validity window | `no_grant`, `grant_mismatch`, `grant_revoked`, `grant_expired` |
| Grant covers the target, holds the action capability, allows the mode | `target_out_of_scope`, `capability_not_granted`, `mode_not_granted` |
| Duration ≤ grant maximum (≥ 10 s) | `duration_exceeded` / schema |
| Predicate clauses ≤ grant maximum; routes and handles resolve exactly on this target and field | `policy_invalid`, `predicate_unsupported` |
| Citations are evidence of this target, meet the grant's durability class and custody conditions now ([custody conditions](#evidence-custody-conditions-e03)), newest within the grant's freshness window; a cited incident revision is current and contains a citation | `citation_invalid`, `evidence_durability_insufficient`, `evidence_incomplete`, `evidence_stale`, `stale_revision` |
| Cited preview matches type, target and predicate digest and is unexpired | `preview_invalid` |
| Impact is **recomputed now** (the stored preview is only a reference) | — |
| Renewing or exempting another owner's control requires `action.release_others` | `ownership_conflict` |
| Enforce deny: explicit protected route/method or a canary sample match | `protected_target` |
| Enforce deny: insufficient/stale baseline (unknown impact) under `on_insufficient_baseline: deny`, or without room in the target's explicit `max_unknown_impact_controls` waiver | `impact_baseline_insufficient` |
| Enforce deny: matched fraction > grant maximum (sufficient baseline), or labeled benign matches > grant maximum | `impact_limit_exceeded` |
| Concurrent active controls: per grant, and target-wide across all clients | `concurrent_action_budget_exceeded` |
| Combined matched fraction of active enforce denies on the target (measured controls only; unknown-impact controls are counted separately, never as zero) | `impact_limit_exceeded` |
| Actions per hour: per grant, and target-wide (renewals count) | `action_rate_exceeded` |
| Same idempotency key: same request → same action, or the same persisted denial; different request → conflict | `idempotency_conflict` |

Denied requests are preserved as actions in state `denied` with the code
(the error's `details.action_id`) and audited.

An idempotency key names one attempt, authorized or denied, and binds to its
request digest (PF-12 lead decision). Replaying the same request under the
key returns the same action, or the same persisted denial with the same
`details.action_id`, without recording anything new, also across restarts.
Reusing the key for a changed request is `idempotency_conflict` naming the
original attempt. A new attempt, including a retry after a transient denial
such as `action_rate_exceeded` or `concurrent_action_budget_exceeded`, needs
a new key (`TestDeniedAttemptKeepsItsIdempotencyIdentity`,
`TestIdempotencyAndIntentSurviveRestart`).

Because every check and budget reservation runs in one transaction of the
single-owner catalog, concurrent clients serialize: six parallel requests from
two agents against a target cap of three yield exactly three active controls
(`TestConcurrentClientsCannotEvadeCombinedBudgets`).

## Impact preview

Computed by the platform from two inputs only:

- **Recent observations** of the target (window and sample cap from target
  limits, probes excluded), evaluated with the same matcher and protected
  carve-out the gateway uses. Result: considered/matched/indeterminate counts,
  matched fraction, distinct matched sources, per-route totals and newest
  sample age. Indeterminate requests count as matched for denies.
- **Operator-labeled samples** in target configuration: `benign` (matches are
  counted against the grant's `max_benign_label_matches`, default 0) and
  `canary` (any match is a protected violation).

Observations recorded by a gateway in `hit_only` capture are left out of the
baseline, as probes are. Such a gateway records a request only when a policy
or a detector matched it, so its records are not a sample of the target's
traffic: over them a well-aimed deny of an attack that was just recorded would
match nearly everything, and a broad deny of a route nothing had matched would
match nothing. The preview says how many it left out. A target served only by
`hit_only` gateways therefore has no baseline, and every enforce deny on it has
unknown impact (below).

States: `sufficient`, `insufficient` (fewer than `min_baseline_samples`),
`stale` (newest older than `max_baseline_age_seconds`). Recent traffic is not
assumed benign and the estimate is not a prediction; an attacker flooding
matching traffic raises the fraction rather than hiding impact, and sparse
baselines never count as zero impact.

### Unknown impact (PF-12 lead decision)

An enforce deny whose baseline is `insufficient` or `stale` has **unknown**
impact. Unknown impact is not zero impact, so it is never charged as 0 against
the target's `max_total_impact_fraction`. Such a control needs two independent
authorizations:

1. the grant's `on_insufficient_baseline: allow` (the agent's delegation), and
2. an explicit operator waiver in target policy:
   `limits.max_unknown_impact_controls` bounds how many active controls with
   unknown impact the target admits across all clients. The default is 0 (no
   waiver).

The grant's traffic-fraction limit is not applied to an unknown fraction;
protected targets and labeled samples still are. The action records
`impact_basis: unknown_waived` (otherwise `measured`, or `not_charged` for
simulate and exemptions), and every preview and decision reports the target
budget in use, including `unknown_impact_controls`, as unknown exposure.
Lowering the waiver revokes the newest unknown-impact controls beyond it
(`TestUnknownImpactNeedsGrantAllowAndTargetWaiver`).

## Protected scope

Administered in target configuration, never by agents. A deny that explicitly
targets a protected route (exact path inside it, or a prefix inside a
protected prefix) or a protected method is refused. Broader selectors that
merely contain protected routes are allowed, because the gateway carves the
protected scope out of every agent deny policy at evaluation time; previews
report the carved-out routes. Ambiguous (indeterminate) paths are not treated
as protected, so denies stay fail-closed for ambiguous input.

## A path in whatever case

A path is compared byte for byte: `/API/items` is not `/api/items`. Most
applications route that way. Some do not, or stand behind a proxy that does
not (a rewrite rule, a path matcher, a server on a file system that ignores
case), and there a policy for a path is got past by writing the path in
another case, and covering every way of writing it would take a policy for
each.

A path given in a request (`route.path`, action-request v2) may set
`ascii_case_insensitive: true`. The path is canonicalized as every path is,
and then compared without regard to the case of ASCII letters; nothing else
is folded. An approved route (`route_id`) and a path handle name one path as
the target's configuration or the evidence has it, and take no such option.

```json
{"route": {"path": {"op": "prefix", "value": "/api/", "ascii_case_insensitive": true}}}
```

- Such a policy is compiled to language `drost.sentry.request-predicate.v3`,
  whatever else it holds. A gateway that does not know the language rejects
  the policy and the action fails visibly: one that read the path as it reads
  any other would enforce less than was asked, and say nothing.
- The protected scope is carved out of it in every case: where `/api/status`
  is protected, the policy denies neither `/api/status` nor `/API/Status`. A
  request that explicitly targets a protected route in another case is
  refused as one that targets it as written.
- On an application that does tell `/Api` from `/api`, the policy denies
  requests to paths that differ only in case from the one it names. Where
  those are other resources, that is a cost: the option is for a target that
  is known, or was seen, to route without regard to case.
- Capability `actions.path_case_insensitive`; `sentry-match -features` reports
  `path_case_insensitive`
  (`TestAPathIsDeniedInWhateverCaseItIsWritten`,
  `TestAPathComparedWithoutRegardToCase`,
  `TestACaseInsensitivePathIsItsOwnLanguage`).

## Modes, exemptions, renewals and ownership

- `simulate`: the policy is installed and the gateway records `would_deny`,
  changing no traffic. Impact limits are not applied (there is no traffic
  effect); budgets are. Verification is `not_applicable`.
- `gateway.policy_exemption`: an owned exception to one specific active deny,
  compiled with `on_indeterminate: no_match`. It never touches any other
  policy or downstream control. Exempting another owner's deny requires
  `action.release_others`.
- Renewal (`renews`): a new action citing fresh evidence and a new preview,
  producing the next revision of the same policy; the old action becomes
  `superseded`. It consumes the same budgets.
- Revoking another owner's control requires `action.release_others`; there
  is no last-writer-wins. Literal predicate values are redacted when anyone
  other than the owner (or an admin) reads an action.
- No interim hold exists: escalations never create controls
  (`TestSimulateModeAndNoInterimHold`).

## Ledger and lifecycle

State machine: `requested → denied | authorized → dispatched → applied →
verified | verification_failed`, with `failed`, `outcome_unknown`,
`revoking → reverted`, `expired` and `superseded`. Every transition is an
append-only event (`GET /v1/actions/{id}/events`) and a journal
`action.transitioned` event. The action record keeps four things apart:
`request` (claim), `state`/`denial` (authorization), `applied` (executor
acknowledgment) and `verification` (independent probe).

Intent is durable before dispatch: the action, its compiled policy revision,
its desired-set revision and ledger events commit together. Action and policy
identity survive restarts (`TestIdempotencyAndIntentSurviveRestart`).

### Revalidation against current authority (PF-12 LEAD-03, LEAD-04)

Authority is not grandfathered. Every active control is revalidated against
the authority and limits in force now: inside every authority change (grant
revision or revocation, principal revocation, target configuration), so the
change and its consequences commit together and executors are woken after
commit; at the once-per-second expiry sweep after a grant's validity window
ends; and whenever a desired set is built for an executor. A control that fails moves to `revoking` with an `end_reason`
beginning `authority changed:` and is never distributed again.

| Re-evaluated per control | Source |
| --- | --- |
| Owner principal active; grant current, active and within its validity window | principal, current grant revision |
| Grant covers the target, holds the capability, allows the mode | current grant revision |
| Requested duration ≤ `max_duration_seconds`; predicate clauses ≤ `max_predicate_conditions` | current grant revision |
| Cited evidence meets `min_evidence_durability` and the custody conditions as it is now, and was within `max_evidence_age_seconds` at the original decision instant | current grant revision, current custody |
| Enforce deny: no explicit protected route/method or canary match; labeled benign matches ≤ grant maximum | **current** target configuration |
| Enforce deny: baseline state allowed by `on_insufficient_baseline`; matched fraction (as measured at admission) ≤ `max_impact_fraction` | current grant revision |
| Exemption to another owner's deny: the exemption's owner still holds `action.release_others` on the target (PF-12 R2-01) | any of the owner's effective grants, as at admission; the deny's current owner |
| Shared budgets: the grant's concurrent actions, the target's active controls, combined measured impact and unknown-impact waiver | re-added in authorization order; the newest controls beyond a reduced budget are revoked |

Two admission checks are deliberately not repeated, and that is the product
contract: the hourly action rate bounds how often controls are *created*,
not how long they stay; and a cited incident revision must be current only
at admission (an incident's later revisions do not invalidate a control
authorized against the then-current one). Operator-restored controls carry
operator authority and are not revalidated against grants; the gateway's
protected-scope carve-out still applies to them.

Supplemental authority is reconstructed rather than recorded: an exemption
to another owner's deny keeps needing `action.release_others`, from
whichever of its owner's grants supplies it. Revising, revoking or the end of
that grant removes the exemption, and the original deny applies to the
exempted traffic again; a same-owner exemption needs no such authority. If
another agent takes a deny over by renewal, existing exemptions to it become
cross-owner and need `action.release_others` from then on. A cross-owner
renewal itself transfers ownership: the renewed control belongs to the
renewer, whose own grant authorizes it from then on
(`TestCrossOwnerExemptionNeedsContinuingReleaseOthers`,
`TestCrossOwnerExemptionEndsWhenReleaseOthersIsWithdrawn`).

A change to the target's protected scope is distributed content, so it always
produces a new set revision, even when no control is revoked; a running
gateway installs it and stops denying the newly protected routes. A control
that explicitly targets a newly protected route is revoked; a broader control
that merely overlaps it keeps applying everywhere else
(`TestGrantTighteningRevalidatesActiveControls`,
`TestReducedConcurrencyBudgetRevokesNewestControls`,
`TestTargetConfigurationChangesRevalidateControls`,
`TestNewlyProtectedRouteIsRestoredAtTheRunningGateway`,
`TestGrantTighteningRemovesInstalledControl`,
`TestGrantRevocationAndRevalidationReleaseControls`).

### Evidence custody conditions (E03)

Grants keep their E01/E02 meaning; E03 adds optional custody conditions
(docs/e03-custody-contract.md section 9). They are independent of any
assessment's confidence:

| Constraint | Meaning |
| --- | --- |
| `min_evidence_durability: local_durable` (default) | Acting on locally durable evidence before archive commitment is allowed |
| `min_evidence_durability: remote_committed` | Cited evidence must be `remote_committed`; before commitment the request is refused (`evidence_durability_insufficient`, "waits for archive commitment") |
| `max_archive_pending_seconds` (1–604800) | Under `local_durable`, every cited record still `pending` or `overdue` must have waited no longer than this since it was queued |
| `allow_archive_overdue: false` | Cited `overdue` evidence is refused |
| `require_complete_capture: true` | Every cited record must be a complete capture (`evidence_incomplete`) |

`confirmed_lost` evidence never satisfies any grant. Previews carry no
citations, so these conditions apply at creation and renewal and to every
active control afterwards. Two standing grants over the same locally
durable evidence can lead to different outcomes without any per-action
human step (`TestTwoGrantsOverTheSameLocalEvidence`).

Active controls are revalidated by the `revalidator` worker (control lane,
its own lease) when one of their target's records changes custody (overdue,
lost, requeued, recovered), at the instant a kept control's pending-age
bound would lapse, and, as before, inside grant revisions and revocations.
A control whose conditions no longer hold is withdrawn through the
revocation path (`actor: platform`, the reason recorded), and an
`action.reassessment_requested` event (`action_id`, `owner`, `grant_id`,
`reason`, `evidence_ids`) tells the external agent. Recovery never
reinstates a withdrawn, revoked or expired control and never changes an
expiry; new action needs a new request under current authority
(`TestCustodyChangesWithdrawControlsWithoutResurrection`,
`TestTightenedGrantWithdrawsOnCustody`, `TestCompleteCaptureCondition`).

## Operator recovery (admin)

| Route | Effect |
| --- | --- |
| `POST /v1/admin/recovery/stop-new-actions` | New actions fail with `actions_suspended`; existing controls continue under their leases |
| `POST /v1/admin/recovery/resume-actions` | Lifts the suspension |
| `POST /v1/admin/recovery/revoke-controls` | Every active Sentry-owned control on the target moves to `revoking` |
| `POST /v1/admin/recovery/restore-policy-set` | Returns to the policies active at a prior set revision: controls absent then are revoked; policies present then are reinstated as operator-owned revisions (`origin: operator_restore`) with their original expiry, never extended |

None of these need an agent or model; `drostctl` exposes them (PF-10).

## Source controls (E02)

An `action-request.v2` deny or exemption can add a **source clause**
(request-predicate v2): up to 8 IPv4 addresses or prefixes (`/16` to `/32`)
of qualified client network sources, ANDed with the other clauses.

- The grant needs `action.predicate.source` in addition to the action
  type's capability, to preview as well as to act.
- A source clause matches only a **resolved** client identity (direct peer,
  restricted PROXY v2 source, or authenticated trusted-proxy assertion).
  An unresolved request never matches: a proxy is never blocked for a
  missing assertion, an exemption never widens access on unresolved input,
  and forged forwarding headers cannot redirect a control at someone else.
- The compiled clause is bound to the target's `client_identity` trust rule
  and revision. A gateway applying another rule or revision rejects the
  policy at installation (the action fails visibly). Changing the target's
  trust rule or revision revalidates every installed source control, which is
  revoked (`trust rule changed`) if it was bound to the previous one.
- Impact previews evaluate the clause against each recent record's own
  recorded identity. A record resolved under another trust rule or revision
  is indeterminate and counts as matched (unknown is not zero).
- Verification uses signed v2 probes that name an assumed source: the
  match probe assumes an address inside the first prefix and expects the
  deny; the control probe assumes an address outside every prefix and
  expects the request to pass. Probes are never forwarded upstream, and the
  record keeps the probe's actual peer.
- A qualified IP is a network source, not a person: NAT and shared addresses
  are possible, and incidents state it.


## Body features (E02)

Request features (`feature_version` 2) describe the first 64 KiB of each
request body as `payload_bytes.v1` (bytes after transfer decoding, before any
content decoding) for every agent with a grant on the target. No body byte is
disclosed; reading the bytes still needs `evidence.raw_read` and is audited.

- `body.class` and the trait flags, as in E01, plus `content_encoding`. A body
  with a content coding other than identity gets no traits, fragments or form
  fields: its bytes are not the payload.
- `body.fragments`: for each trait detector (shell, SQL, path traversal,
  markup), up to 4 substrings that tripped it, at most 16 in all. A fragment
  is the matched bytes extended to the right up to a delimiter (ASCII space or
  control byte, `&`) and, when still shorter than 4 bytes, to the left; at most
  64 bytes. Each is an opaque handle with its trait, offset and length.
- `body.form_fields`, for `application/x-www-form-urlencoded`: at most 64
  fields in order, each with its occurrence number (duplicates are separate
  entries), the name when it is a safe token (otherwise a name handle), a
  value handle and the shape of the decoded value (of the raw value when its
  percent-encoding is invalid). When the body is longer than the projected
  prefix the last, possibly cut, field is dropped and `form_fields_truncated`
  is set. The form adapter is used for features only; body clauses match
  payload bytes.
- Handles are HMACs under a platform key, scoped to the target: the same bytes
  on the same target give the same handle, so agents can correlate requests,
  but a handle neither reveals its bytes nor resolves for another target. A
  handle is usable only as a body clause literal, where a fragment handle
  stands for its bytes and a form value handle for the field's `name=value`
  bytes as sent. The values behind handles are sealed at rest.

## Body controls (E02)

An `action-request.v2` deny or exemption can add a **body clause**
(request-predicate v2, representation `payload_bytes.v1`), ANDed with the
other clauses and enforced before forwarding (see
[gateway capture](gateway-capture.md#pre-forward-body-inspection-e02)).

- The grant needs `action.predicate.body`, with
  `constraints.max_body_inspect_bytes`, in addition to the action type's
  capability, to preview as well as to act. The target needs a
  `body_inspection` configuration (target-config v2): its
  `max_inspect_bytes` bounds every clause, `allow_indeterminate_pass` permits
  `on_indeterminate: pass`, `allow_body_probes` permits body probes, and
  `max_body_previews_per_hour` limits body-clause previews across all clients
  (0 allows none): a preview reports how many recorded bodies a literal or
  pattern matches, so unlimited previews would let an agent guess body
  contents.
- Literals (up to 8, 4–256 bytes): printable text, base64, or a
  `fragment_handle` that is a body fragment or form value handle of the same
  target. Any other handle, an unknown handle and another target's handle are
  refused with the same message. The pattern (optional, one) is RE2 within
  the published bounds, including instructions × `max_inspect_bytes` ≤ 2^24.
  `GET /v1/capabilities` publishes all of these under `actions[].body`.
- Outcomes are `match`, `no_match` or `indeterminate` (encoded body, body
  longer than the bound without a match in its prefix, incomplete body,
  invalid UTF-8 for a pattern, inspection memory exhausted). Indeterminate is
  denied unless the clause says `pass` and the target allows it. An exemption
  never applies on indeterminate body input, and `pass` is refused in an
  exemption's body clause.
- Impact previews evaluate the clause with the gateway's matcher over the
  recorded body prefix of each recent request the other clauses reach
  (`bodies_inspected`), counting indeterminate bodies per `on_indeterminate`
  (`bodies_indeterminate`), never as non-matches. One preview reads at most
  64 MiB of recorded bodies and spends at most 2^27 instruction-bytes of
  matching; records beyond that are not inspected and count as
  indeterminate. A transaction still open counts once, through its open
  record (`open_transactions`); labeled samples are evaluated with their
  `body_base64` (none means an empty body). A body the evidence cannot show
  in full (a capture gap, a transaction still open, or past the preview's
  budget) has an unknown outcome at the gateway: a deny counts it as matched
  whatever its `on_indeterminate` (`bodies_unknown`), so unknown exposure is
  never charged as zero.
- Installed body controls are revalidated whenever authority or
  configuration changes and before every dispatch: a control is revoked
  (`authority changed: ...`) when the grant's `max_body_inspect_bytes` or
  `action.predicate.body` no longer covers it, the target removes
  `body_inspection`, lowers its `max_inspect_bytes` below the clause's or
  withdraws `allow_indeterminate_pass` from a `pass` clause, or the stored
  clause names a matcher version this platform does not implement.
- Verification sends body probes only when the target allows them: the match
  probe carries the clause's first literal (or a string generated from the
  pattern and checked with the matcher), the control probe a body the clause
  does not match. Probes are answered by the gateway and never forwarded.
  Without `allow_body_probes` the verification stays `pending`.
- Compiled literals and patterns are kept only in the sealed policy revision
  and the gateway's sealed policy cache.

## Field conditions and structured body clauses

A deny predicate can hold a named field to a condition, wherever the field
travels: a header, a query parameter, a part of a `multipart/form-data`
body, a field of a JSON body, a field of a form-encoded body. The conditions
on headers and query parameters are clauses of the predicate (`headers`,
`query`, up to 8 each). Those on body fields are groups inside the body
clause (`body.multipart`, `body.json`, `body.form`, up to 8 each), and need
what any body clause needs (above).

### Operators

| `op` | Matches when | `value` |
|---|---|---|
| `present`, `absent` | the field occurs, or does not | none |
| `equals`, `contains`, `regex` | **any** occurrence of the field does | required |
| `not_equals`, `not_regex` | the field occurs and **any** occurrence fails to conform | required |
| `longer_than` | any occurrence is longer than `value` bytes, after decoding | a decimal number, 0 to 1048576 |

- `not_equals` and `not_regex` are how a field is held to an allowlist: a
  deny that matches whatever is not the legitimate shape. Because every
  occurrence is judged, a field sent twice cannot carry a second value past
  the condition. A field that is absent does not match them.
- `not_regex` is anchored to the whole value (`\A(?:…)\z`); `regex` is
  searched for anywhere in it. Patterns are RE2, within the published bounds
  (a counted repetition of at most 100; program size × bytes examined within
  the cost limit).
- `longer_than` bounds a length without a pattern: a counted repetition
  cannot express more than 100, and costs program size.
- `ascii_case_insensitive` goes with `contains`, `regex` and `not_regex`.
- `value` is printable ASCII, at most 256 bytes. A header's `name` is
  lowercase; a query parameter, part or field name is compared as written.

A predicate that uses `absent`, `not_equals`, `not_regex` or `longer_than`,
or any structured body group, is request-predicate v2.

### One group reads a body

A body clause matches when one of its literals occurs, when its pattern
matches, or when its conditions on fields match. The conditions on fields
are in up to three groups, one for each encoding (`multipart`, `json`,
`form`), so that one clause can hold the same field to the same rule in
each encoding a route reads: a handler that reads a form usually reads it
urlencoded and multipart alike, and a patch that names only one is walked
around by sending the other. Within a group the conditions are ANDed.

A body is in one encoding, and **only the group for that encoding reads
it**. The other groups say nothing of it, so a field cannot be present to
one group and absent to another.

- The encoding is the one the `Content-Type` names: `multipart/*`,
  `application/x-www-form-urlencoded`, `application/json` or `+json`.
- Where the content type names none of these, or there is none, the body is
  what it begins as, because an application may read a body without looking
  at its content type: an object or an array is JSON whatever it is labelled.
  So is a body that begins with a byte-order mark or a NUL, behind which a
  parser that sniffs the character encoding finds JSON; the strict reader
  here does not accept those, and the body is `malformed_json`. A body with
  no content type that is none of this is read as a form.
- **A body in an encoding the clause has no group for is undecided**
  (`unexpected_content_type`), as is a body labelled as something that is
  none of the three and is not JSON. The conditions were written to hold a
  field to something, and a body that carries the field some other way has
  not been held to it. With `on_indeterminate: deny` such a body is denied:
  give a clause a group for every encoding the route legitimately takes.
- A request with no body carries no field in any encoding. A group matches
  it if all the group asks is that fields be `absent`, and not otherwise.

- `multipart`: `{"name", "field", "op", "value"}`. `field` is `value` (the
  default), `filename` or `content_type`. A part is judged by its own bytes:
  a binary file in another part does not make a text part undecidable, as it
  does for `body.pattern`. A part whose value is not UTF-8 does not conform
  to a `not_regex`. At most 64 parts are read. The body is read as every
  framework would read it or not at all: frameworks disagree on what
  delimits a part (one takes a boundary after a bare LF for a delimiter,
  another for content), so a field can be shown to the application and
  hidden from a reader that follows one of them. A body in which the
  boundary occurs anywhere but in an unmistakable delimiter is
  `malformed_multipart`.
- `json`: `{"path", "op", "value"}`. A path is dot-separated, at most 8
  segments; a literal dot in a key is `\.`. A path through a list reaches
  every element. String values are compared decoded; a number or boolean is
  compared as written, so `5`, `5.0` and `5e0` are different values. Under
  `not_equals`, `not_regex` and `longer_than`, a value that is a list, an
  object or `null` does not conform.
- `form`: `{"name", "op", "value"}`, on an
  `application/x-www-form-urlencoded` body, decoded as a query string is. A
  body sent with no `Content-Type` is read as a form.

### What is indeterminate

A structured group that cannot decide a body does not report a non-match.
The clause is indeterminate, with the reason in the record, and
`on_indeterminate` applies:

| Reason | When |
|---|---|
| `over_budget` | the body is longer than `max_inspect_bytes`, nothing in the inspected part matched, and the clause cannot be decided on the rest of it (below); a named part longer than `max_inspect_bytes`; a multipart body of more than 64 parts |
| `malformed_multipart` | no boundary; the boundary occurring anywhere it is not a delimiter beyond doubt (after a bare LF or CR, in the middle of a line, first in a part's content, followed by anything but CRLF or the closing dashes, spaces and tabs included: one parser splits a part there and another keeps those bytes in the part before it); a header line that does not end in CRLF; anything but white space after the closing delimiter; a body that ends before it; a part with two `Content-Disposition` headers, an encoded or repeated parameter, a part charset other than UTF-8, a `Content-Transfer-Encoding`. `sentry-match -features` reports `multipart_strict_boundary` |
| `malformed_json` | not valid JSON, a byte-order mark, anything after the value; a string or a key, anywhere in the body, with an escape that is half a UTF-16 surrogate pair (`\ud800` with no `\udc00`-`\udfff` after it): one parser reads U+FFFD there and another hands the application what is not text. `sentry-match -features` reports `json_lone_surrogate` |
| `duplicate_json_key` | an object gives a key twice, anywhere in the body: parsers disagree on which wins |
| `json_too_deep`, `json_too_wide` | more than 32 levels; a path that reaches more than 64 values |
| `malformed_form` | a `;`, an invalid percent-escape, a NUL in a name, more than 256 fields, a charset other than UTF-8 |
| `unexpected_content_type` | the body is in an encoding the clause has no group for; it is labelled as something none of the groups reads and is not JSON; the request has several `Content-Type` headers, or one that cannot be parsed and names none of the three |
| `encoding_unsupported`, `body_incomplete`, `inspection_resources_exhausted` | as for every body clause |

**Bodies longer than the inspection limit.** What decides them depends on
what the clause is made of.

- A clause of `multipart` conditions, with or without `json` and `form`
  groups and with no literal or pattern, is decided on a multipart body of
  any length. The gateway decides what it can on the inspected prefix and
  goes on deciding as it forwards the rest
  ([gateway capture](gateway-capture.md#deciding-a-longer-upload-as-it-arrives)):
  a part that a condition is on is held, up to `max_inspect_bytes`, until it
  is judged, and the end of the body is held until all of it is. A request it
  denies this way had begun to reach the upstream and never completes there;
  the part that decided it is not forwarded. The clause's result in the
  record says `streamed`. So `max_inspect_bytes` bounds a named part, and a
  file of any size beside it changes nothing. A named part longer than the
  bound is `over_budget`, unless a `longer_than` condition on it decides.
- A literal or a pattern is searched for in the inspected prefix only, and a
  `json` or `form` body is read whole or not at all. On these a body longer
  than the limit with no match in its prefix is `over_budget`: with
  `on_indeterminate: deny` every such body is denied, with `pass` a client
  that pads the body is never inspected. A clause on a route that takes
  large bodies of these kinds should be installed knowing which it does.

`max_inspect_bytes` is not a bound on a field: use `longer_than`.

An impact preview evaluates each recorded body on its inspected prefix only.
It therefore counts a long multipart body as undecided where the gateway
would go on and decide it, and for a clause of multipart conditions on a
route with large recorded uploads it overstates what a deny matches.

### Matcher versions

A compiled clause names the matcher that decides it. A clause with
conditions on fields is compiled for `drost.sentry.body-matcher.v2`; one of
literals and a pattern alone stays `drost.sentry.body-matcher.v1`, whose
semantics v2 includes. A request's record names the matcher its body clauses were decided
with: the second only when one of them has conditions on fields. A gateway
refuses a policy set that names a matcher it does not implement, so a gateway from before field conditions does not
enforce what would be left of such a clause. `GET /v1/capabilities` gives the
platform's matcher under `actions[].body.matcher`, and `sentry-match
-features` lists `body_stream` when the offline matcher decides long
multipart bodies as a gateway of that version does.

### Verification

Sentry's own probes cover these clauses. For each group the match probe
carries a body the group matches (for an allowlist, a value that does not
conform; for `longer_than`, a value one byte longer, where the bound is at
most 4096) and the control probe one it does not. A clause Sentry cannot
build a probe for stays `pending`, never `verified`.

Two actions on one route may deny the same request, as when either of two
fields gives an attack away. Each is verified for its own policy, whichever
of them the gateway reaches first
([gateway-policies.md](gateway-policies.md), `Sentry-Probe-Denied-By`).

### Many findings on one control

`citations.external_findings` on an action, and `external_findings` on a
detection rule, name every finding a control answers, each with its proof
digest. `external_finding_id` remains, as the first of them.
