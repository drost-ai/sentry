# E02 edge contract and reference profiles

Status: frozen for E02 implementation on 2026-10-25 (PT) at the start of EC-01.
This document fixes the contracts the E02 tickets implement against. It is not
a statement that every item is already built: the running platform's
`GET /v1/capabilities` and [capabilities](capabilities.md) report what is
implemented. Changes to this contract are recorded in the decision log at the
end, not made silently.

E02 extends the accepted E01 local foundation (main `6463e83`). Its proofs use
owner-controlled local fixtures. Nothing here qualifies an actual cloud load
balancer, CDN, Kubernetes cluster or production deployment.

## 1. Reference profiles

| Profile ID | What it is | Client identity | Proven with | Not implied |
| --- | --- | --- | --- | --- |
| `direct-tls` | Gateway terminates TLS itself (operator-supplied certificate), ALPN `h2` and `http/1.1` | Actual socket peer | Native loopback; Linux Compose with two client containers | Public ingress cutover, ACME, certificate management |
| `proxy-v2` | Restricted TCP listener behind one PROXY protocol v2 sender; TLS terminated by the gateway after the PROXY header | PROXY v2 source address, only from an allow-listed sender | Local PROXY v2 sender fixture (labeled simulation) | Any provider NLB, passthrough source preservation in general |
| `l7-append` | One authenticated upstream L7 proxy that appends the client address to a single `X-Forwarded-For` line | Rightmost `X-Forwarded-For` element, only from an allow-listed *and* origin-authenticated proxy | Local L7 proxy fixture (labeled simulation) | ALB/CDN qualification; original client TLS bytes |
| `static-endpoints` | Gateway forwards to an immutable, versioned endpoint snapshot (one or more addresses) | n/a (backend provenance) | Native fixture backends with forced failures and churn | Kubernetes EndpointSlice discovery, pod processing |
| `retained-ingress` | Gateway forwards to an existing ingress that returns an authenticated attempt receipt | n/a (backend provenance) | Ingress fixture with a receipt key (labeled simulation) | Any real ingress controller |
| `two-gateway` | Two separately identified gateways for one target behind a local edge load-balancer fixture, one control service | Per profile above | Native and Compose fixtures | Control-plane HA, provider LB automation |

Address family: IPv4 end to end. Parsers accept and normalize IPv6 and
IPv4-mapped IPv6 safely, but IPv6 is not advertised (no end-to-end proof).
`h2c` (cleartext HTTP/2) and HTTP/3 are not offered: the listener does not
negotiate them, the gateway never sends `Alt-Svc`, and an upstream `Alt-Svc`
response header is removed by default (recorded as a Sentry modification) so
an upstream cannot advertise a path around the gateway. Profiles may set
`upstream_alt_svc: pass` explicitly; plans show it.

WebSocket over HTTP/2 (RFC 8441 extended CONNECT) is not offered: the gateway
does not advertise `SETTINGS_ENABLE_CONNECT_PROTOCOL`, so clients use an
HTTP/1.1 connection for upgrades, which the gateway relays and records.

## 2. Identities

| Identity | Form | Assigned by | Meaning |
| --- | --- | --- | --- |
| Connection | `connection_id`, 26 base32 chars (128 random bits) | Gateway, at TCP accept, before PROXY or TLS processing | One accepted transport connection |
| Logical stream | `stream_seq` (1, 2, …) within a connection | Gateway, in request arrival order | The n-th request on that connection. For HTTP/2 it is **not** the wire stream ID, which the standard library does not expose; no wire ID is ever invented |
| Request | `request_id` `rq_` + 26 base32 chars | Gateway, after preserving inbound claims | One client request. Sent downstream as `Sentry-Request-Id`, overwriting any client value; a client-supplied value is kept only as an encrypted claim |
| Attempt | `attempt` ordinal (1, 2, …) within a request | Gateway, per upstream attempt | Sent downstream as `Sentry-Attempt`. Every observed attempt is recorded, including retries the HTTP transport makes on its own |
| Transaction | equals `request_id` | — | Links an open-stage record, its stream segments and the final record |
| Segment | (`request_id`, part, `segment_index`, byte `offset`, `length`) | Gateway spool | One immutable, sealed byte range of one part, carried by its own producer record (own evidence ID) |
| Evidence | `ev1_…` from (installation, target, producer, epoch, sequence) | Unchanged from E01 | One committed producer record |
| Executor instance | (`lineage`, `counter`) | Gateway, persisted in its state directory; counter increases at every process start | Fences acknowledgments from replaced processes |
| Gateway membership | `generation` | Platform, on each admin membership change | The set of executors eligible for a target's rollout |

## 3. Evidence planes and records

An active customer Compose gateway can opt in to
`gateway.tls_channel_binding`. For resolved PROXY v2 TLS 1.3 connections
it records an optional `http.connection.tls.channel_binding` in v2 HTTP
evidence. It preserves the random pre-handshake `connection_id` on every
connection. The new value is the base32-encoded first 128 bits of SHA-256
of a dedicated TLS exporter, scoped to installation, target, producer and
listener. TLS resumption yields a fresh value. Neither endpoint retains the
exporter material. The commitment has no credential or authorization role.

The flag defaults off. Observation-only gateway configurations omit it,
and the gateway rejects an attempt to enable it while observing. Plaintext,
TLS 1.2, failed handshakes and unresolved PROXY identities keep their
previous evidence. Connection-only records, logs, HTTP responses, public
projections and the journal do not include the commitment.

The profile requires a signed release listing `tls_channel_binding_v1`.
Enable the feature with a matched platform that advertises
`capture.tls_channel_binding`; an incompatible platform keeps enhanced
records pending on the gateway. Drain enhanced records before a planned
platform downgrade. Producer-record v1 and evidence captured with the flag
off retain their original field sets. For an enhanced record, an authorized
raw reader must request `include_tls_channel_binding: true` and use a
schema that declares the optional field. An enhanced record requested by
an incompatible reader returns `capability_unavailable` and records the
failed read in the audit. Every successful raw read returns the full
verified record, including the commitment when present.

Three planes stay distinct; none is presented as another.

- **Semantic HTTP** (`http_transaction`, `stream_segment`): the request and
  response as the HTTP implementation parsed them: method, target URI, header
  names/values (canonicalized names, original value bytes), trailers, body
  bytes, upgrade bytes. Header order, casing and HTTP/2 framing are not
  reproduced. Semantic evidence is never called wire-exact.
- **Transport/connection** (`connection` kind, new): connection metadata the
  listener observed: accept time, transport peer, listener, PROXY header
  outcome, TLS handshake outcome (version, cipher, ALPN, SNI, client
  certificate presence/verification, or a failure class), encrypted bytes
  read/written, HTTP requests served, close reason. No payload bytes. E02
  records connections that produced no HTTP transaction (failed or refused
  handshakes, rejected PROXY headers, sender not allowed, pre-parser
  rejections); successful connections are described by their transactions.
- **Decrypted protocol stream** (pre-parser bytes): **not shipped**. The EC-02
  feasibility prototype records where such bytes can be observed; the
  capability stays `unavailable` (see the EC-02 report).

### 3.1 Producer record versions

- `drost.sentry.producer-record.v1`: E01 records. Still accepted, so records
  sealed by an E01 gateway and still in its spool deliver after an upgrade.
  Validated against the frozen v1 schema; their meaning is unchanged (direct
  peer identity, single record per transaction, at most four blobs).
- `drost.sentry.producer-record.v2`: every record an E02 gateway writes. Adds
  the connection/identity provenance below, `request_id`/`stream_seq`, every
  upstream attempt, the stage of the transaction (`final`, `open`,
  `abandoned`), segment manifests, the `stream_segment` and `connection`
  kinds, and body-inspection outcomes. All additions are optional fields in
  the unified Go type, so a v1 record re-marshals byte-for-byte and its
  identity digest is unchanged.

### 3.2 Connection and client-identity provenance (v2)

`connection` keeps the E01 fields (the actual socket peer, never replaced) and
adds `listener` (`id`, `kind`: `direct`, `proxy_v2`, `l7_trusted`) and, for a
PROXY listener, `proxy` (command, family, asserted source/destination
address and port, TLV count and types, outcome).

`client_identity` gains:

| Field | Meaning |
| --- | --- |
| `resolution` | `resolved` or `unresolved` |
| `method` | `direct` (socket peer), `proxy_protocol_v2`, `trusted_l7_header`, or `none` when unresolved |
| `trust_rule`, `trust_revision` | The configured rule and its revision that produced the result. E01 records keep `direct-edge-v1` |
| `ip`, `port` | The qualified client network address (empty when unresolved). It is a network source, not a person or actor |
| `assertion` | Which assertion was used (`proxy_v2_source`, `xff_rightmost`) |
| `reason` | Why identity is unresolved: `sender_not_allowed`, `proxy_header_invalid`, `proxy_local_command`, `proxy_unsupported_family`, `origin_not_authenticated`, `assertion_missing`, `assertion_invalid`, `assertion_contract_violation` |

Original forwarding claims (`Forwarded`, every `X-Forwarded-*` value, other
client-IP headers) stay in the encrypted raw record. The trusted proxy's
origin-authentication header is a Sentry credential, not application data:
its value is removed before forwarding and before recording, and the record
notes `origin_auth: verified|missing|invalid` (decision ED-07).

Resolution rules (all deterministic, applied by the gateway per request):

1. `direct` listener: identity is the socket peer; forwarding headers are
   untrusted claims (E01 behavior).
2. `proxy_v2` listener: a peer outside `allowed_senders` is refused before any
   byte is parsed and recorded as a connection record. From an allowed sender
   the PROXY v2 header is read within `proxy_header_timeout` and at most
   `max_proxy_header_bytes`; a missing, truncated, oversized, malformed,
   unsupported-family (`AF_UNIX`, `UNSPEC`, datagram) or `LOCAL` header
   yields an unresolved identity (or a refused connection, for malformed
   framing) and never consumes application payload as identity.
3. `l7_trusted` listener: admission and attribution are separate questions
   (EC-14 EL-02). **Admission:** only a request from a peer in
   `trusted_proxies` whose origin-authentication header verifies is admitted.
   Any other request (an untrusted peer, recorded with its direct identity;
   a trusted address with a missing, invalid or repeated token, recorded as
   unresolved `origin_not_authenticated`) is answered by Sentry with 403
   `origin_not_admitted`, recorded with disposition `origin_rejected` and
   `sentry_reason` `origin_untrusted_peer`, `origin_auth_missing` or
   `origin_auth_invalid`, and never forwarded. Verification probes, which are
   authenticated by the probe key and never forwarded, need no admission.
   There is no implicit direct fallback; a mixed direct/proxy listener would
   be a separate profile with its own coverage promise. **Attribution** (of
   an admitted request): exactly one `X-Forwarded-For` field line must be
   present and its rightmost element must be an IP literal (`a.b.c.d`,
   `a.b.c.d:port`, `[v6]:port`, bare v6; IPv4-mapped IPv6 normalizes to
   IPv4). Anything else is forwarded with an unresolved identity and its
   reason. Elements to the left are claims. The proxy address is never used
   as the client.

Source keys used for grouping (`observation.source.key`, features,
incidents): `peer:<ip>` for direct identity (unchanged from E01),
`client:<ip>` for identity resolved through a trusted proxy, and for
unresolved identity `unresolved:<connection_id>` (a PROXY v2 or direct
connection carries one client) or, on a trusted L7 listener,
`unresolved:<connection_id>/<stream_seq>` (the proxy pools many clients onto
one connection, so only the request is attributable). Unresolved clients are
never merged into one alleged source (ED-06, revised in EC-04).

### 3.3 Request, attempt and backend provenance (v2)

`request_id`, `stream_seq` and `claimed_request_ids` (client-supplied
`Sentry-Request-Id`/`X-Request-Id` values, encrypted raw only) are recorded.
`upstream` keeps the E01 summary and adds `attempts[]`, one per observed
attempt:

| Field | Meaning |
| --- | --- |
| `attempt` | Ordinal |
| `endpoint_id`, `snapshot_revision` | Selected endpoint from the immutable snapshot (`static-endpoints`) |
| `address` | Dial address |
| `connection` | `dialed`, `reused`, `dial_failed` |
| `request_written` | Whether request bytes were written |
| `response` | `received` (status) or `none` |
| `error` | Bounded error class |
| `retry_reason` | Why another attempt followed (`dial_failed`, `transport_retry`) |
| `endpoint_assertions` | Snapshot metadata attached to the endpoint (for example an asserted pod UID). An assertion, never an observation of processing |
| `ingress_receipt` | For `retained-ingress`: `verified`, `invalid`, `replayed`, `missing`, plus the receipt's asserted backend when verified |

Retry semantics: the gateway retries only when no request byte was written
(dial failure) and moves to the next endpoint of the snapshot, at most
`max_attempts`. Non-idempotent requests are never replayed after bytes were
written. Retries the standard HTTP transport performs internally on a reused
connection are observed through connection tracing and recorded as separate
attempts.

Distinct facts stay distinct: route intent (the snapshot said this endpoint
serves the route), a TCP dial, a response from an address, an asserted
ingress receipt, and the application or process having done anything. Only
the first four are recorded; the last is never inferred.

### 3.4 Live (open) transaction evidence

A transaction that is still open `live_after` (default 250 ms) after it began,
or whose part exceeds `segment_bytes` (default 64 KiB), is published
incrementally:

1. An `http_transaction` record with `stage: open` carrying the request head,
   identity and the counters so far (no blobs).
2. `stream_segment` records, each with one blob: an immutable range of one
   part (`request_body`, `response_body`, `upgrade_client_to_server`,
   `upgrade_server_to_client`). The first segment is `segment_bytes`
   (64 KiB); each following one doubles up to `max_segment_bytes` (1 MiB);
   a segment is also cut after `segment_interval` (500 ms) with bytes
   pending (ED-14).
3. A final `http_transaction` record with `stage: final` (or `abandoned` after
   a gateway restart) carrying the complete accounting and a manifest of every
   segment of every part, the part's whole-content SHA-256 and termination.
   Exactly one terminal record exists per transaction: it commits together
   with the removal of the gateway's live checkpoint, and restart
   reconciliation never abandons a transaction whose terminal record is
   committed (EC-14 EL-04).

Short transactions keep the E01 single-record form (`stage` omitted means
final). Durability points: a segment is `producer_sealed` when its file and
spool transaction are fsynced, `local_durable` when the platform commits it.
Detection and the public cursor consume each committed record immediately.
The archive state stays `local_only`; nothing reports `remote_committed`.

Platform rules: segments of a transaction must be contiguous per part. A
segment beginning beyond the expected offset is accepted and the missing range
is recorded as a gap; a segment overlapping committed bytes with different
content is refused (`range_conflict`); an identical retry is a duplicate. The
final manifest must equal the committed segments and gaps or it is refused.
Findings for a transaction are counted once per rule; later stages revise the
incident instead of opening duplicates.

Grant semantics: `constraints.min_evidence_finality` is `final` (default,
E01 behavior) or `open`. Citing an open-stage record or a segment of an
unfinished transaction needs `open`. Open evidence is semantically partial,
which is a different property from archival assurance.

### 3.5 Counters

Every byte stream keeps E01's `declared`, `received`, `forwarded` and
`retained` counters. Body inspection adds per request `inspected` bytes and
the decision instant. A Sentry denial records the bytes actually received
before the decision and why the remainder was not observed (termination
`early_block_bounded_drain` or `not_received_early_block`). A response the
gateway modified (removed `Alt-Svc`, ingress receipt header) lists the
modification.

## 4. Predicates and action types

### 4.1 Request formats

- `drost.sentry.action-request.v1`: unchanged (frozen schema): metadata
  predicates only.
- `drost.sentry.action-request.v2`: the same action types with predicate
  language `drost.sentry.request-predicate.v2`, which adds two optional
  clauses to the v1 clauses (all clauses AND):
  - `source`: qualified client network sources (`cidrs`, IPv4, prefix /16 to
    /32, at most 8). Matches only a **resolved** identity; an unresolved
    request never matches a source clause (so a known proxy is never blocked
    for a missing assertion) and an exemption source clause never widens
    access on unresolved input. The clause is bound to the target's current
    trust rule and revision; a gateway with a different trust revision
    rejects the policy at install time.
  - `body`: request payload inspection (section 4.2).

Each clause needs its own grant capability in addition to the action type's:
`action.predicate.source` and `action.predicate.body`. E01 grants hold
neither, so no E01 grant gains authority.

Compiled policies use language `drost.sentry.metadata-predicate.v1` when
they carry no new clause (E01 gateways keep working) and
`drost.sentry.request-predicate.v2` otherwise. A gateway that does not know a
policy's language rejects it, the executor reports `rejected`, and the action
fails visibly; nothing installs a partial predicate. A policy whose path is
compared without regard to case (`route.path.ascii_case_insensitive`,
[actions.md](actions.md)) is `drost.sentry.request-predicate.v3`, for the same
reason: a gateway that knew only v2 would compare the path as written.

### 4.2 Body clause and matcher (`payload_bytes.v1`)

- Representation `payload_bytes.v1`: the request body bytes after HTTP
  transfer decoding (chunked framing removed), before any content decoding. A
  request with a `Content-Encoding` other than `identity` is **indeterminate**
  for this representation. No content decoder ships in E02 unless separately
  listed as implemented in capabilities.
- `literals`: up to 8 byte strings (each 4–256 bytes, given as printable text,
  base64, or an opaque `body_fragment` handle from request features), ASCII
  case-sensitive or ASCII case-insensitive. The clause matches if any literal
  occurs in the inspected bytes.
- `pattern`: optionally one RE2 expression (Go `regexp/syntax`, at most 256
  bytes, at most 2,000 compiled instructions, no repetition count above 100,
  and compiled instructions × `max_inspect_bytes` at most 2^24) evaluated
  over the inspected bytes as UTF-8 text; invalid UTF-8 makes the pattern
  indeterminate (a multi-byte character cut by the end of an incomplete
  prefix is not invalid). RE2 has no backreferences or lookaround and runs in
  time linear in both the program and the input, about 5 ns per
  instruction-byte on the development host, so the product bound keeps one
  pattern's worst case near 90 ms there (ED-16). Anything outside these bounds
  is rejected before installation. A pattern that asserts on the following
  byte (`$`, `\z`, `\b`, `\B`) and matches only at the end of an incomplete
  prefix is indeterminate.
- Matching runs over the contiguous inspected prefix, so a literal split
  across network reads or segments matches. The semantics are versioned as
  matcher `drost.sentry.body-matcher.v1` (package `bodymatch`), carried in
  every compiled body clause and inspection record; a gateway rejects a
  matcher version it does not implement. A clause with conditions on named
  fields is compiled for `drost.sentry.body-matcher.v2`
  ([actions](actions.md#matcher-versions)).
- `max_inspect_bytes`: at most the target's limit (default 64 KiB, ceiling
  1 MiB) and the grant's `max_body_inspect_bytes`.
- Outcomes: `match`, `no_match`, `indeterminate` with a reason:
  `over_budget` (body larger than the inspected prefix and no match found in
  it), `body_incomplete` (client aborted or idled before the budget or end),
  `encoding_unsupported`, `invalid_utf8`, `inspection_resources_exhausted`,
  `not_inspected`.
- `on_indeterminate`: `deny` (default; fail closed) or `pass`, which is
  accepted only if the target configuration allows it
  (`body_inspection.allow_indeterminate_pass`) and is shown in the impact
  preview and in every affected record. Exemptions never match on
  indeterminate input.

### 4.3 Inspection modes

- `pre_forward` (the only E02 mode): the gateway reads the body up to
  `max_inspect_bytes` or its end before any request byte goes upstream, under
  a per-request `max_wait_ms` and a gateway-wide inspection memory budget.
  The inspected prefix is held in memory only (never written in plaintext);
  full capture keeps recording every received byte into the encrypted spool
  regardless of inspection limits. On `match` (or indeterminate with `deny`)
  Sentry answers with its own response; nothing reaches upstream. Otherwise
  the buffered prefix and the remainder are forwarded.
- `streaming` / late termination: **unavailable** in E02 as a mode. Since
  E02, one case is decided beyond the inspected prefix, still recorded under
  `pre_forward`: a clause of conditions on the parts of a multipart body
  that the prefix leaves undecided is decided as the gateway forwards the
  body, and its result is marked `streamed`
  ([gateway capture](gateway-capture.md#deciding-a-longer-upload-as-it-arrives)).
  For such a request "nothing reaches upstream" holds for the part that
  decides, not for the parts before it.

Each body request reserves its bound (plus one 32 KiB read) from the
gateway-wide inspection memory before reading; a request that does not fit
is not read and its body clauses are indeterminate
(`inspection_resources_exhausted`). The inspection record names why reading
stopped: `end_of_body`, `limit_reached`, `deadline`, `client_aborted`,
`resources_exhausted` or `not_read`. Impact previews use the same matcher
over recorded body prefixes under a per-preview read (64 MiB) and matching
cost (2^27 instruction-bytes) budget; anything beyond is indeterminate.
Body-clause previews are limited per target and hour
(`body_inspection.max_body_previews_per_hour`) so they are not a guessing
oracle for body contents.

No model is called in the request path; policies are evaluated locally from
the installed set. Observe/simulate modes and pending escalations create no
hidden holds.

### 4.4 Body features

`request-features` (feature_version 2) gains `body`: representation, content
type, received and inspected sizes, completeness, class and traits (as in
E01), `content_encoding`, `form_fields` (name + value handle for
`application/x-www-form-urlencoded` bodies within the inspection bound,
using the form adapter only for features), and `fragments`: opaque
`body_fragment` handles for substrings that triggered trait detectors, so an
agent can build a body predicate without raw access. A body with a content
coding other than identity gets no traits, fragments or form fields. A
fragment is the detector's match extended right to a delimiter (ASCII space
or control, `&`) and, if shorter than 4 bytes, left; at most 64 bytes, 4 per
trait, 16 in all. A form value handle compiles to the field's `name=value`
bytes as sent (ED-17). Handles are target-scoped and resolve only at compile
time inside the platform, only as body literals; their values, compiled
patterns and literals are sealed at rest.

## 5. Executor rollout

- Gateway membership (`drost.sentry.gateway-membership.v1`, admin-managed per
  target): eligible executor principals, each with its probe URL. Every change
  increments the membership `generation`.
- Without membership the E01 single-executor behavior applies (any executor
  acknowledgment counts) and the action says so (`rollout.mode: legacy`).
- With membership, an action carries `rollout`: the membership generation and
  one entry per eligible executor (`pending`, `applied`, `rejected`,
  `unknown`, `removal_pending`, `removed`) with set revision and instance. The
  action reaches `applied` only when every eligible executor acknowledged it;
  until then it stays `dispatched`, and after the acknowledgment timeout it is
  `outcome_unknown` with the per-executor detail. `verified` requires a
  passing probe through every eligible gateway. A control is `reverted` only
  when every eligible executor acknowledged its removal revision.
- `drost.sentry.executor-ack.v2` carries the executor instance and the
  membership generation it polled under. Acknowledgments from an instance
  older than the current one, from a previous membership generation, or for
  an older set revision are refused (`stale_revision`) and change nothing.
  `executor-ack.v1` is accepted only for targets without membership. An
  instance is a random lineage per gateway state directory and a start
  counter persisted before the first acknowledgment; a new lineage (a
  replacement process with fresh state) supersedes the previous one, whose
  acknowledgments are then refused.
  Catalog schema16 keeps exact retired-lineage fences per executor principal,
  rather than forgetting the oldest after eight replacements. Current-lineage
  start counters still move monotonically. A legacy row containing eight retired
  IDs may already have lost history: it permits its current lineage to continue,
  but refuses an unknown lineage with `executor_history_incomplete`. Recovery
  enrolls a new executor principal and updates membership; it does not clear the
  old fence. Exact retired IDs are active fencing state while the old credential
  can acknowledge, not ordinary TTL history. The existing abstract proofs do not
  establish correctness of this credential/enrollment protocol.
- A membership change re-bases active controls; a control applied or verified
  under the previous generation that a new member has not acknowledged
  returns to `dispatched` (ED-18). Its `verification` moves to
  `superseded_verification` (kept as history of the former scope) and is
  empty until the new scope is verified; clients read `state`, not an older
  verification, for the control's current standing. When every member has
  acknowledged, the control is `applied` again and verified anew. Policy sets
  carry `membership_generation`.
- Verification probes go to every member's probe URL; each probe observation
  names its gateway. Every verification records its `scope`, which is what
  the gateways enforced when the probes ran:
  - the policy revision and the desired set revision when probing began
    (recorded only);
  - with membership, the generation and each eligible executor with the
    instance it last acknowledged from, the set revision it last
    acknowledged (`acked_set_revision`) and that revision's `effect`;
  - without membership, the `effect` of the newest set revision any
    executor of the target acknowledged.
- `effect` is the effective-policy digest of a set revision: hex SHA-256 of
  the canonical JSON `{"protected": <protected scope>, "policies":
  [{"policy_id", "revision"}, ...]}` with every enforce-mode policy (deny or
  exemption) in policy ID order, the order gateways evaluate them in. This
  is everything that decides a gateway's answer to a probe: the control's
  own policy, exemptions that carve requests out of a deny, other denies
  (the first enforce-mode match answers), and the protected scope. A
  simulate-mode policy never changes an answer and is not part of it, so a
  set revision that adds, ends or changes only simulate-mode controls (or
  re-issues the same enforced policies) leaves verifications current.
- A verification is current only while its scope is (EC-14 EL-03, EL2-01).
  - A result is fenced in the catalog transaction that records it: if the
    scope changed while the probes ran (generation, eligible executors, an
    executor instance or acknowledged effect, or the policy revision), or a
    non-release result arrives after the control left
    `applied`/`verified`/`verification_failed` (revoked, expired,
    re-dispatched), it becomes `superseded_verification` with a note saying
    what changed, changes no state, and verification of the current scope is
    queued.
  - A stored result is retired when its scope changes: every executor
    acknowledgment and membership change recomputes the target's scope, and
    each verification of an applied, verified or verification-failed control
    that no longer matches moves to `superseded_verification` (note
    `retired after it was recorded: ...`). The control returns to `applied`
    (ED-19) and is verified through the current scope, without anyone
    asking: a restarted or replaced gateway, a new exemption or a changed
    protected scope is verified anew.
  - Release verification follows the same rules while the released policy's
    lease lasts: a reverted control is watched until its original expiry,
    and a release verification whose scope changes is retired and redone.
    After the lease every executor drops the policy on its own clock, so no
    replacement can reinstate it.
  - The catalog records what is due (an applied control without a current
    verification, a watched reverted control without a current release
    verification). The verifier reads it at start and every 30 s, so a
    queue entry lost to a full queue or a platform restart is found again.
  - Clients read `state` and the current `verification`; a
    `superseded_verification` is history of a former scope.
- Emergency restoration (`drost.sentry.emergency-restoration.v1`, admin): the
  platform records the coverage loss around the named failed gateways
  (restoration record and `coverage.changed` event) and returns an activation
  (HMAC-SHA-256 under the pre-staged `emergency_key_file`, bound to target,
  restoration ID, generation, gateways and expiry). Only a path holding that
  key accepts it; one restoration per target is active at a time. Traffic on
  the path is outside Sentry's observation and enforcement.
- Restoration lifecycle (EC-14 EL-05). Each restoration of a target has the
  next `generation`. Three tokens share one format,
  `<prefix><base64url JSON claims>.<base64url HMAC-SHA-256 over prefix and
  claims>` under the activation subkey of the emergency key, with distinct
  prefixes: activation `dsea1.` (`target`, `restoration_id`, `generation`,
  `gateways`, `expires_at`), retirement `dser1.` (`target`,
  `restoration_id`, `generation`, `retired_at`; returned by `end`), and
  closure receipt `dsec1.` (`target`, `restoration_id`, `generation`,
  `cause`: `retired|deactivated|expired`, `closed_at`,
  `connections_closed`; signed by the path executor). The path executor
  accepts an activation only above the highest generation it retired
  (persisted), and closes established emergency connections at every
  closure. `coverage` is `lost` while active, `closure_pending` after the
  operator's end request, and `restored` only after
  `POST .../{id}/closure` verified a receipt for that restoration and
  generation (`closure` then records it). The key check value used for
  preflight is the first 16 hex digits of HMAC-SHA-256(activation subkey,
  `drost.sentry.emergency-key-check.v1`).
- Retry and reissue (EC-14 EL2-02). Tokens are derived from the stored
  record, so the same restoration always yields the same activation and,
  once ended, the same retirement (`retired_at` is the end time). Create
  requires `idempotency_key` (per target): the same key with the same
  request returns the same restoration, and its activation only while it is
  active; with a different request it is `idempotency_conflict`. `end` of an
  ended restoration (including one whose path reported closure first)
  returns its retirement and changes nothing else. `POST
  .../{id}/reissue` (admin, `reason` required) returns the activation while
  the restoration is active or the retirement once it has ended (`conflict`
  for one that expired without being ended). None of these repetitions
  appends a coverage event, assigns a generation or moves an expiry; each is
  audited (`restoration.start_replayed`, `restoration.end_replayed`,
  `restoration.reissue`, besides `restoration.start` and
  `restoration.end`).

## 6. Compatibility and migration

Rules, extending [api.md](api.md#versioning-and-compatibility):

| Document | E02 change | Reader rule |
| --- | --- | --- |
| producer-record | v1 accepted unchanged; E02 gateways write v2 | Platform validates each against its own schema |
| observation, raw-evidence, request-features, incident-revision, action, capabilities, health | Optional response fields and new enum values within v1 | Clients ignore unknown fields; unknown `resolution` is unresolved; unknown `stage` is not final |
| action-request | v2 for source/body clauses; v1 frozen | v1 requests replay with the same idempotency digest |
| gateway-policy / policy-set | New optional compiled fields; language v2 when used | Gateways reject unknown languages |
| executor-ack | v2 with instance and generation | v1 only without membership |
| target-config | v2 adds `client_identity` (trust rule), `body_inspection`; v1 accepted and maps to defaults (direct trust, no body policies) | — |
| grant-spec / grant | New capability values; new optional constraints that only restrict new capabilities (absent = most restrictive) | E01 grants keep exactly their authority |
| gateway policy cache | Sealed cache v2 still read; v3 written | A cache that fails authentication is discarded, never trusted |

Stored E01 state needs no conversion: every new field is optional and every
new bucket starts empty. The catalog upgrade records an `e02-edge` marker
after validating that every stored record decodes under its declared format;
it never falls back to plaintext on an authentication failure. Compatibility
fixtures under `internal/contract/testdata/e01/` (E01-generated producer
records, action requests and policies) are decoded and validated by tests.

## 7. Test envelope (frozen before dependent tickets)

| Item | Value |
| --- | --- |
| Source revision | `claude/e02-edge-platform` from main `6463e83`; each report names its head |
| Toolchain | Go 1.27.4 (pinned), Python 3 standard library client |
| Host | macOS 26 (Darwin 25.6.0) arm64 development host, loopback listeners |
| Linux fixture | Docker 20.10.14 / Compose v2.5.0 Linux VM on the same host; user-defined bridge network with separately addressed client containers |
| Low load | 2 sources × 1 request/s for 60 s |
| Burst | 200 requests at concurrency 16 |
| Streams | 4 concurrent SSE streams for 30 s; one 8 MiB upload at about 256 KiB/s; one upgraded connection for 30 s |
| HTTP/2 | 100 concurrent streams on one connection; resets and slow readers |
| Limits | spool 2 GiB; `segment_bytes` 64 KiB; `segment_interval` 500 ms; `live_after` 250 ms; body `max_inspect_bytes` 64 KiB (ceiling 1 MiB); inspection memory 32 MiB; `max_wait_ms` 5000 |
| Percentiles | p50/p95 only with at least 20 samples, p99 with at least 100; otherwise min/median/max |
| Clocks | Host wall clock plus Go monotonic durations; container clocks are the Docker VM's and are reported separately |

Minimum data each detection needs: header/URI rules need the request head
(available at the open stage); body rules need the first 64 KiB of the
request body (first segment or final record); response-content rules need the
response body prefix; the scanner burst rule needs the final status.

Provisional semantic-evidence permission: acting on open evidence requires
`min_evidence_finality: open` in the grant.

## 8. Decision log (E02)

| ID | Decision | Reason |
| --- | --- | --- |
| ED-01 | Keep the accepted `net/http` gateway and enable HTTP/2 through the standard library (`http.Server.Protocols`); no new runtime dependency | Standard-library HTTP/2 covers the mandatory semantic H2 path; Caddy remains a measured EC-02 prototype outside the shipped module |
| ED-02 | Logical stream sequence, never an invented HTTP/2 wire stream ID | The standard library does not expose wire stream IDs |
| ED-03 | Ship connection/handshake records (metadata only); decrypted protocol-stream capture stays unavailable | Failed handshakes and pre-parser rejections become retrievable evidence without claiming wire capture |
| ED-04 | Producer records v2; v1 still accepted | Records sealed by E01 gateways must still deliver; v1 meaning stays exact |
| ED-05 | Source and body clauses are a v2 predicate language behind separate capabilities | No E01 grant or gateway silently gains or loses meaning |
| ED-06 | Unresolved identities never match source clauses and group per connection | Never block or merge every client behind a proxy for a missing assertion |
| ED-07 | The L7 origin-authentication header value is not recorded | It is a Sentry credential, not application data; its verification outcome is recorded |
| ED-08 | Transaction ID = request ID; segments are separate producer records | Reuses the verified per-record commit path; a segment is immutable from the moment it is sealed |
| ED-09 | Body matching runs over a bounded pre-forward prefix held in memory; indeterminate fails closed unless the target allows pass | Inspection bounds never become silent allows or capture truncation |
| ED-10 | Rollout completeness requires every eligible executor; membership absent means E01 legacy behavior, labeled | One gateway's acknowledgment never reads as global enforcement |
| ED-11 | Upstream `Alt-Svc` is removed by default and the change recorded | HTTP/3 is unavailable; an upstream must not advertise a path around the gateway |
| ED-12 (EC-04) | Unresolved requests on a trusted L7 listener group per request, not per connection | The L7 proxy fixture (like any pooling proxy) reused one upstream connection for different clients; per-connection grouping merged them |
| ED-13 (EC-04) | A source clause evaluated against evidence resolved under another trust rule or revision is indeterminate and counts as matched in impact | The platform cannot tell how an earlier rule's identities resolve now; unknown is not zero |
| ED-14 (EC-07) | Segments double from 64 KiB to 1 MiB, and live state commits in each segment's own spool transaction | Fixed 64 KiB segments with a separate state write ran a 64 MiB upload at about 1.2 MB/s; doubling keeps first evidence small and large streams at tens of records |
| ED-15 (EC-07) | Live publication is on by default only for gateway-config v2 | v1 configurations keep E01's one-record-per-transaction behavior exactly |
| ED-16 (EC-08) | Body patterns are bounded by compiled instructions × `max_inspect_bytes` ≤ 2^24, besides the 2,000-instruction cap | A 2,000-instruction pattern over 1 MiB took 11 s on the development host; the product bound keeps the worst accepted case near 50–90 ms |
| ED-17 (EC-08) | A form value handle compiles to the field's `name=value` bytes as sent, not the decoded value | Body clauses match payload bytes; a decoded value would not occur in them |
| ED-18 (EC-11) | Under gateway membership an applied, verified or verification-failed control returns to `dispatched` when the membership gains an executor that has not acknowledged it | `applied`/`verified` always mean every eligible executor of the current generation; the transition is used only for membership changes |
| ED-19 (EC-14 EL2-01) | A verified or verification-failed control returns to `applied` when the scope its verification observed (executor instances, the effective policy each executor acknowledged, membership) is no longer current; the verification is kept as `superseded_verification` and the current scope is verified | `verified` must describe the gateways serving now, not the process or policy set that was probed; the set revision alone is not the dependency, because simulate-mode and bookkeeping revisions change no answer |
