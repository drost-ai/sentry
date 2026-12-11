# Capture gateway

`sentry-gateway` forwards HTTP to one configured upstream and records each
transaction as encrypted semantic evidence. Implemented in
`internal/gateway` (assembly), `internal/gateway/capture` (middleware),
`internal/gateway/spool` (encrypted outbox) and `internal/gateway/producer`
(uploader). The platform side is `internal/ingest`.

## Protocol capability matrix (E01 local direct-edge profile)

| Capability | Status | Evidence |
| --- | --- | --- |
| HTTP/1.1 request/response, headers, trailers, binary bodies | implemented | `TestRealTrafficProducesVerifiedEncryptedEvidence`, `TestStreamingResponseAndTrailers` |
| Non-UTF-8 (obs-text) bytes in header and trailer values and the request target | implemented; stored exactly. JSON evidence carries a U+FFFD text projection plus the exact bytes in `opaque_values` (`field`, `name`, `index`, `base64`); Go clients get the exact bytes back in the text fields | `TestOpaqueHeaderBytesRemainExact`, `TestOpaqueBytesRoundTripExactly` |
| Streaming (chunked, flushed) responses | implemented; forwarded incrementally, published when the transaction ends | `TestStreamingResponseAndTrailers` |
| Large uploads/downloads with bounded memory | implemented | `TestLargeTransfersStreamWithBoundedMemory` |
| Prefix-consumed request bodies (upstream answers early) | implemented; remainder drained for evidence, never forwarded | `TestPrefixConsumedBodyIsDrainedAndAccounted` |
| Client abort, stalled body, drain limits | implemented; incomplete with explicit termination | `TestClientAbortIsRecordedIncomplete`, `TestStalledBodyIsBoundedByIdleTimeout`, `TestDrainTimeLimitIsExplicit`, `TestGoClientStoppingUploadIsRecordedAsAbort` |
| Kept-alive connections after a drained or denied body | implemented; the connection stays usable | `TestDrainedDenyKeepsTheConnectionUsable`, `TestCanceledArrivalIsServedAndClosesTheConnection` |
| HTTP/1.1 Upgrade (101) relay | implemented; both directions recorded; tested with a synthetic echo protocol | `TestUpgradedConnectionIsRelayedAndCaptured` |
| Local TLS with an operator certificate | implemented; locally observed TLS recorded | `TestLocalTLSListenerRecordsObservedTLSAndOffersOnlyHTTP1` |
| Upstream failure | implemented; Sentry-originated 502 | `TestUpstreamFailureIsSentryOriginated` |
| HTTP/2 | **not offered** (`TLSNextProto` empty; h2 is never negotiated) | same TLS test |
| HTTP/3 / QUIC | **unavailable** | — |
| PROXY protocol, trusted forwarded headers | **unavailable**; `trusted_proxies` is rejected at configuration | `TestGatewayConfigRejectsUnsupportedProfiles` |
| Pre-parser failures, failed TLS handshakes | **unavailable**; no record is produced | — |
| Incrementally sealed live segments for open transactions | **unavailable**; records publish when the transaction ends | — |

## Identity and claims

The resolved client is always the socket peer (`client_identity.method:
direct`, trust rule `direct-edge-v1`). Headers that assert an earlier hop
(`Forwarded`, `X-Forwarded-*`, `X-Real-IP`, `CF-Connecting-IP`,
`True-Client-IP`, …) are recorded verbatim under `forwarded_claims` in the
sealed record and never change the resolution. The projected observation only
says whether claims were present and how many headers carried them. Toward
the upstream, inbound forwarding headers are removed and replaced with what the
gateway observed (`X-Forwarded-For: <peer>`), so a spoofed value never reaches
the application as if Sentry vouched for it.

## Body accounting

Every body carries `declared_length`, `received_bytes` (read from the sender),
`forwarded_bytes` (handed to the next hop), `retained_bytes` (sealed in
evidence), the plaintext SHA-256 and a termination:

| Termination | Meaning | Complete |
| --- | --- | --- |
| `eof`, `no_body` | Sender finished normally | yes |
| `upstream_prefix_then_drained` | Upstream answered after a prefix; the gateway read the rest for evidence without forwarding it | yes |
| `early_block_bounded_drain` | Sentry denied the request; the body was read within the deny drain budget and not forwarded | yes if EOF was reached |
| `not_received_early_block` | Sentry denied before the client sent its body (for example it waited for `100 Continue`, which is never sent) | no |
| `client_aborted`, `client_idle_timeout` | Sender closed or stopped sending (idle limit, default 30 s) | no |
| `drain_time_limit`, `drain_byte_limit` | Remainder not received within the drain budget (default 10 s, no byte cap) | no |
| `upstream_error`, `client_write_error` | Response stream broke on either side | no |
| `capture_write_failed` | Spool write failed mid-transaction | no |

There is no capture size cap: a full body is retained however large. Drain
and idle limits bound how long a hostile client can hold a connection; when
they trigger, the record is incomplete and says why. Already-forwarded bytes
are never claimed undone.

Three `net/http` behaviors are handled explicitly. The gateway enables HTTP/1
full duplex so it may keep receiving a body after a response has started. It
leaves an expired read deadline when a body ends incomplete so the server's
post-handler discard cannot wait on a stalled client. Once a body has ended it
sets no read deadline at all: `net/http` then reads the connection in the
background, and any failure there (a deadline included) cancels the
connection's context while the connection stays open, so every later request
on it would start canceled (seen in E03 SC-14 as Sentry 502s on one kept-alive
connection; `TestDrainedDenyKeepsTheConnectionUsable`,
`TestBodyTapLeavesNoDeadlineAfterTheBodyEnds`). Should a request still arrive
on a canceled HTTP/1 connection, it is served without that cancellation and
the connection is closed after it (`Connection: close`, recorded as the
response modification `connection_close_after_canceled_arrival`;
`TestCanceledArrivalIsServedAndClosesTheConnection`). The upstream transport
buffers up to 4 KiB of request body before writing, so a trickling client is
forwarded in bursts; the idle limit bounds the case where it stalls entirely.

For ordinary captured 200 responses with a known positive length at most
16 KiB, and a bounded non-streaming request, successful message completion
follows the local spool seal. The gateway can flush the body while copying
it. HTTP/1.1 uses chunked framing on this path, so the client sees
Transfer-Encoding in place of the upstream Content-Length and the final
zero chunk follows the seal. HTTP/2 keeps the declared length and delays
END_STREAM. Capture retains the upstream declaration and actual byte write
counts. Accepted writes do not establish client acknowledgement. A body that
falls short of the declaration still ends as an incomplete message.
HTTP/1.0, HEAD, upgrades, range requests, trailers, and streamed or large
bodies retain their existing response paths. A transaction that has
already begun live publication when its response headers are selected
keeps its original framing and completion behavior. If live publication
starts after the gateway has committed guarded framing, open and segment
publication continue normally and the ending follows the final seal.

## Capture failure policy

`capture_failure_policy` is required configuration:

- `availability_preferred`: when the spool is full or failing, traffic is
  forwarded uncaptured and counted into a `capture_gap` record
  (`forwarded_requests`). A late seal failure on the bounded response path
  can still finish the response, with the incomplete capture or producer gap
  recorded. `TestCaptureFailureAvailabilityPreferredForwardsAndRecordsGap`,
  `TestSpoolCapacityLimitIsAGapNotSilentLoss`.
- `evidence_required`: new requests are rejected with a Sentry-originated 503
  before reaching the upstream and counted as `rejected_requests`.
  If the bounded response already started when its seal fails, the gateway
  aborts its framing instead of sending a successful ending.
  `TestCaptureFailureEvidenceRequiredRejectsBeforeUpstream`.

Neither policy disables enforcement: installed deny policies still apply to
uncaptured requests. Transactions that were in flight when a gateway process
stopped, and sealed files whose spool transaction never committed, are
reported on the next start as an `abandoned_in_flight` gap
(`TestAbandonedAndOrphanedCapturesBecomeGaps`).

## Spool and producer

Captured bytes are sealed with the gateway's own spool key while the request
is in flight. When the transaction ends, a sealer goroutine fsyncs the part
files, moves them to `sealed/` and assigns the next sequence of the spool's
epoch in a group-committed bbolt transaction (`producer_sealed`). The
producer registers the epoch, uploads each part (decrypting the spool stream
and re-sealing on the platform under the platform key), commits the record
and deletes it from the spool only after a local-durable receipt. Retries are
idempotent; a lost receipt yields `duplicate: true`, not a second
observation (`TestProducerOutageAndLostReceiptDoNotDuplicate`). Records the
platform permanently refuses stay in the spool marked rejected and are
counted, not silently dropped.

Transit between gateway and platform is plain HTTP on loopback in the native
profile unless the platform listener is configured with TLS.

## Measured resources (development Mac, all components in one test process)

- 256 MiB upload and 256 MiB download through the gateway: ~0.3 s each,
  peak heap growth 3.1 MiB.
- First chunk of a flushed stream reaches the client in ~1 ms while the
  6-chunk stream takes ~600 ms (incremental forwarding).

These are developer observations, not performance claims.

## What the gateway cannot do

It holds a producer token, an executor token and the probe key. It cannot read
evidence through the API, create actions, administer the platform or open the
platform catalog; `internal/architecture` fails the build if its binary links
those packages.

## Listeners and client identity (E02)

An E02 gateway configuration (`drost.sentry.gateway-config.v2`) lists typed
listeners instead of one `listen` address. Every record an E02 gateway writes
is `drost.sentry.producer-record.v2`; the contract is in
[e02-edge-contract.md](e02-edge-contract.md#32-connection-and-client-identity-provenance-v2).

| Listener `kind` | Accepts | Client identity |
| --- | --- | --- |
| `direct` | Any peer (loopback unless `allow_non_loopback_listen`) | The socket peer |
| `proxy_v2` | Only peers in `allowed_senders`; each connection must start with a PROXY protocol v2 header (at most `max_proxy_header_bytes`, default 512, within `proxy_header_timeout_ms`, default 3000) | The asserted TCP source; `LOCAL`, `UNSPEC` and `UNIX` headers are unresolved |
| `l7_trusted` | Any peer connects, but only requests from `trusted_proxies` that carry the proxy's origin token (`Sentry-Origin-Auth`, compared by SHA-256 digest) are admitted; every other request is a Sentry 403 `origin_not_admitted` (disposition `origin_rejected`), recorded and never forwarded | Of an admitted request: the rightmost element of exactly one `X-Forwarded-For` line; missing, multiple, obfuscated or invalid elements are forwarded unresolved |

The gateway performs the TLS handshake (when a listener has `tls`) before
`net/http` sees the connection, and hands the resulting `*tls.Conn` to the
HTTP server, so HTTP/2 negotiation and TLS state behave exactly as with
`net/http` alone. The actual socket peer is recorded before any PROXY or
header processing and is never replaced.

A peer that is not a trusted proxy, or a trusted address without the origin
token, never resolves a client from forwarding headers (those headers stay
encrypted claims) and is not admitted: on an `l7_trusted` listener the
direct origin path is closed, so front-door authentication or access
controls at the proxy cannot be bypassed by connecting to the gateway. The
refusal records `sentry_reason` `origin_untrusted_peer`,
`origin_auth_missing` or `origin_auth_invalid` (EC-14 EL-02). An
authenticated proxy that does not supply a valid assertion is admitted with
an **unresolved** identity and its reason; the proxy's own address is never
used as the client. Unresolved requests group per connection
(`unresolved:<connection_id>`), never as one source.

The origin token is a Sentry credential: the gateway removes the header
before policy evaluation, recording and forwarding, and records only
`origin_auth: verified|missing|invalid`. The token file must be owner-only
and at least 32 characters.

### Connection records

Connections that produce no HTTP transaction are recorded as `connection`
records (metadata only, no payload bytes): refused PROXY senders, invalid or
oversized PROXY headers, failed TLS handshakes (with an error class such as
`not_tls`, `client_offered_unsupported_versions`, `handshake_timeout`),
connections that sent nothing after setup (`no_request`) and connections
whose bytes never became a request (`no_request_parsed`: parser rejection,
incomplete request or header timeout). At most 50 per second (burst 200) are
sealed; the rest are counted in a `connection_records_suppressed` capture
gap.

The fixtures that exercise these listeners (`internal/fixture/edge.go`: a
PROXY v2 sender and an authenticated L7 proxy) are local simulations. They
qualify no cloud load balancer, CDN or ingress.

### Upgrades

Upgrade the platform before its gateways. An E02 gateway checks that the
platform accepts `producer-record.v2` before delivering; against an older
platform its records wait in the spool instead of being rejected. Records an
E01 gateway sealed (v1) and that are still pending deliver after the gateway
upgrade with their v1 format and meaning.

## TLS and HTTP/2 (E02)

On a gateway-config v2 listener with `tls`, the gateway offers HTTP/2 and
HTTP/1.1 through ALPN (`http2: false` offers HTTP/1.1 only) and serves both
with the Go standard library. Each HTTP/2 stream is its own transaction with
its own body, trailers and policy decision; `stream_seq` numbers requests on
a connection in arrival order and is not the HTTP/2 wire stream ID. HTTP/2
frames, HPACK state and header order are not recorded.

| Behavior | Gateway |
| --- | --- |
| Certificates | `cert_file`/`key_file` (key owner-only), re-read when the files change (checked every `reload_check_ms`); a replacement that fails to load or has expired is refused and logged, and the previous certificate keeps serving |
| Client certificates | `client_auth: none` (default), `request` (verified when presented) or `require`, against `client_ca_file`; the leaf's SHA-256 fingerprint and verification result are recorded, never the certificate |
| Versions | TLS 1.2 and 1.3 (`min_version: "1.3"` for 1.3 only) |
| Upstream TLS | `https` upstreams are verified: `upstream_tls.ca_file` replaces the system roots, `server_name` sets the checked name and SNI, `client_cert_file`/`client_key_file` present a client certificate. There is no option to skip verification; a failure is a Sentry 502 with the error recorded |
| Host, scheme, SNI | `Host` is forwarded unchanged, `X-Forwarded-Proto` states the scheme the gateway terminated, the client SNI is recorded; the gateway does not require SNI to equal `Host` |
| Request trailers | Forwarded with their values (the outgoing request shares the incoming trailer map) |
| HTTP/3 | Not offered. The gateway never sends `Alt-Svc`; an upstream `Alt-Svc` is removed (`upstream_alt_svc: strip`, the default; `pass` keeps it) and the removal is recorded |
| h2c | Never served. An `Upgrade: h2c` offer is removed before forwarding (recorded as `removed_h2c_upgrade`); prior-knowledge cleartext HTTP/2 is not spoken |
| CONNECT | Refused with a Sentry 405 (`protocol_refused`), never forwarded; extended CONNECT (WebSocket over HTTP/2) is not advertised, so WebSocket clients use HTTP/1.1 upgrades, which the gateway relays and records |
| `Sentry-Probe` | Reserved for verification probes, over HTTP/1.1 and HTTP/2 alike. A request carrying it under any spelling is either an authenticated probe (answered by Sentry, never forwarded) or a Sentry 403 `probe_rejected` (disposition `probe_rejected`, `sentry_reason` `probe_rejected_malformed`, `_authentication_failed`, `_expired`, `_replayed` or `_not_configured`), never forwarded, also when capture is unavailable. A rejected probe is client traffic: its record is kept and feeds detection |
| Half-close | A client that half-closes after a complete request cancels the request in `net/http`; the record shows the client-side termination |

## Request IDs, upstream attempts and backends (E02)

Every request gets a Sentry request ID (`rq_…`) after the client's own
`Sentry-Request-Id`, `X-Request-Id`, `X-Correlation-Id` and `Request-Id`
values are kept as encrypted claims. The gateway overwrites
`Sentry-Request-Id` and `Sentry-Attempt` toward the upstream and returns
`Sentry-Request-Id` to the client (an upstream cannot set it). A client value
never attaches evidence to anything.

Each record lists every observed upstream attempt (`upstream.attempts`):
endpoint and snapshot revision, dial address, `dialed`/`reused`/
`dial_failed`, the actual remote address, whether request bytes were written,
the response status or error class, and why another attempt followed.

- With `endpoints_file` (a `drost.sentry.endpoint-snapshot.v1` document),
  requests rotate across ready endpoints. Only an attempt that failed to
  dial, with no request byte written, moves to the next endpoint (up to
  `max_attempts`); a request whose bytes were written is never replayed.
- The standard transport retries an idempotent request on a fresh
  connection when a reused one fails; connection tracing records both.
- The snapshot is re-read when the file changes; its revision must increase,
  otherwise the replacement is refused and the previous snapshot stays.
  Records keep the revision and asserted metadata (for example `pod_uid`)
  they used, so address reuse in a later revision never rewrites history;
  a snapshot older than its `max_age_seconds` marks attempts
  `snapshot_stale`.
- A dial, a response from an address, an endpoint assertion and an ingress
  receipt are separate facts. None of them proves an application or process
  handled the request, and a Service address alone is never a pod.

With `ingress_receipts`, a retained ingress returns
`Sentry-Ingress-Receipt: v1;id=…;backend=…;pod_uid=…;ts=…;mac=…`, an
HMAC-SHA-256 under a shared secret over target, request ID, attempt, receipt
ID, backend, pod UID and timestamp. The gateway records `verified` (with the
asserted backend), `invalid` (forged, other target, other request or
attempt, stale), `replayed` (a receipt ID seen before), `missing` or
`not_expected`, and removes the header from the client response
(`removed_ingress_receipt`). The ingress fixture in `internal/fixture/edge.go`
is a simulation; no ingress controller is qualified.


## Pre-forward body inspection (E02)

When an installed body policy (enforce or simulate) is reached for a request,
because its method, route, header, query and source clauses do not already
rule the request out, the gateway reads the request body **before forwarding
anything**:

- It holds at most the largest `max_inspect_bytes` among those policies, in
  memory only, never written in plaintext. Every byte it reads is captured
  into the encrypted spool as usual, and full capture continues past the
  inspection bound.
- Reading stops at the end of the body, at the bound (`limit_reached`), when
  the client stalls past `limits.inspect_wait_ms` (default 5000, at most
  60000; `deadline`) or when the client aborts (`client_aborted`). A request
  with `Expect: 100-continue` receives `100 Continue` when the gateway starts
  reading.
- All inspections together hold at most `limits.inspect_memory_bytes`
  (default 32 MiB; at least 1 MiB + 32 KiB). A request whose reservation
  does not fit is not read (`resources_exhausted`): its body clauses are
  indeterminate, so it is denied unless the policy passes indeterminate
  input. It is never forwarded uninspected as if it had not matched. While
  this lasts a fail-closed body policy denies legitimate requests to its
  route as well, so it is not silent: the gateway logs `body inspections are
  refused` (at most once in ten seconds, with the count, the bytes held and
  the limit), and each request denied this way is recorded with the reason
  `inspection_resources_exhausted`. A reservation is the inspection bound
  plus 32 KiB, or the declared length of a body shorter than the bound, and
  is held until the request has been answered: size
  `limits.inspect_memory_bytes` for the number of inspected requests that
  may be in flight at once.
- The policies then decide on the inspected prefix with the matcher
  `drost.sentry.body-matcher.v1`. A denial is Sentry's response; nothing
  reached the upstream, and the remaining body is drained within the deny
  drain limits for evidence. Otherwise the held bytes and the rest of the body
  are forwarded in order.
- The record's `decision.body_inspection` states the mode, representation,
  matcher, inspected bytes, the bound, whether the body ended within it, why
  reading stopped, the wait, and each body policy's outcome (`match`,
  `no_match`, `indeterminate` with its reason) and what it led to (`denied`,
  `would_deny`, `passed`, `indeterminate_denied`, `indeterminate_passed`,
  `exempted`, `would_exempt`, `not_exempted`). The request body counters
  (received, forwarded, retained) are recorded as for every request.
- When capture is unavailable the gateway still inspects and enforces body
  policies; nothing is recorded but the capture gap.
- Policies are evaluated locally from the installed set; no model or agent
  is consulted in the request path. Content decoding is not implemented.
- A body clause may hold named fields of the body to conditions instead of
  searching its bytes: parts of a `multipart/form-data` body, fields of a
  JSON body, fields of a form-encoded body
  ([actions](actions.md#field-conditions-and-structured-body-clauses)). The
  body is parsed within the same inspected prefix and the same memory; what
  frameworks would read differently is indeterminate, with its reason in the
  record (`malformed_multipart`, `malformed_json`, `duplicate_json_key`,
  `json_too_deep`, `json_too_wide`, `malformed_form`), and so is a body in an
  encoding the clause has no group for (`unexpected_content_type`).

### Deciding a longer upload as it arrives

A body longer than the inspected prefix leaves most clauses undecided
(`over_budget`). A clause that is made of conditions on the parts of a
multipart body, and searches no bytes, need not be: where the prefix leaves
such a clause undecided, and nothing else about the request is, the gateway
forwards the request and goes on reading the body ahead of what it forwards.

- Every byte passes the clause before it may be forwarded. The content of a
  part that a condition is on is held, up to the clause's
  `max_inspect_bytes`, until the part has ended and is judged. Other parts
  (the file) are forwarded as they arrive. The closing delimiter is held
  until the whole body is decided.
- When an enforced deny matches, or cannot decide and fails closed, nothing
  more is forwarded. The upstream's request ends short of its declared
  length, or without its last chunk, and the client is answered with the
  policy's denial, as for a request denied before forwarding. The part that
  decided was never sent. What preceded it was: an upstream that acts on a
  multipart body before it has all of it may have acted on those parts, and
  a deny that must stop the request before any byte reaches the upstream is
  one whose conditions are met within the inspected prefix.
- If the upstream had begun to answer before the body was denied, its answer
  is not passed off as the answer to a completed request: the client's
  response is aborted.
- A simulated deny and a detection rule are decided the same way and hold
  nothing back.
- The record's `decision.body_inspection.results[]` marks each such result
  `streamed`. A clause the request ended before deciding (the client left;
  another policy denied) is `not_decided`. The request body's counters show
  how much was forwarded.
- In `hit_only` mode a request with such a clause pending is not yet a hit.
  If nothing matches by the end it leaves no record. If something does, the
  record is written without the request body, which was not kept.
- Memory is the inspection reservation, held as before until the request is
  answered: one held part, the lookahead for a delimiter and one read.

The body is read strictly while this is done
([actions](actions.md#what-is-indeterminate)): a boundary that is not an
unmistakable delimiter leaves the clause undecided wherever in the body it
is.

## Route shapes (`hit_only`)

A `hit_only` gateway records nothing of a request no policy or detector
matched. So that a client can still learn what the target's routes look
like, it keeps in memory the shape of its most recent such requests and
reports a summary of the latest 2,048 to the platform every two seconds while
traffic arrives (`GET /v1/targets/{target}/route-shapes`):

- for each method and canonical path: how many requests the window held, how
  many were answered 2xx, 4xx and 5xx, the names of the query parameters, the
  content types, and when the route was last seen;
- for each query parameter and each field of a multipart, JSON or form body
  (`field_shapes`, at most 64 a route): how many values were seen, the
  shortest and longest in bytes, how many were of each kind (empty,
  alphanumeric, an identifier, path-like, UUID-like, numeric, with a space,
  with a quote or metacharacter, not UTF-8), and how the requests that
  carried it were answered (`answered_2xx`, `answered_4xx`, `answered_5xx`).

No value, substring or digest of a value is kept or sent.

**Shapes are what the gateway saw, not what the application's users send.**
An attack no control matched is in them like any other request. Two things
help tell the two apart:

- The answered counts. A field of which 400 values were seen, 380 of them
  identifiers, and whose 2xx answers number 380, reads differently from the
  same field without them.
- `shape_exclude_sources` in the gateway configuration: up to 64 IPv4
  addresses or prefixes (none broader than a source clause may be) whose
  requests are served as any other and left out of the shapes. Name the
  addresses of authorised testers here. It applies where the gateway knows
  the client's address: a direct listener, or an `l7_trusted` one.

The platform keeps shapes in memory only. A report is a window, and a gateway
that has just restarted reports a nearly empty one, so for each route the
platform keeps the fullest window reported (the one that held most requests)
until a fuller one arrives or the route has not been seen for 24 hours; at
most 128 routes a target, those seen longest ago left out first. A count is
therefore the content of one recent window, never a running total. A platform
restart forgets all shapes until the gateway reports again.

Measured on the development Mac (all components in one test process): the
worst patterns the cost bound admits took 42–53 ms over 64 KiB and 52 ms
over 1 MiB of adversarial input; eight literals (four ASCII
case-insensitive) scanned 1 MiB in about 2.5 ms (`BenchmarkLiterals`).
