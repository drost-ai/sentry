# Shield Mode and Drost Loop Integration

Drost Sentry supports two runtime operating postures on the same gateway and platform binaries:

1. **Shield / Hit-Only Mode (`capture_mode: "hit_only"`):** the default low-friction posture for [Drost Loop](https://github.com/drost-ai/loop). Gateways evaluate virtual patches (`gateway.request_deny`) and dynamic finding-linked detection rules in memory at wire speed—including bounded pre-forward request-body inspection (`payload_bytes.v1`)—and write **zero** routine benign traffic records to local spool or database storage. Only matched enforcement actions, built-in detector hits, custom detection hits, and synthetic verification probes are recorded and escalated.
2. **Full Capture Mode (`capture_mode: "full"`, optional):** records and encrypts complete HTTP exchanges and segments into bounded local or PostgreSQL/archive custody for forensic investigation, replay, and historical traffic-window sizing ([gateway capture](gateway-capture.md), [custody operations](custody-operations.md)).

## How Drost Loop Pairs with Drost Sentry

[Drost Loop](https://github.com/drost-ai/loop) turns verified exploit proofs into route- and parameter-specific detections and bypass-hardened virtual patches executed by Drost Sentry:

1. **Sanitized In-Memory Route Shapes (`GET /v1/targets/{target}/route-shapes`):**
   - In `hit_only` mode, gateways maintain a bounded in-memory rolling summary of observed HTTP methods, canonical paths, status-class counts, query-parameter names, and for each query parameter and body field its lengths, its kinds of character and how the requests that carried it were answered. No parameter value, header, cookie or body is retained ([gateway capture](gateway-capture.md#route-shapes-hit_only)).
   - Synthesis agents query this endpoint ([API reference](api-reference.md)) to see what the target's routes and fields look like without full traffic recording. The shapes are the traffic the gateway saw, attacks included: name the addresses of authorised testers in the gateway's `shape_exclude_sources` so that a red team's requests are not taken for the users'.
2. **Dynamic Custom Detection Rules (`POST /v1/detection-rules`, `GET /v1/detection-rules`, `POST /v1/detection-rules/{id}/revoke`):**
   - Authorized defender/synthesizer principals register finding-linked `RequestPredicate` detection rules (`external_finding_id`, `rule_name`, `severity`, `detection_class`).
   - Compiled detection predicates are distributed to gateways alongside active `PolicySet` revisions ([gateway policies](gateway-policies.md)). When a request matches a custom detection rule in `hit_only` mode, the gateway captures that exchange and the platform raises or updates an incident carrying signal `custom.<rule_name>`.
3. **Offline Canonicalizer and Predicate Verifier (`cmd/sentry-match`):**
   - `sentry-match` links Sentry's exact `http-canon.v1` canonicalizer, `internal/action` compiler, RE2 complexity budget checks, and body matcher into a standalone zero-network CLI tool.
   - Drost Loop bundles `sentry-match` inside its isolated `network_mode: none` workbench container so candidate predicates are verified against dozens of evasion variants and benign controls before `POST /v1/actions/preview` or `POST /v1/actions` is ever called:

```bash
sentry-match \
  -target my-app \
  -predicate candidate-predicate.json \
  -requests test-suite.jsonl
```

   - Each line of the requests file is one sample request: `method`, `path`, `raw_query` (or a `query` map, which is form-encoded), `headers`, `content_type`, and the body as text (`body`) or as exact bytes (`body_base64`, which wins when both are given). Give a binary upload as `body_base64`: a JSON string cannot hold its bytes, and a `body.pattern` that matches the text rendering is indeterminate (`invalid_utf8`) over the real upload. A sample with an unknown field is refused.
   - Each result gives the matcher's `outcome` (`match`, `no_match`, `indeterminate`), what the gateway does with it (`matched`), and `reasons` when a clause could not be decided (`path:...`, `query:...`, `body:invalid_utf8`, `body:over_budget`). `body_passed` marks a request that an indeterminate body let through under `on_indeterminate: pass`. A sample whose body is longer than the clause's inspection limit is decided as a gateway decides it: on the first `max_inspect_bytes`, and for a clause of multipart conditions alone on the rest of the body as well (`body_streamed`).
   - The report carries `conditions` (the clause count a grant's `max_predicate_conditions` bounds) and `features`. `sentry-match -features` prints the features alone (`body_base64`, `body_form`, `body_json`, `body_multipart`, `body_stream`, `conditions`, `field_length`, `field_negation`, `indeterminate_reason`, `query_map_encoding`), so a caller can refuse an older build that would ignore a clause it relies on.

4. **Mechanical Rollout Gates (`Preview` -> `Simulate` -> `Enforce`):**
   - Even after `sentry-match` passes offline, Sentry Platform enforces standing-grant authority, protected-route carve-outs, `POST /v1/actions/preview`, bounded lease durations, and instant revocation ([actions](actions.md), [identity and grants](identity-and-grants.md)).

## Configuring `hit_only` Shield Mode

Set `capture_mode` to `"hit_only"` in your gateway configuration while keeping `body_inspection` enabled on the target configuration so body-carrying virtual patches and custom detections are evaluated pre-forward in memory:

```json
{
  "capture_mode": "hit_only"
}
```

### What `hit_only` means for impact previews

A `hit_only` gateway records a request only when a policy or a detector matched it. Those records are not a sample of the target's traffic, so `POST /v1/actions/preview` leaves them out of its baseline and reports the baseline as `insufficient`. Every enforce deny on such a target has unknown impact ([actions](actions.md)), and needs both:

- `on_insufficient_baseline: allow` in the grant, and
- room in the target's `limits.max_unknown_impact_controls`, which bounds how many such controls are in force at once. Set it to at least the number of virtual patches you expect to keep installed.

What still stands between a deny and legitimate traffic in this mode is the target's protected scope, the operator's labelled `benign` samples, and whatever the client checked before asking. Label samples of legitimate requests for the routes you expect to be patched, at the sizes users really send: a body clause that searches bytes, or reads a JSON or form body, and fails closed denies every body longer than the inspection limit ([actions](actions.md#field-conditions-and-structured-body-clauses)).

See [local deployment](local-deployment.md), [edge deployment](edge-deployment.md), and [customer installation](customer-installation.md) for deployment topologies and [emergency restoration](e04-edge-and-restoration.md) for out-of-band bypass controls.
