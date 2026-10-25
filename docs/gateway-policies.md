# Gateway policy enforcement and verification

Implemented in `internal/gateway/executor` (gateway side), `internal/policy`
(shared matcher), `internal/action` (desired sets, dispatch, acknowledgment),
`internal/verify` and `internal/probe` (independent probes).

## Boundary

The gateway's executor holds only an executor credential bound to one
target. It never receives defender or admin credentials and never opens the
platform catalog. It long-polls `GET /v1/executor/policy-set?after=&wait=`,
validates every policy (format, target, compiled predicate, expiry) and
installs the whole set atomically in a local table; invalid policies are
rejected (reported, not installed). It then reports what it installed with
`POST /v1/executor/acks`.

## Enforcement in the request path

For every request, before anything is forwarded, the capture middleware asks
the local table for a decision. No platform, model, store or network call
happens on this path.

1. Active exemptions that match mark their deny policy as exempted (enforce)
   or record `would_exempt` (simulate). Exemptions use `no_match` for
   indeterminate input.
2. Requests inside the target's protected scope (routes/methods distributed
   with the set) are never denied by agent policies.
3. Active deny policies that match (indeterminate input counts as a match)
   either deny (enforce) or record `would_deny` (simulate).

A denial is a Sentry-originated `403` with `Sentry-Origin: sentry` and
`Sentry-Decision: deny; policy=<id>; revision=<n>`. The upstream is never
contacted (`upstream.attempted: false` in the evidence); a `100 Continue` is
never sent, so a waiting client never transmits its body; otherwise up to 64
KiB of body is drained within 2 s for evidence and never forwarded. Every
decision, including simulated ones, is recorded in the captured evidence with
the matching policy revisions.

## Clocks and leases

Each policy carries absolute `not_before` / `expires_at` from the platform
clock plus the set's `server_time`. The gateway computes its local deadline as
the earlier of `expires_at` and `local fetch time + (expires_at - server_time)`,
so clock skew can shorten a control but never extend it. Expiry is checked on
every request on the gateway's own clock, independent of the platform and of
the agent that requested the control (`TestExpiryProceedsWithoutPlatformOrClient`).
The platform's expiry sweep records `expired` in the ledger separately.

## Loss of control-plane connectivity and restarts

| Situation | Behavior |
| --- | --- |
| Platform unreachable | Installed controls stay enforced until their leases end; new controls, revocations and rollbacks take effect when the executor reconnects |
| Gateway restart, platform down | The sealed policy cache (authenticated encryption under the spool key, bound to the target) is reloaded with its pinned local deadlines; nothing is extended (`TestGatewayRestartWithPlatformDownKeepsBoundedEnforcement`) |
| Cache fails authentication | Discarded and reported; no controls are enforced until the platform is reachable again |
| Platform restart | Desired sets, action states and policy revisions are durable; executors reconnect and resync |
| Gateway applied a set but its acknowledgment was lost | The cached set is acknowledged after restart or on the next set change; the action is applied exactly once (`TestApplyBeforeReceiptReconcilesWithoutDuplicates`) |
| No acknowledgment within 30 s | The action becomes `outcome_unknown`; a later acknowledgment moves it to `applied` (`TestLostAcknowledgmentsBecomeOutcomeUnknownThenReconcile`) |

A temporary control never silently becomes permanent: it always has a lease,
and only a new authorized action (renewal) can extend protection.

## Applied versus verified

- `applied` is the executor's acknowledgment that a policy revision is in its
  table.
- `verified` comes only from the verifier: it builds a request that matches the
  action's own predicate (resolving routes and handles server-side) and a
  control request that keeps the route but breaks one clause, signs both with
  the probe key (`Sentry-Probe: v1.<id>.<expected>.<ts>.<hmac>`, bound to
  method, request-URI and target, valid 60 s, single use) and sends them through
  the real gateway listener. The deny is verified only if the matching probe is
  denied by that exact policy revision and the control passes. Probes are
  evaluated against the installed policies but never forwarded upstream, and
  their evidence is excluded from detection and impact previews.
- After revocation (`revoking → reverted`) or expiry, a release verification
  checks that the matching probe is no longer denied. `reverted` is recorded
  only when the executor acknowledges the control's removal revision (the
  first set revision without it, stamped when that revision is built) or a
  later one.

Receipts are fenced by set revision (PF-12 LEAD-02). An executor's
acknowledged revision never moves backward: an acknowledgment older than the
last accepted one is refused with `409 stale_revision` and changes nothing,
and the gateway drops such an obsolete pending receipt and resynchronizes. A
per-policy result counts only if the acknowledged revision's recorded
snapshot contains that exact action and policy revision; duplicate receipts
are idempotent (`TestStaleAckCannotConfirmRevocation`,
`TestAckResultsAreBoundToTheAcknowledgedSnapshot`,
`TestGatewayDropsObsoleteReceiptAndResyncs`).
- Simulate-mode controls report verification `not_applicable`.

Measured in `TestDenyBlocksMatchingTrafficBeforeUpstreamAndIsIndependentlyVerified`
on the development Mac: authorized→applied ≈ 80 ms, authorized→verified
≈ 120 ms (in-process listeners). The same test shows matching requests denied
before the fixture upstream, benign same-route and other-route requests
forwarded, ambiguous encodings of the selected route denied, and identical
outcomes across different claimed client identities. A second real peer
address (`127.0.0.2`) is exercised only where the host permits binding it; on
the macOS development host it does not.

## Rollback and operator recovery

Revocation, `restore-policy-set` and `revoke-controls` change the desired set
revision; the executor's long-poll picks the change up immediately, with no
gateway restart (`TestRevokeRestoreAndOperatorRevokeWithoutGatewayRestart`).

## Exemptions

An exemption removes only its own deny policy's effect for the matching
subset. The exempted request is forwarded normally and the upstream applies
its own handling; nothing downstream is bypassed (`TestExemptionAndProtectedCarveOut`).
