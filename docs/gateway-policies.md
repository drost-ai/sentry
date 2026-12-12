# Gateway policy enforcement and verification

Implemented in `internal/gateway/executor` (gateway side), `internal/policy`
(shared matcher), `internal/action` (desired sets, dispatch, acknowledgment),
`internal/verify` and `internal/probe` (independent probes).

## Boundary

The gateway's executor holds only an executor credential bound to one
target. It never receives defender or admin credentials and never opens the
platform catalog. It long-polls
`GET /v1/executor/policy-set?after=&incarnation=&wait=`, validates every
policy (format, target, compiled predicate, expiry) and installs the whole
set atomically in a local table; invalid policies are rejected (reported,
not installed). It then reports what it installed with
`POST /v1/executor/acks`.

Set revisions are comparable only within one recovery history. A restored
platform (E03) names its history in every set (`restore_incarnation`, the
restore ID). The executor sends the installed set's incarnation with each
poll, the platform answers at once when it differs, and the executor
installs a set of another incarnation whatever its revision: restoring one
backup twice reuses revision numbers for different sets. Acknowledgments
are bound to the history the same way. An E03 executor acknowledges a set
that carries `restore_incarnation` with executor-ack v2 naming it, with or
without gateway membership. A restored platform accepts only such
acknowledgments, naming its own history. Everything else is refused with
`stale_revision`, whether or not the executor has polled since:
- executor-ack v1, or v2 without the field (`reason`
  `restore_incarnation_required`), for example a receipt delayed from
  before the restore;
- an acknowledgment naming another history (`other_recovery_history`).

A platform never restored accepts v1 and v2 as in E02, and refuses an
acknowledgment naming a restored history.

**Pre-E03 executors after a restore.** They cannot name a history, so a
restored platform never counts their acknowledgments; the refusal says
the executor must be upgraded. Upgrade the gateway to an E03 build. To
limit enforcement of the discarded history meanwhile, when such an
executor's first poll of the restored history claims exactly the current
revision, the platform advances the set by one revision (same controls),
so the executor installs it.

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
- Two policies may deny the same request (two fields that each give an attack
  away are two predicates), and a denial names the first policy that matches:
  policies are tried in the order of their ids. So that the policy reached
  second is not taken for one that does nothing, the gateway's answer to an
  authenticated probe it denies also names every enforced policy that denies
  it, in that order: `Sentry-Probe-Denied-By: <policy_id>@<revision>, ...` (at
  most 32). A client is never sent this header. The verifier judges a probe by
  the policy it asks about: a matching probe is denied by the policy when the
  policy is among those named, at its revision; a probe that should pass does
  when the policy is not among them, though another policy denies it. The
  observation still records the policy that answered, and the verification's
  note says that another policy answered first. A gateway that does not send
  the header is judged by the policy that answered
  (`TestAPolicyIsVerifiedThoughAnotherDeniesTheSameRequests`,
  `TestAProbeIsJudgedByThePolicyItAsksAbout`).
- The probe header is reserved (EC-14 EL-01). A request that carries it but
  fails authentication, freshness, target or replay checks, carries it more
  than once, or reaches a gateway without the probe key is answered by Sentry
  with 403 `probe_rejected` and never forwarded, whatever the installed
  policies decide; its record has disposition `probe_rejected` and a
  `sentry_reason` naming the failure. A verification whose probe a gateway
  rejected fails with a note saying so (probe key, clock or target
  mismatch); the request never becomes application traffic.
- After revocation (`revoking → reverted`) or expiry, a release verification
  checks that the matching probe is no longer denied by the released policy
  (another policy that denies the same request does not make a release fail). `reverted` is recorded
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

For an operator-restored deny, the verifier uses the original compiled
predicate copied into the restored revision. It does not revive the agent
request or matching-literal ownership. Independent verification requires a
matching probe denied by the exact reinstated revision and a genuinely
nonmatching control at each eligible gateway. A restored predicate that
cannot supply both probes stays pending. This includes equality conditions
that retain only digests and exemptions whose original deny context the
verifier cannot reconstruct. A release probe, when supported, uses the same
original matching shape and checks that it passes after removal.

## Exemptions

An exemption removes only its own deny policy's effect for the matching
subset. The exempted request is forwarded normally and the upstream applies
its own handling; nothing downstream is bypassed (`TestExemptionAndProtectedCarveOut`).

## Multi-gateway rollout (E02)

An operator can name the gateways a target's controls must reach:
`PUT /v1/admin/targets/{target}/gateways` with a
`drost.sentry.gateway-membership.v1` document listing each gateway's name,
executor principal (an active executor bound to the target) and probe URL. An
update names the current `generation` and the platform stores the next one;
an update naming an older generation is refused (`stale_revision`). This is a
local correctness fixture for separately identified gateways against the one
control service, not high availability for the control service.

- Without membership the E01 behavior applies: any executor's
  acknowledgment counts, and actions carry `rollout.mode: legacy`. A
  verification's scope is then the effective policy of the newest set
  revision acknowledged on the target; a newly enforced control, exemption
  or protected-scope change retires the other controls' verifications and
  they are verified again (EL2-01).
- With membership every action carries `rollout`: the generation and, per
  eligible executor, `pending`, `applied`, `rejected`, `unknown`,
  `removal_pending` or `removed`, with the set revision, executor instance
  and time of its last acknowledgment. A control is `applied` only when every
  eligible executor installed it; until then it is `dispatched`, and after the
  acknowledgment timeout `outcome_unknown` with the executors still waiting
  marked `unknown`. A rejection by any member fails the control, and the next
  set revision removes it from every gateway that installed it. `verified`
  requires passing probes through every member's probe URL (each probe
  records its gateway), and a verification counts only for the rollout it
  observed. Its `scope` names the membership generation, each eligible
  executor with its instance and the effective policy (`effect`: the
  protected scope and every enforce-mode policy) of the set revision it last
  acknowledged, and the policy revision. A result whose scope changed while
  its probes ran is kept as `superseded_verification` and promotes nothing
  (EC-14 EL-03). A stored result whose scope changes later (a restarted or
  replaced gateway, a new exemption or other enforced control, a protected
  scope change, a membership change) is retired the same way, the control
  returns to `applied` and the current scope is verified without anyone
  asking (EL2-01). Release verification follows the same rules until the
  released policy's original expiry. A revoked control is `reverted` only
  when every member acknowledged a set revision without it.
- Policy sets carry the membership generation, and gateways acknowledge
  with `drost.sentry.executor-ack.v2`, naming the executor instance (a
  random lineage per state directory and a start counter persisted before the
  first acknowledgment) and the generation. The platform refuses an
  acknowledgment from an older instance of the same lineage, from a lineage a
  newer one replaced, naming another generation (`stale_revision`), in v1
  form, or from an executor outside the membership (`conflict`). A refused
  acknowledgment changes nothing.
- Changing the membership re-bases every active control: entries of
  executors still eligible keep their state, new members start `pending`, and
  removed members drop out. A control applied or verified under the previous
  membership that a new member has not acknowledged returns to `dispatched`
  (ED-18); one that the change completes becomes `applied` and is verified
  again through every member.
- Operator recovery (`stop-new-actions`, `revoke-controls`,
  `restore-policy-set`) works across members without restarting any gateway.
  The control service stays a single point: membership does not make it
  highly available.

## Canary, rollback and emergency restoration (E02)

The two-gateway fixture (`internal/gateway/edge_recovery_test.go`) shows the
operator procedures against a local edge load balancer fixture
(`internal/fixture/edgelb.go`, a simulation of an operator-controlled layer-4
balancer, not a provider integration) and an origin that accepts only TLS
clients with a certificate from its CA. The gateways reach it with their
verified upstream mTLS client certificate; a direct client cannot, so there is
no normal path around the gateways.

**Configuration canary and rollback.**

1. Drain the candidate gateway (balancer weight 0).
2. Restart it with the candidate configuration.
3. Wait until it has acknowledged the current policy set as its new instance
   (`rollout` shows its instance with the next start counter).
4. Give it a small weight.
5. Check it directly: a benign request and a policy-enforcement check.

When the check fails (the fixture's candidate has wrong upstream TLS trust,
so benign requests get Sentry's 502), restore the declared prior path first,
which is weight 0 for the candidate. Then restart it with the prior
configuration, re-check it and restore its weight. The failed canary
requests remain evidence (records from that gateway with `tls_failed`
upstream attempts), and the policy state is unchanged. A different gateway
binary goes through the same procedure; the fixture exercises configuration
revisions only.

**Emergency restoration.** When no gateway can serve, the balancer answers
503 and nothing reaches the origin. An operator restores traffic only
through the platform. Every step is a `drostctl` command (or the admin API
route it calls) and needs no agent or model; tokens are written to new
owner-only files, never printed.

*Responsibilities.* The platform owns the emergency key
(`recovery.emergency_key` in the profile; `drostctl local apply` creates
`secrets/platform/emergency.key` and never overwrites it). Placing a copy at
the path executor (the operator's balancer or other pre-staged path) is the
operator's step, outside drostctl. The path executor must, for the documented
token formats ([e02-edge-contract.md](e02-edge-contract.md#5-executor-rollout)):
verify activations with the key, for its target, before their expiry and
only above the highest restoration generation it has retired; persist that
generation durably before answering; close the path and every established
emergency connection on a retirement, on its own deactivation and at expiry;
and sign a closure receipt for each closure. `internal/fixture/edgelb.go` is
the reference implementation (a local layer-4 simulation, not a provider
integration).

1. **Preflight.** `drostctl local restoration -profile P -op preflight`
   prints the key file and its check value (`key_check`, an HMAC of a fixed
   label, not the key). The path executor computes the same value over its
   copy; do not rely on the path until they match.
2. **Start.** `drostctl local restoration -profile P -op start -gateways
   gw-1,gw-2 -reason "..." -duration 600 -out activation` (60 s to 4 h;
   refused while another restoration is active; idempotent by the key the
   command sends, see below). The platform stores the
   restoration with the target's next `generation` (`coverage: lost`),
   appends a `coverage.changed` event and writes the activation (bound to
   target, restoration, generation, gateways and expiry) to `activation`.
3. **Open the path.** Give the activation to the path executor. It refuses a
   forged, expired, other-target or retired-generation activation. While the
   restoration is active it sends connections that no gateway accepts to the
   origin over the emergency path's own TLS client certificate. Traffic on
   that path is not observed or enforced by Sentry: that is the recorded
   coverage loss.
4. **End.** When the gateways are back: `-op end -id er_... -reason "..."
   -out retirement`. This is the operator's request: coverage becomes
   `closure_pending`, not restored, and the platform writes a retirement for
   the restoration's generation (ending it again writes the same
   retirement).
5. **Close the path.** Give the retirement to the path executor. It retires
   that generation and every older one (an activation of one can never
   reopen the path, also after the executor restarts), closes the path and
   its established emergency connections, and returns a closure receipt
   (cause `retired`, the number of connections it closed). A path closed
   locally (`deactivated`) or at expiry (`expired`) produces a receipt too.
6. **Confirm.** `-op confirm -id er_... -receipt receipt`. Only a receipt
   signed with the emergency key for this restoration and generation sets
   `coverage: restored` and records `closure` (cause, closed and confirmed
   times, connections closed); a receipt for a restoration not yet ended
   also records the end. Without a receipt the record stays `lost` (not
   ended) or `closure_pending`: an expired activation closes the path at the
   executor by its own clock, but the platform does not claim coverage
   until the receipt arrives. `-op list` shows the history.

Interrupted commands (EC-14 EL2-02). `start`, `end` and `reissue` reserve
their output before calling the platform: the token file must not exist, and
an owner-only `FILE.pending` next to it records the operation (for `start`,
the idempotency key it sends). If the destination cannot take that file,
nothing is sent. The token is written to a new owner-only file in the same
directory, synced and linked into place, so `FILE` appears complete or not
at all and never replaces a file. If the response is lost, the platform
fails, or the token cannot be written after the platform committed, the
pending file stays and the command says so: run the same command again. It
repeats the operation under the same identity, and the platform answers as
for the first call without changing anything: `start` returns the same
restoration and the same activation (only while it is active), and `end`
returns the same retirement, with no second `coverage.changed` event, no new
generation and no later expiry. A refusal (an API error below 500) removes
the pending file: nothing was recorded. A token lost after the command
succeeded is written again by `-op reissue -id er_... -reason "..." -out
FILE`: the activation while the restoration is active, its retirement once
it has ended (audited as `restoration.reissue`; an expired restoration that
was never ended must be ended first). Every start, end, repetition and
reissue is audited (`restoration.start`, `restoration.start_replayed`,
`restoration.end`, `restoration.end_replayed`). Confirming the same receipt
again returns the same record. The fault drill
(`TestInterruptedRestorationCommandsComplete`) loses the platform's answer
to `start` and to `end`, makes the retirement's directory read-only after
the platform committed, refuses an unusable destination before the call,
and completes the closure with the recovered retirement.

Lease for established connections: an emergency connection lives only under
its activation; the path executor closes it at retirement, local
deactivation or expiry, whichever comes first, so no connection continues
around the gateways after the path closes
(`TestEndedRestorationRetiresItsActivation`,
`TestEmergencyPathExpiryClosesConnections`). The full procedure runs with
drostctl against a real installation in `TestEdgeProfilesWithRealProcesses`
(two-gateway profile), with the reference path executor.

Limits: drostctl does not deploy or manage the path executor, and the native
profiles' plaintext fixture origin is reachable on host loopback, so they
are not a closed-bypass restoration deployment. The closed normal bypass
(an origin that accepts only the gateways' and the emergency path's TLS
client certificates) is exercised in `internal/gateway/edge_recovery_test.go`.

Measured in the fixture (one process on the development Mac): the traffic
path was restored about 10 ms after the failed canary check, the candidate
gateway served its prior configuration after about 160 ms, and the emergency
path served about 1 ms after activation. These timings say nothing about
production load balancers.
