# Bounded settlement receipts — design under verification

Status: model checked and31safety obligations proved; runtime proposed, not
implemented or advertised. This addresses the permanently
growing `settlement_keys` table; it does not fix the larger completed-outcome
backlog measured in the sustained run. Existing v1 behavior stays unchanged.

## Contract

A producer may opt into `drost.sentry.producer-settlement.v2`. Its key is the
canonical string `ss2_` followed by `settled_through` as exactly 16 lowercase
hex digits. The request retains epoch, restore incarnation and the ordered
absent intervals, including reasons and details. The server still fingerprints
the entire request and verifies every newly settled sequence against its own
committed records. Authorization, epoch binding and restore checks are unchanged.

Only the most recent accepted v2 request and its exact result need be retained
in the epoch row. A retry of that request returns its original receipt; changing
its body under the same key conflicts. Every other v2 request must advance the
current replay floor. An unknown request at or below that floor gets an explicit
history-unavailable response, with no receipt and no claim that the request was
previously accepted. The source may reconcile against fresh producer state; it
must not invent the old request's outcome counts or discard evidence.

This prevents key reuse without a permanent per-request table. Once a key has
been accepted, its canonical requested prefix is closed in that recovery
history. It cannot name a higher prefix, and an unknown closed prefix cannot be
accepted again. Restore creates a different history and rejects old requests.
A later legacy v1 settlement may retire the latest v2 receipt; it cannot reopen
its prefix. Key identities are scoped by protocol, source, epoch and recovery
history. Old v1 keys remain immutable under their existing contract.

## Compatibility and implementation obligations

- Do not infer protocol version from a key's spelling. Persist the latest
  request's format explicitly; absent format means legacy v1.
- A v2 success writes no permanent per-request key row. The bounded latest
  receipt remains available through the epoch state. Legacy v1 rows are kept.
- An optional strict profile may refuse new v1 settlements while continuing
  exact retries of existing v1 bindings. This prevents new legacy history from
  growing without deleting its existing bindings. Default compatibility remains.
- Gateway and sensor workers negotiate the capability for new requests.
  Already-persisted pending requests keep their exact body and key. Explicit
  history-unavailable replies require fresh-state reconciliation, not a made-up
  acknowledgment. Raw pending/rejected evidence is never deleted by settlement.
- Older writers can drop an unknown format field when rewriting epoch state.
  The implementation therefore needs a minimum-writer schema barrier, backup
  and migration support, and real predecessor-refusal tests.
- Keep experimental schema-3 epochs with incomplete key history fenced; do not
  accidentally mark their legacy history complete when adding v2 support.

## Verification scope

`formal/catalog/BoundedSettlement.tla` models one authorized source, a verified
advancing prefix, latest-receipt retirement by later bounded or legacy progress,
snapshot rollback with a new history, and full request fingerprints. It checks
that accepted keys cannot change meaning within a history, foreign sources do
not advance state, and returned receipts refer to accepted requests. Broken
canonical-key, closed-prefix, history and source guards must produce witnesses.

This is a proposed extension to the existing `ReplayHistory` verification, not
an implemented format or a general Go refinement. The existing completeness
verifier and real authentication, persistence, abort/retry, crash/restart and
restore paths still require implementation tests and observed-trace checks.

The integrated formal suite passes49cases and428obligations across six models,
including this proposal. The initial development failure (an incompletely
specified Boolean assignment) is retained separately. It was not counted as a
successful negative control. Runtime support and conformance are still open.
