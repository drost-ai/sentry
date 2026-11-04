# Bounded settlement receipts — design under verification

Status: runtime implemented and component-qualified on bbolt and PostgreSQL,
including three-writer race, backup/restore and real predecessor refusal. This addresses the permanently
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

- Protocol is explicit. The latest request format is persisted; an absent
  format means legacy v1.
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

This extends the existing `ReplayHistory` verification. It is not a general
Go refinement. The completeness verifier and real authentication, persistence,
abort/retry, crash/restart and restore paths have their separate implementation
tests and finite observed-trace checks; their scope is recorded below.

The initial integrated formal suite passed 49 cases and 428 obligations across six models,
including this protocol model. The initial development failure (an incompletely
specified Boolean assignment) is retained separately. It was not counted as a
successful negative control. Runtime support and finite observed-trace correspondence are recorded below.

## Runtime candidate

Catalog schema 8 prevents older writers from dropping the latest receipt's
format. Existing catalogs upgrade without rebuilding their evidence or legacy
key history. Producer state advertises `settlement_formats`; gateway and sensor
workers select v2 only for newly prepared requests. An already-durable v1 or v2
pending request keeps its exact format, body and key across process restarts
and capability changes. Explicit missing-membership refusals may refine an
unaccepted request; its v2 key always names the resulting terminal prefix.

`settlement_receipt_unavailable` is a conflict without a receipt. Only v2
workers treat it as permission to discard the pending *settlement request* and
fetch fresh producer state on their next step. It does not acknowledge or
remove any raw evidence from the spool. Unknown network outcomes retain the
exact pending request. The separate schema-3 incomplete-history refusal is
unchanged, including for v2.

Legacy clients may still create permanent v1 key rows; none are pruned. An
optional strict profile is not implemented. Audit entries and source-declared
absent intervals have separate lifecycles, so bounded v2 retry rows do not imply
a bound on the whole catalog. The observed 18-step traces match the model on bbolt and PostgreSQL with three
writers; a deliberately changed observation is rejected. That is finite trace
correspondence, not a general Go proof.

Component qualification includes ordinary, PostgreSQL and race suites;
unchanged legacy key regressions; API authorization and exact retry after a
lost response for both protocols; persisted pending requests; canonical-key,
fingerprint and permanent-row negative controls on both catalogs; a real
schema-7 predecessor refusal; and backup/restore on both catalogs. The first
full-suite run caught a migration-planner allowlist omission, corrected before
the affected normal/PostgreSQL/race suites passed. The decoder fuzzer completed
60 seconds and 1,953,367 executions. These results do not qualify sustained
capacity; that remains a separate workload gate.
