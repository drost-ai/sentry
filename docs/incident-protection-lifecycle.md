# Incident evidence protection: lifecycle and capacity envelope

Status: design in progress. Section "Implemented" lists what the code does
today; everything else is proposed and not qualified.

## Problem

An incident protects each evidence record it cites (owner kind `incident`,
derived data only) so the citation outlives ordinary retention. Under group
retention that protection draws on a finite budget
(`max_protected_records`, `max_protected_bytes`). Nothing ever released an
incident's claims, so the budget was consumed once per cited record for the
life of the installation.

Aged run `e10-aged-reserve-0588e65-a` filled a 2,048-record, 128 MiB budget
about 95 minutes after start: 1,863 incidents, one citation each, all live
under today's contract. The detector then failed every commit.

## Implemented

- **A full budget never stops detection** (commit `88fae7f`). When a new
  citation's claim is refused, the detector still records and escalates the
  incident. The incident lists the citation under `unprotected_evidence` and
  every revision states `some_cited_evidence_not_protected_protection_budget_was_full`.
  That evidence follows ordinary retention. Explicit owners (holds,
  preservation, actions, assessments) are still refused at capacity, never
  silently left unprotected. Detector health reports budget use and turns
  degraded with reason `protected_evidence_capacity`.

This is the saturation behaviour, not the normal state. A healthy
installation, and a qualifying reference run, must show no refusals.

## Proposed lifecycle

Protection follows the incident's own life. Two events end it, and both
release only the incident's claim on each cited record. A record with another
owner (a hold, a preservation job, an active action or assessment, a verified
preserved copy, another incident) stays protected, and its budget is returned
only when its last owner releases it. That accounting already exists in
`Tx.ReleaseGroupEvidence`.

1. **Horizon.** A configurable period after the incident's most recent newly
   protected citation (`incident_protection_seconds`; default 30 days). An
   incident cites at most 64 records, so one incident holds at most 64
   claims for at most one horizon after its last citation.
2. **Operator close.** An explicit public operation with a reason, audited,
   idempotent. It releases the claims immediately and ends the incident: later
   activity from the same source opens a new incident.

What does not change:

- Incident revisions are immutable. Nothing already published is rewritten.
- Citations stay in the incident. Once released, the cited record follows
  ordinary retention; a reader that follows the citation later sees the
  record's true state (present, raw-expired or expired). Every revision
  published after a release states that protection of earlier citations has
  ended.
- Derived-only incident protection, routine raw retention, raw holds and
  preserved copies stay distinct. Releasing an incident claim never touches
  another owner.
- Expired evidence is never resurrected. An incident that continues after a
  horizon release protects only its new citations.

Mechanics:

- A due index keyed by due time and incident ID, written in the transaction
  that protects a citation and rewritten when a later citation extends it.
- A bounded sweep under the detector's lease releases due incidents in small
  transactions. Its work is proportional to incidents released.
- A released record that has already been copied out of its group is handed
  back to ordinary retention in the same transaction, as hold and preservation
  release do today.
- Incidents written before this change get due entries from a one-time,
  bounded backfill keyed on their last observation. Until it completes they
  keep their protection.
- All state is in the catalog: restart and restore resume from the due index.
  Release is idempotent.

## Capacity envelope

The supported envelope is stated as **concurrently protected records**, with
both limits configured:

```
protected records  >=  (new unique protected records per second, all owners)
                       x (horizon in seconds)  x  (1 + headroom)
```

- With the product's ceiling of 100,000 protected records, a 30-day horizon
  supports about 3,333 new unique protected records a day before other
  owners and headroom.
- The reference workload creates about 0.33 new incident citations a second.
  A 30-day horizon at that rate is outside the envelope. A reference profile
  must declare its own horizon and limits, for example 24 hours and about
  36,000 records, and a run under it qualifies that profile only.
- A two-hour run that starts near empty does not demonstrate steady state at
  the declared working set. Turnover, restart, restore and overlapping owners
  are tested in controlled time; copy and retirement cost at the declared
  working set needs its own scale test.

### Open: the byte bound

A protected record reserves its current row sizes plus 64 KiB when it is
admitted, and its copy out of a retiring group is refused if it exceeds the
reservation. The custody row can gain a revision on every requeue, overdue or
recovery transition and has no proven maximum length. Until it has one,
`records x reservation` is not a proven worst-case storage bound, and a copy
that outgrows its reservation would hold its group. Candidate resolutions: a
bounded hot custody row with the complete authenticated history kept beside
it, or reserving incrementally as history grows. History is not truncated and
an admitted guarantee is not revoked.

## Tests required before enablement

- Repeated turnover of the budget with no leak, in controlled time.
- Release of one owner leaves every other owner's protection and the budget
  share intact; the last release returns it exactly once.
- Close racing a new citation; duplicate close; close after horizon release.
- Restart and restore in the middle of a sweep.
- A continued incident after release protects new citations only.
- Deliberate exhaustion (the implemented behaviour above) as its own test.
- Readers of an incident whose citations have expired.
