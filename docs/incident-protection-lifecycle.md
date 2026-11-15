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

1. **Horizon (implemented).** Each claim ends one configured period after
   its own citation (`incident_protection_seconds`). The horizon is a maximum
   claim age, not an inactivity timeout: a later citation of the same incident
   never extends an earlier claim, so `rate x horizon` sizes the budget. An
   incident cites at most 64 records and a source idle for 30 minutes opens a
   new incident.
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

Mechanics (implemented for the horizon):

- Each citation records when its claim began. A due index holds one entry
  per incident, keyed by its earliest live claim's end.
- A sweep under the detector's lease ends at most 64 claims in one
  transaction and records progress per incident, so the next call resumes.
  Its work is proportional to claims released.
- The release transaction updates the incident's current state and appends an
  incident event (`protection: released`). A reader of the current incident
  sees `protection_of_earlier_cited_evidence_ended_ordinary_retention_applies`
  from that commit on, with no later detector activity needed. Published
  revisions keep the guarantee they stated when published.
- A released record that was already copied out of its group is handed back
  to ordinary retention in the same transaction, as hold and preservation
  release do.
- All state is in the catalog: restart resumes from the due index. Release
  is idempotent.

Configuration and upgrade:

- Expiry happens only when `incident_protection_seconds` is set. Omitted or
  zero keeps every claim until it is released otherwise, exactly as before
  the setting existed, and detector health says claims never expire. 30 days
  is the recommended value for new configurations. Upgrading a binary never
  introduces expiry by itself.
- The first time expiry takes effect, the catalog records one durable
  activation instant. Every claim that predates it runs its horizon from that
  instant: a transition grace period, not a bound on the claim's age since
  its citation. Restarts, scheduling delay and repeated indexing cannot move
  it, and nothing is released at activation.
- A backfill indexes existing incidents in bounded transactions from a
  durable cursor; it is resumable and idempotent. Until an incident is
  indexed its claims are kept.

## Operator close

```
POST /v1/incidents/{incident_id}/close
roles: custodian, defender        (the hold-administration role family)
capability: incident.close        (new; target-scoped)
request:  { "reason": string, required, 1..256 characters,
            "revision": integer, required,
            "envelope_revision": integer, required }
response: 200, the incident's lifecycle document
errors:   schema_violation, not_found, forbidden (capability or target scope),
          conflict (the incident's current revisions differ from the request's)
```

- **Authority.** `incident.close` is its own capability, granted per target
  to custodian and defender principals through explicit grants. Holding
  `evidence.hold` does not imply it. An agent may close only under a standing
  grant that names `incident.close` for that target. Administrator behaviour
  is unchanged. Authority is checked in
  the closing transaction, like every other current-authority check.
- **Effect, in one transaction.** Marks the incident closed with time,
  principal and reason; ends only this incident's claims on its cited
  evidence (other owners and their budget share are untouched); removes the
  incident's source association so the next finding for that source opens a
  new incident; appends an incident event; writes an audit entry
  (`incident.close`). Published revisions are not rewritten.
- **Ordering against detection.** The detector and the close both write the
  incident head and the source association, so the single writer orders them.
  A citation committed before the close is part of the closed incident and is
  released with it. A finding committed after the close finds no source
  association and opens a new incident. A closed incident never gains
  evidence and is never reopened.
- **Precondition.** The request names the material and envelope revisions the
  caller read. If either differs from the incident's current ones, the close
  is refused with `conflict` and the current revisions, so nobody closes an
  incident without having seen evidence that arrived meanwhile.
- **Idempotency.** A repeat of a close that already committed (same incident,
  from a principal still authorised) returns the original outcome and changes
  nothing: no second audit entry, no second event. The precondition is judged
  against the revisions at which the incident was closed, so a retry of the
  committed request succeeds while a close with other revisions is refused.
- **Re-authorisation.** Every request, retries included, is authorised against
  the principal's current grant and target scope in its own transaction.
- **Source association.** Removed only if it still names this incident. A
  close of an incident whose source has since started another must not
  detach the newer one.
- **Prepared detector work.** A detector evaluation prepared before the close
  and committed after it follows the same ordering: it finds no source
  association for the closed incident, never adds to it, and opens a new
  incident.
- **What close does not do.** It does not suppress detection for the source,
  and it does not end, weaken or revalidate any action, hold, assessment or
  preservation job. Controls that cite the incident's evidence keep their own
  claims.
- **Reason.** Stored and audited under the same rules as a hold release
  reason: bounded length, never logged outside the audit record, returned
  only to principals who may read the audit entry.
- **Read model.** A lifecycle document of its own,
  `GET /v1/incidents/{incident_id}/lifecycle`
  (`drost.sentry.incident-lifecycle.v1`): `state` (`open`, `closed`),
  `closed_at`, `protection` (`active`, `partly_released`, `released`,
  `unprotected`), `protection_released_at`, and the revisions it describes.
  The close route returns it. Incident revisions and lists keep their
  published schemas byte for byte: those schemas forbid unknown properties,
  so adding a field to them would have broken a client that validates
  strictly. `getIncidentRevision` is unchanged: a revision states what was
  true when it was published.
- **Compatibility.** Additive routes, one capability, one audit operation.
  Store schema 30 fences older binaries: a schema-29 binary would rewrite an
  incident head without its close and claim-release state, so it must not
  reopen a catalog written by this one.

Implemented: `Detector.Close` (commit `c5afac5`) and the public route,
capability, audit entry, lifecycle document and schema step that follow it.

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

### Declared reference profile (owner decision, 2026-11-14)

The reference qualification declares `incident_protection_seconds = 3600`
with the existing budget of 2,048 protected records and 128 MiB. At about
0.33 new citations a second that is about 1,200 concurrently protected
records, inside the budget, and claims are released within a two-hour run,
so release is exercised under load. The benchmark sets it with
`SENTRY_Q01_INCIDENT_PROTECTION_SECONDS=3600` and records the budget in use
at the start and end of the measured window. A run under this profile
qualifies this profile only: a longer horizon or a larger working set needs
its own declared limits and its own scale test. Every aged run before this
decision set no horizon, which is why each ended with 210 to 251 refusals.
First run under the profile with a complete result: the ordinary run
`e11-aged-cost-ordinary-d3bdf91-a` (diagnostic, 2026-11-14): no refusals;
1,207 protected records at the start of the measured window and 1,176 at
the end, so claims were being released as fast as they were made. One run.

### The byte bound (closed 2026-11-14)

A protected record reserves its current rows plus 64 KiB of headroom when it
is first protected. Its custody history can keep growing afterwards: every
archive requeue, overdue, loss or recovery adds a revision, none of them can
be refused, and history is never truncated. Before this change that growth
was not counted: under the sealed runtime a materialized protected record's
custody row grew outside the budget, and in a runtime that keeps custody
rows in groups a copy that outgrew its reservation was refused and held its
whole group back for good.

Now the growth is charged as it happens. After the archive writes a custody
row it calls `Tx.ChargeProtectedGrowth`: if the record holds group
protection and its rows (record, envelope, projection, custody, index keys)
exceed its reservation, the reservation and the budget's reserved bytes are
raised by the difference, recorded separately as `grown_bytes`. The copy out
of a retiring group does the same instead of refusing. The guarantee that
was admitted is never revoked, so the budget's reserved bytes may exceed its
limit by the grown bytes; while they do, new protection is refused, and the
status reports both numbers. Release returns every byte, grown ones
included.

What this establishes: every byte protection pins is counted, from
admission to release, and no group is held back by a protected record's
history. What it does not: a fixed worst case independent of how often the
archive fails. The reserved bytes are bounded by the configured limit plus
the custody growth of already-protected records, and that growth needs an
archive fault or delay per revision (about 200 to 400 bytes each), beyond
the first 64 KiB per record. A fixed bound would need either a cap on
automatic re-archiving of one record or truncated history; neither is
adopted. Test: `TestProtectedRecordWhoseHistoryOutgrowsItsReservationStaysCounted`
(internal/archive, both catalogs; it fails without the charge).

## Tests required before enablement

- Repeated turnover of the budget with no leak, in controlled time.
- Release of one owner leaves every other owner's protection and the budget
  share intact; the last release returns it exactly once.
- Close racing a new citation; duplicate close; close after horizon release.
- Restart in the middle of a sweep (covered:
  `TestIncidentProtectionSweepSurvivesRestart`). Restore in the middle of a
  sweep is still open.
- A continued incident after release protects new citations only.
- Deliberate exhaustion (the implemented behaviour above) as its own test.
- Readers of an incident whose citations have expired (covered at the store
  decision the public route uses: a retired citation has a tombstone with
  its derived expiry, so the route answers `evidence_expired`; an end-to-end
  public read is still open).
