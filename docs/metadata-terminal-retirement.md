# Atomic retirement of already-expired metadata — proposed

Status: design for the next capacity prototype; not implemented. The 30-minute
reference run kept capture, raw expiry and journal pruning working but removed
only 600 metadata records/s against 861 arrivals/s. Metadata used 505.7 writer-seconds
for 1,080,810 tombstones. The dominant retained classes were record tombstones,
completed deletion intents and their aliases, not settlement keys.

## Change

Fuse the existing `individual outcomes -> receipts -> removed tombstone ->
expired receipts` transitions when every promised history window has already
elapsed. Do not create a receipt and index entries that are already eligible
for expiry. This reduces serialized work rather than changing the workload,
retention durations or capture policy.

A record can take this path only in one committing transaction, after checking:

1. Its stored key, target and full source identity agree. Raw and derived
   deletion are complete, with no remaining envelope or local-body metadata.
2. The exact current raw and derived intent aliases name valid, completed
   `done` intents for this record and target. Their individual reference count
   is exactly two. Cancelled, additional, missing or unfinished outcomes use
   the existing path; inconsistent rows are errors, not repaired silently.
3. Outcome lookup, receipt retention and tombstone lookup are all explicitly
   finite. Both intent outcome times are older than **both** outcome horizons;
   the derived-expiry time is past the tombstone horizon. Zero/keep-all disables
   this shortcut. No configured horizon is shortened.
4. The source's replay floor covers the identity. No protected consumer,
   incident/action/assessment reference, hold, preservation claim/mark or
   archive-custody reference requires its metadata. These are current
   transactional checks, including retries.

The transaction then removes the two intents and their matching aliases,
updates reference and lifetime outcome counts, and removes the terminal record.
It leaves any already-existing receipts for their normal expiry. It never
removes raw bytes or external objects. It must not enqueue a tombstone needing
receipts after those receipts were intentionally omitted.

Afterward, identity lookup is answered by any still-retained receipt, otherwise
by the existing retired-history response and replay fence. No new commit or
fabricated acknowledgment can result from resubmitting the old identity.

## Work bounds and cursor requirements

Each directly retired record consumes two units of the existing outcome batch
budget. If a counterpart is outside the fetched page, removing it must not
advance the cursor past other unprocessed rows. Already-removed counterparts
inside the page are skipped without consuming work twice. A failed transaction
publishes neither deletion, progress nor scheduling state. Re-read all mutable
protection and source state on retry; do not cache it across transactions.

## Proof and acceptance

For eligible records, compare the final semantic state with the existing
three-stage pipeline after all its already-due receipt expirations. Temporary
receipt IDs/generation and work telemetry may differ; source fences, retained
facts, current protections and lifetime completed-outcome counts must agree.
The public contract promises no receipt beyond the configured horizon, but
keeps history-unavailable distinct from never-existing.

Required regressions include every zero horizon and boundary time, one phase
still recent, missing/corrupt aliases and identities, extra/cancelled outcomes,
unsettled sources, every protection, cursor boundaries, rollback/retry,
restart/backup/restore and old-identity replay. Run on both catalogs and with
real concurrent PostgreSQL transactions. Keep the existing receipt path and
its tests meaningful. Audit any persistent-format/writer-barrier implications
before enabling the change.

Qualify the fixed reference workload with the same completion observer and
resource limits, including the 30-minute journal-pruning phase. Preserve the
failed run. This prototype is not a substitute for aged/protected/archive
qualification, bounded settlement and handle history, or the independently
owned partition fallback if the serialized budget still cannot fit.
