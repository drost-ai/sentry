# Catalog metadata lifecycle (contract)

Status: contract, 2026-11-02 (E03 task #1257, from E05 KS-19 Q-01). This
document fixes the storage, API, configuration and migration rules that
any bound on the catalog's retention metadata must follow. Nothing here
changes lookup or replay behavior until an implementation step names the
section it implements, on both catalog backends (bbolt and PostgreSQL).
Every setting below defaults to today's behavior: keep everything.

Implemented so far: step 1 of section 8, protected journal consumers
(section 3). Steps 2 to 5 are not implemented.

## 1. The problem

Retention expires a record's evidence, but the catalog keeps metadata
about the record forever. On the Q-01 fixture each expired record left
about 1.7 KB of logical value bytes, on both backends:

| Metadata | Where | Bytes per expired record |
| --- | --- | --- |
| Tombstone (the record row, expired) | `records` | 575–591 |
| Journal event | `journal` | 498 |
| Two deletion intents (raw, derived), state `done` | `deletion_intents` | 2 × 276 |
| Their back-references | `deletion_intent_of` | 2 × 29 |

At the fixture's 860 records/s that is about 125 GB a day of logical
values. The figure leaves out index entries, WAL, vacuum and protected
history, so it shows a design problem, not a capacity forecast. Retention
that keeps pace with ingest still does not bound the catalog until this
metadata has a finite lifecycle of its own.

## 2. Four lifecycles

Each kind of metadata belongs to exactly one lifecycle. The lifecycles
have separate rules and separate settings.

### 2.1 Active work: never pruned while unfinished

Covers the following state:

- deletion intents that are planned, dispatched or blocked
  (`deletion_active`);
- retention cursors, the frontier and deferred records;
- the custody pending and exception indexes, and the archive outbox;
- consumer checkpoints and leases;
- the layout migration's cursor and counts;
- recovery and restore state.

None of it is compacted, aged or pruned until the work it describes has
completed. Its size is bounded by the work in flight, which the existing
queues and budgets bound. A lifecycle step that meets unfinished work
skips it and reports it; it never completes it on the work's behalf.

### 2.2 Completed deletion outcomes: compacted into receipts

A `done` intent records one completed deletion. Completed outcomes may
be compacted into a deletion receipt (`deletion-receipt.v1`), one per
target, policy revision, intent kind and compaction batch, carrying:

- its exact membership as producer identity ranges: producer, epoch and
  runs of sequence numbers. Producers number their records contiguously,
  so a batch's membership is usually a handful of runs;
- the time range of the deletions, the counts by outcome, and whether
  any member was catalog-only;
- a deterministic receipt ID derived from its content, so a repeated
  compaction step writes the same receipt.

Aggregate counts alone never replace an individual outcome that
something still needs. An outcome stays individual while any of these
remain:

- a hold, a preservation claim or a preserved mark on the record;
- an incident, action or assessment that cites it;
- a custody exception (`overdue`, `confirmed_lost`);
- a backup manifest or restore dependency that names it.

Per-record lookup by evidence ID is promised for a declared horizon
(`metadata.outcomes.lookup_seconds`). Past it, the receipt answers
lookups by identity, and lookups by evidence ID follow section 4.3.

### 2.3 The journal: a bounded replay stream

The journal is the platform's replay stream for consumers. It is not
the permanent evidence record: the catalog, the receipts and the audit
log are. The journal's horizon is finite and explicit, and is the
lowest floor of the following:

- a count of events (the existing `journal_retention_events`);
- an age (`metadata.journal.retain_seconds`);
- a size (`metadata.journal.retain_bytes`);

whichever is set. The floor never passes a protected internal
consumer (section 3).

External consumers get the declared horizon and nothing more. A cursor
below the floor gets `cursor_expired` with `floor_sequence`, as today.
The consumer then resynchronizes from the state APIs. The approved
head-cursor bootstrap (an explicit start at the head, mutually exclusive
with a continuation cursor, bound to the same authorization, target
filter and restore incarnation) is the additive way to start without
replaying history. No reader is moved to the head silently after a
cursor error.

### 2.4 Tombstones and deduplication: compacted only behind a replay fence

Today a tombstone is also the deduplication record of its identity.
When a producer resends a committed record (a spool retry after a lost
acknowledgement, for example), ingest finds the row, compares digests
and returns a duplicate receipt. Ingest does not refuse an otherwise
absent sequence below a producer's `last_committed_sequence`: that value
is a maximum, not a contiguous prefix. Deleting a tombstone would
therefore let its identity commit again as new evidence. No tombstone is
removed by age or by `last_committed_sequence` alone.

A tombstone may be compacted only behind a replay fence:

- **The fence.** Each producer epoch has a durable replay floor F. Every
  sequence at or below F is either committed or settled absent. A
  record at or below F that has no row is refused (`replay_below_floor`,
  a conflict). A resend of a compacted record gets an aged duplicate
  receipt (section 4.2), never a new commit.
- **Advancing F.** F advances only over a contiguous run. The next
  sequence is committed (its row or tombstone exists), or it is settled
  absent: the producer reported it settled (rejected or abandoned, and
  never to be resent), or the epoch was superseded and its producer
  reported it drained. Out-of-order first arrivals above F wait
  individually until the run below them closes.
- **Restore.** F lives in the catalog with the rows it fences, so a
  restore rewinds both together. The restore generation's fencing of
  pre-snapshot activations is unchanged. A producer resending records
  committed after the snapshot meets the restored F and the restored
  rows, the same state an un-compacted catalog would have.

A tombstone is eligible for compaction when all of these hold:

- its sequence is at or below its epoch's F;
- it is older than the tombstone lookup horizon
  (`metadata.tombstones.lookup_seconds`);
- nothing listed in section 2.2 still needs it;
- its deletion outcomes are already in a receipt.

Compaction removes the row and every index entry and back-reference that
names it, and moves its membership into the receipt, in one transaction.

## 3. Journal consumers

A **protected internal consumer** is a platform component whose correct
behavior depends on reading every event: today the detector (checkpoint
`detector`). A component registers when it is enabled. Registration
does not depend on whether it is running at the moment.

- **Protection.** The journal floor never rises above the lowest
  checkpoint of a registered protected consumer. Pruning stays bounded
  per append (at most 64 events). A pruning backlog left by a slow
  consumer drains as appends continue.
- **Visibility.** In `/v1/health`:
  - the `journal` component reports the head, the floor, the count
    horizon, the events held back past it, and each protected consumer's
    checkpoint and last gap. It is degraded while more events are held
    back than the horizon keeps, and for 24 hours after a gap;
  - the `detector` component reports its lag in events, as before
    (degraded past 1,000).

  Lag by age and the configurable threshold
  (`metadata.journal.consumer_lag_degraded_seconds`) come with the age and
  size horizons (section 8, step 5).
- **Loss is durable and explicit.** A protected consumer can find its
  checkpoint below the floor only when it was not registered while the
  floor rose: a consumer enabled later, or a catalog restored or opened
  by a build without the protection. It then records the skipped range
  durably, in the same transaction that moves its checkpoint:
  - an audit entry (`journal.consumer_gap`, outcome `failed`, with the
    range);
  - the consumer's gap state in the catalog, which health reports.

  The detector's current behavior (log a warning and resume at the floor)
  is replaced by this. No skipped detection is silent. A journal event
  for external readers (`consumer.gap`) is left for when an external
  consumer needs it, since it would be a new event type in the public
  contract.
- **No external pinning.** External consumers never hold the floor.

## 4. API and contract changes (all additive)

### 4.1 Configuration

New optional platform settings, all defaulting to 0 (keep everything,
today's behavior):

| Setting | Lifecycle | Meaning |
| --- | --- | --- |
| `journal_retention_events` (existing) | 2.3 | Most events kept |
| `metadata.journal.retain_seconds` | 2.3 | Oldest event age kept |
| `metadata.journal.retain_bytes` | 2.3 | Most journal value bytes kept |
| `metadata.journal.consumer_lag_degraded_seconds` | 3 | Health turns degraded past this lag |
| `metadata.outcomes.lookup_seconds` | 2.2 | Individual `done` intents kept at least this long |
| `metadata.outcomes.receipt_retain_seconds` | 2.2 | Receipts kept at least this long |
| `metadata.tombstones.lookup_seconds` | 2.4 | Tombstones kept at least this long |

A running installation's retention is never changed silently. The
production presets (section 6) are proposals for review, applied only
by an explicit configuration change.

### 4.2 Producer delivery

- A record receipt may carry `aged: true` (optional; absent means
  false). It answers a resend of a record whose tombstone was compacted:
  `duplicate: true`, with no journal sequence or durable time.
- A producer may report `settled_through` per epoch. This is the highest
  sequence at or below which every record is acknowledged or will never
  be resent. Older producers do not report it, and their floors then
  advance only over committed sequences.
- `replay_below_floor` is a new conflict reason for a record at or
  below F that has no row.

### 4.3 Evidence lookup

- Within the tombstone horizon: unchanged (`evidence_expired`, with the
  tombstone).
- Past it: `evidence_not_found` with the detail `history_horizon` (the
  oldest time for which per-record history is kept). This means "not
  found within the retained history", never "never existed". Lookups by
  identity (producer, epoch, sequence) are answered from the receipts
  while they are kept.

### 4.4 Journal

Unchanged: `cursor_expired` with `floor_sequence`. Addition: the
head-cursor bootstrap (section 2.3), when a driver needs it.

### 4.5 Health

A `metadata` section, for each lifecycle:

- rows and value bytes;
- the oldest entry;
- the compaction backlog and lag;
- the protected-history counts (records kept by holds, claims,
  references), reported apart from unprotected growth.

A `journal` component: the head, the floor and the count horizon, each
protected consumer's checkpoint and lag, the pruning it holds back, and
its last recorded gap.

## 5. Storage and migration

- **Schema.** The catalog schema version rises by one on both backends
  for the new buckets or tables:
  - `deletion_receipts` (receipt ID → receipt);
  - `deletion_receipt_ranges` (producer, epoch, first sequence →
    receipt ID), for lookups by identity;
  - the replay floor, kept in each producer epoch entry
    (`replay_floor`, `settled_through`).

  As with schema 3, older binaries refuse the new version and a
  downgrade is a restore of a backup into separate state.
- **Compaction steps.** Compaction runs as a background worker under the
  same bounded-step rules as the layout migration: a writer-hold budget
  per step, adaptive step size, a resumable cursor, and retry with
  failures reported in health. In one transaction, each step:
  - selects eligible entries;
  - re-checks every protection in section 2.2;
  - writes or extends the receipt;
  - deletes the rows, index entries and back-references;
  - updates the floors and counters.

  No unchecked `DELETE` by age.
- **Interruption.** A step either commits whole or not at all. The
  deterministic receipt ID makes a repeated step a no-op. A backup taken
  between steps is consistent. A restored catalog resumes compaction
  from its own cursor.
- **Mixed state.** Readers accept a catalog where some outcomes and
  tombstones are compacted and others are not, during and after the
  migration.
- **Existing callers.** Callers stay correct within their promised
  horizons:
  - retention, custody, holds, preservation, incidents, actions,
    assessments and backups resolve what they reference, because those
    references are protections;
  - a lookup that reaches past a horizon gets the aged answer of section
    4.3.

## 6. Production presets (proposal, for review)

Steady unprotected metadata is approximately rate × horizon × bytes per
record for each lifecycle. At the fixture's 860 records/s (74.3 million
records a day) and the logical sizes of section 1:

| Lifecycle | Horizon (proposal) | Steady logical size |
| --- | --- | --- |
| Journal | 24 h | about 37 GB |
| Individual outcomes | 24 h | about 45 GB |
| Tombstones | 24 h | about 43 GB |
| Receipts | 400 days | small: runs per batch, not per record |

These horizons are placeholders for the support-profile history budget
that final capacity qualification requires. Index, WAL and vacuum costs
are measured, not assumed, before a preset is proposed for release.
Protected history (holds, claims, references) is reported separately and
grows deliberately.

## 7. Proof required

Each implementation step proves its part on bbolt and PostgreSQL:

- failed or partial external deletion: the outcome stays active;
- held, claimed and preserved records: kept and resolvable;
- live readers and backups during compaction, and restore and fencing
  after it;
- slow internal consumers protected, and disconnected external ones
  expired with `cursor_expired`;
- replay of an old identity after compaction: aged duplicate or
  `replay_below_floor`, never a new commit, including out-of-order
  arrivals, spool retries, superseded epochs and a restore;
- old, new and mixed metadata formats;
- several synthetic history cycles with steady unprotected metadata and
  backlog, alongside the physical relation, index and WAL sizes and
  vacuum. Protected growth is reported separately.

## 8. Implementation order

1. Protected journal consumers (section 3): the floor protection, health
   and the durable gap record. These change no stored format and no
   default behavior.
2. The replay fence (section 2.4) with `settled_through` and
   `replay_below_floor`, before any tombstone is removed.
3. Receipts and outcome compaction (section 2.2).
4. Tombstone compaction (section 2.4) and the aged lookup answers
   (section 4.3).
5. Journal age and size horizons (section 2.3), and the presets for
   review.
