# Catalog metadata lifecycle (contract)

Status: contract, 2026-11-02 (E03 task #1257, from E05 KS-19 Q-01). This
document fixes the storage, API, configuration and migration rules that
any bound on the catalog's retention metadata must follow. Nothing here
changes lookup or replay behavior until an implementation step names the
section it implements, on both catalog backends (bbolt and PostgreSQL).
Every setting below defaults to today's behavior: keep everything.

Implemented so far:

- **Step 1** of section 8, protected journal consumers (section 3).
- **Step 2**: the replay fence, settlement and the terminal history
  response (sections 2.4, 2.5 and 4.2; section 10 says how).

The mechanisms in steps 3–5 are implemented with explicit, opt-in
horizons (sections 11–12). Production presets, current footprint/backlog
metrics and sustained/aged-catalog qualification remain open.
Section 9 records the lead's decisions
of 2026-11-02, which this text already reflects.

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
be compacted into a deletion receipt (`deletion-receipt.v1`). A receipt
covers one identity scope (installation, target, producer and epoch), one
policy revision, one phase and outcome, and one compaction generation.
Receipt and index keys keep all of these. A receipt carries:

- **Exact membership** as canonical, sorted, disjoint runs of sequence
  numbers within that scope. A run never spans a hole, a settled-absent
  sequence, a protected record or a different outcome.
- The time range of the deletions, the counts by outcome, and whether
  any member was catalog-only.
- A deterministic receipt ID derived from its content, so a repeated
  compaction step writes the same receipt.

Runs are a representation, not proof that storage shrinks. Out-of-order
observation times, holds and policy changes can leave one run per
record. So each receipt has a limit on members, runs and bytes, and is
split when it would pass one. The ranges index bounds its fanout per
scope, and lookups by identity are paginated. The fragmented worst case
is measured, not assumed small.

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
Receipts expire too (`metadata.outcomes.receipt_retain_seconds`). After
that, the replay fence (section 2.4) still keeps an old identity from
committing again, even though whether that sequence was committed or
absent is no longer known.

### 2.3 The journal: a bounded replay stream

The journal is the platform's replay stream for consumers. It is not
the permanent evidence record: the catalog, the receipts and the audit
log are. Its horizon is finite and explicit. Each enabled limit
requires a floor:

- a count of events (the existing `journal_retention_events`);
- an age (`metadata.journal.retain_seconds`);
- a size (`metadata.journal.retain_bytes`).

The target floor is the most advanced of those required floors, so every
cap holds. A limit that is not set does not constrain it. The floor then
rises to that target, capped at the lowest protected consumer's
checkpoint (section 3). History that protection or a deliberate
retention keeps past a cap is reported separately.

Protection keeps required input safe but does not bound disk use: a
stopped protected consumer can pin the journal indefinitely. The
qualified profile therefore needs a hard cap with backpressure, meaning
an admission response once the pinned journal reaches its cap. Capacity
stays reserved for control and diagnostic traffic, and a visible
recovery path exists for the stuck consumer. Mandatory input is never
pruned silently to meet a byte cap.

External consumers get the declared horizon and nothing more. A cursor
below the floor gets `cursor_expired` with `floor_sequence`, as today.
The consumer then resynchronizes from the state APIs. The approved
head-cursor bootstrap (an explicit start at the head, mutually exclusive
with a continuation cursor, bound to the same authorization, target
filter and restore incarnation) is the additive way to start without
replaying history. No reader is moved to the head silently after a
cursor error.

### 2.4 Tombstones and deduplication: compacted only behind a replay fence

Today a record row is also the deduplication record of its identity.
When a producer resends a committed record (a spool retry after a lost
acknowledgement, for example), ingest finds the row and compares content
digests. A matching digest returns a duplicate receipt. A completed
tombstone keeps no digest, so a resend of a record that expired
completely is refused as an identity conflict, whatever its content.
Ingest does not refuse an otherwise absent sequence below a producer's
`last_committed_sequence`: that value is a maximum, not a contiguous
prefix. Deleting a tombstone would therefore let its identity commit
again as new evidence. No tombstone is removed by age or by
`last_committed_sequence` alone.

A tombstone may be compacted only behind a replay fence:

- **The fence.** Each producer epoch has a durable replay floor F. Every
  sequence at or below F is either committed or settled absent. A record
  at or below F that has no row never commits. It gets the terminal
  history response of section 4.2, not a new commit and not an ordinary
  receipt.
- **Advancing F.** F advances only over a contiguous run. The next
  sequence is either committed (its row or tombstone exists) or settled
  absent by the producer's declaration (section 2.5). Out-of-order first
  arrivals above F wait individually until the run below them closes.
  The platform's committed membership is authoritative: a declaration
  never stands in for a commit of a record that is missing.
- **Restore.** F lives in the catalog with the rows it fences, so a
  restore rewinds both together. The restore generation's fencing of
  pre-snapshot activations is unchanged. A producer resending records
  committed after the snapshot meets the restored F and the restored
  rows, the same state an un-compacted catalog would have. Settlement is
  reconciled after a restore (section 2.5) before F advances again.
- **Retired epochs.** Retiring an epoch's floor state must not let the
  same epoch be registered again as a new history.

A tombstone is eligible for compaction when all of these hold:

- its sequence is at or below its epoch's F;
- it is older than the tombstone lookup horizon
  (`metadata.tombstones.lookup_seconds`);
- nothing listed in section 2.2 still needs it;
- its deletion outcomes are already in a receipt.

Compaction removes the row and every index entry and back-reference that
names it, and moves its membership into the receipt, in one transaction.

### 2.5 Settlement: a producer's scoped, durable declaration

A producer may declare `settled_through`: a durable, monotonic terminal
prefix of one epoch. The declaration applies only within that producer's
authorized scope (installation, target, producer, epoch). Its meaning:

- The producer has durably removed or terminally classified every item
  in the prefix. Pending, in-flight and retryable items do not count.
- Intervals it rejected or abandoned inside the prefix are declared
  explicitly, with their reason and count. A future or unallocated
  sequence is never settled. One request settles a bounded interval.
- Closing an absent interval creates durable loss evidence asserted by
  the source, with a known count or a declared uncertainty. It is not
  evidence that the events never occurred.
- Settlement requests, their idempotency keys and revisions are bound to
  the platform's restore incarnation. A settlement issued before a
  restore and delivered after it is refused. After a restore the
  producer's retained spool, and the ranges it can no longer supply or
  had acknowledged, are reconciled with the restored history before F
  advances.
- Older producers that cannot settle keep today's semantics. Compaction
  either keeps the state they need or is refused for them until they are
  upgraded or safely retired. They are never sent a response they cannot
  interpret.

## 3. Journal consumers

A **protected internal consumer** is a platform component whose correct
behavior depends on reading every event: today the detector (checkpoint
`detector`). A component registers when it is enabled. Registration
does not depend on whether it is running at the moment.

- **Protection.** The journal floor never rises above the lowest
  checkpoint of a registered protected consumer. Count-only pruning stays
  bounded per append (at most 64 events). With age/byte limits enabled,
  the background maintenance described in section 12 also drains a
  pruning backlog while no new events arrive.
- **Visibility.** In `/v1/health`:
  - the `journal` component reports the head, the floor, the count
    horizon, the events held back past it, and each protected consumer's
    checkpoint and last gap. It is degraded while more events are held
    back than the horizon keeps, and for 24 hours after a gap. The 24
    hours are an alert cooldown, not a repair. The skipped range and its
    time stay listed after it. Active lag, pinning or storage pressure,
    and a failing recovery degrade health on their own, whatever the
    timer. The window becomes configurable with the presets;
  - the `detector` component reports its lag in events, as before
    (degraded past 1,000).

  Lag by age and the configurable threshold
  (`metadata.journal.consumer_lag_degraded_seconds`) are implemented with
  the age and size horizons (section 12).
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
  contract. Clients learn of a gap from health and the audit log. There
  is no real-time notice in the event stream.
- **No external pinning.** External consumers never hold the floor.

## 4. API and contract changes

### 4.1 Configuration

New optional platform settings, all defaulting to 0 (keep everything,
today's behavior):

| Setting | Lifecycle | Meaning |
| --- | --- | --- |
| `journal_retention_events` (existing) | 2.3 | Most events kept |
| `metadata.journal.retain_seconds` | 2.3 | Oldest event age kept |
| `metadata.journal.retain_bytes` | 2.3 | Most journal value bytes kept |
| `metadata.journal.hard_cap_bytes` | 2.3 | Backpressure once a pinned journal reaches this size |
| `metadata.journal.consumer_lag_degraded_seconds` | 3 | Health turns degraded past this lag |
| `metadata.journal.gap_alert_seconds` | 3 | Health alert cooldown after a consumer gap (24 h today) |
| `metadata.outcomes.lookup_seconds` | 2.2 | Individual `done` intents kept at least this long |
| `metadata.outcomes.receipt_retain_seconds` | 2.2 | Receipts kept at least this long |
| `metadata.tombstones.lookup_seconds` | 2.4 | Tombstones kept at least this long |

A running installation's retention is never changed silently. The
production presets (section 6) are proposals for review, applied only
by an explicit configuration change.

### 4.2 Producer delivery

- **Record receipts keep their meaning.** A receipt (`RecordReceipt`)
  means a committed, local-durable record, and requires
  `journal_sequence` and `local_durable_at`. A receipt with those fields
  dropped and an `aged` flag added would change that contract, so it is
  not used.
- **Digest replay holds only while the digest does.** While a record's
  row keeps its content digest (live, or raw-expired only), replay is
  exact: a duplicate receipt for matching content, a conflict for changed
  content. A completed tombstone keeps no digest, so a resend of it is an
  identity conflict whatever its content, even within the tombstone
  horizon. Nothing promises a duplicate for a digest the catalog no
  longer has.
- **Beyond the horizon**, a resend gets a **terminal history response**:
  a separately versioned outcome that only producers negotiating the
  capability receive. It says the identity lies below the replay floor or
  in compacted history. It creates no commit and states no durability
  time. Once the content digest is gone, membership alone cannot show
  that a resend matches the original, so changed content never gets a
  successful duplicate under an old identity. Tests cover exact and
  changed-content resends.
- **Older producers** never receive that response. They meet the limits
  of section 2.5 instead.
- **Settlement.** A producer reports `settled_through` per epoch
  (section 2.5). Older producers do not. Their epochs have no floor and
  keep the original semantics, and compaction is refused for them.

### 4.3 Evidence lookup

- Within the tombstone horizon: unchanged (`evidence_expired`, with the
  tombstone).
- Past it: `evidence_not_found` with the detail `history_horizon` (the
  oldest time for which per-record history is kept). This means "not
  found within the retained history". It never claims the evidence never
  existed, nor that it certainly expired when the platform no longer
  knows. Authorization is checked first. Protected, preserved and cited
  evidence keeps resolving from its retained source.
- Lookups by identity (producer, epoch, sequence) are answered while a
  receipt is kept. The answer distinguishes three states: committed
  membership, settled absent, and retired history whose membership
  detail is gone.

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
| Receipts | to be sized | not assumed small: fragmented runs can approach one per record |

These horizons are placeholders for the support-profile history budget
that final capacity qualification requires. They are not proposed for
release. Index, WAL and vacuum costs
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
- replay of an old identity after compaction: exact and changed
  content; the terminal history response, never a new commit or a
  fabricated durability time. Cover out-of-order arrivals, spool
  retries, superseded epochs and a restore. After a receipt ages away,
  the floor still refuses old absent rows;
- settlement: lost responses, replays, rollback across a restore,
  out-of-order records and attempts from another source;
- exact membership: canonical runs, splits at the bounds, and the
  fragmented worst case;
- unknown history: aged lookups by evidence ID and by identity;
- the journal's hard cap: a pinned journal triggers backpressure and a
  visible recovery, never silent pruning;
- old, new and mixed metadata formats;
- several synthetic history cycles with steady unprotected metadata and
  backlog, alongside the physical relation, index and WAL sizes and
  vacuum. Protected growth is reported separately.

## 8. Implementation order

1. Protected journal consumers (section 3): the floor protection, health
   and the durable gap record. These change no stored format and no
   default behavior.
2. The replay fence (section 2.4) with settlement (section 2.5) and the
   terminal history response, before any tombstone is removed.
3. Receipts and outcome compaction (section 2.2).
4. Tombstone compaction (section 2.4) and the aged lookup answers
   (section 4.3).
5. Journal age and size horizons with the hard cap (section 2.3), and
   the presets for review.

## 9. Decisions (lead, 2026-11-02)

(Section 10, which follows, records how step 2 implements them.)

These are recorded in the review of ca08eee.

- **Exact membership as sequence runs:** accepted, with the scope,
  merge and bounds rules of section 2.2.
- **`settled_through`:** accepted as a scoped, restore-fenced producer
  declaration (section 2.5).
- **Aged lookups:** accepted with truthful wording (section 4.3). The
  `aged: true` receipt proposed first is replaced by a versioned
  terminal history response (section 4.2).
- **The 24-hour alert:** accepted as a cooldown; history and active
  conditions stay visible (section 3).
- **Journal floors:** the most advanced floor any enabled limit requires,
  capped by protection, plus a hard cap with backpressure (section 2.3).

## 10. Step 2 as implemented

**The floor is the verified settled prefix.** A settlement closes the
span between the current floor and `settled_through` only after each
sequence in it is checked, in bounded chunks. Each must be:

- committed: its row exists under the ID its identity derives; or
- declared absent in the settlement.

Anything else is refused as `settlement_incomplete`, since it may still
be pending. A declared-absent sequence that is committed is refused as
`settlement_contradicts_commit`. The floor therefore advances only at a
settlement, over committed or settled-absent sequences, and never on
elapsed time or `last_committed_sequence`. A span is at most 65,536
sequences, with at most 256 absent intervals.

**Scope and fencing.**

- A settlement applies only to an epoch registered for the caller's own
  binding (target and producer); another source's attempt is
  `epoch_unregistered`.
- It must name the platform's current restore incarnation
  (`ProducerState.restore_incarnation`). A settlement delivered after a
  restore it does not name is `stale_incarnation`.
- It never moves backwards (`settlement_regression`).
- A retry with the same idempotency key and body gets the same receipt.
  The same key with another body is `idempotency_conflict`.
- The floor lives in the epoch's row, so a restore rewinds it with the
  rows it fences. After a restore the producer reconciles: it resends
  what it still holds and declares the rest absent.

**Loss.** Absent intervals carry their reason (`rejected`, `abandoned`,
`lost`). They are kept in `settled_absent` as source-asserted loss, and
each settlement is audited (`producer.settlement`).

**The fence.** A later record at or below the floor that has no row is
refused with `replay_below_floor`. The refusal carries the details
`history_format` (`drost.sentry.terminal-history.v1`), `history`,
`replay_floor` and `restore_incarnation`. A batch reports it as that
record's rejection. It is never an ordinary receipt and never a commit.

Rows at or below the floor keep exact digest replay while they keep their
digest (section 4.2). Records above the floor, out of order included, are
committed as before.

**Capability.** `evidence.replay_settlement` advertises it.

- A producer opts in per epoch by settling it.
- An epoch never settled has no fence and keeps the original semantics.
  Compaction (steps 3 and 4) is refused for such epochs.
- Registering an epoch again returns it unchanged, floor included, so its
  history never begins again.

**Legacy tombstones.** A completed tombstone keeps no identity or digest.
Settlement never reads identity from a row. It derives the ID from the
identity (installation, target, producer, epoch, sequence) and looks that
row up, so a tombstone counts as committed history only under the
identity that hashes to its key. No identity is inferred from an opaque
evidence ID.

**Compatibility.** The logical catalog is schema 4 on both backends.
Schema-3 writers refuse it before they can bypass or erase a replay floor,
even before compaction. Opening an earlier catalog preserves its record
layout and evidence while upgrading the marker. Rollback requires an
appropriate earlier backup restored into separate state. See the step 2
correction below for experimental schema-3 settlement key history.

**Not yet.**

- **Producers:** the gateway and sensor spools now settle durably terminal
  prefixes as described below.
- **Compaction:** the opt-in lifecycle below now compacts completed outcomes
  and removes fully expired, fenced tombstones. Zero horizons retain history.


### Step 2 correction: writer version and settlement key history

The logical catalog is now **schema 4**, on both backends. Opening a
schema-3 catalog upgrades the version marker transactionally before
serving; the record payload layout is unchanged. Older writers refuse
schema 4. A replay floor already protects declared-absent sequences, so
this barrier is necessary before compaction. Downgrade requires restoring
an appropriate earlier backup into separate state, with producer
reconciliation; never edit the version marker.

Accepted settlement keys are retained in `settlement_keys`, scoped by
target, producer, epoch and restore incarnation. Exact retries return
their original receipt after later requests and restarts; changed bodies
conflict. Accepted no-op keys are bound too. No key-history expiry is
implemented or implied: future compaction must define it explicitly.

The unreleased schema-3 prototype retained only its latest key. On an
upgrade of such experimental state, the replay fence and last result
remain readable. Unknown keys in that same epoch/history are refused as
`settlement_history_unavailable`; earlier bindings cannot be invented.
Use a new producer epoch, or explicit backup/restore-history reconciliation,
before further settlement. Unsettled schema-3 epochs upgrade normally.


### Producer adoption

The gateway and each sensor target run settlement independently of record
delivery, once per second with a three-second request budget and at most
1,024 sequences per request. Capability discovery keeps older platforms
without settlement support on their existing delivery behavior.

The terminal prefix comes from the spool's allocated sequence and actual
pending rows in one local transaction. A highest acknowledgement cannot
skip an earlier pending record. Permanently rejected rows are terminal;
no future or unallocated sequence is included. Open captures or unresolved
source events without a sequence are not part of a settlement.

The spool persists the request and idempotency key before sending it.
Lost replies and restarts repeat that exact request. A matching platform
receipt clears only this retry state; it deletes no source evidence.

After a platform restore, retained pending records still deliver normally.
For already terminal sequences absent from the restored catalog, the
platform reports bounded `missing_intervals` in its existing
`settlement_incomplete` refusal. The source rechecks its terminal prefix
and explicitly declares those sequences rejected or lost. Rejected
sensor markers now include the producer epoch; old unscoped markers are
not used as proof about a new epoch. Legacy platforms reporting only the
first missing `sequence` reconcile one hole at a time. Loss remains a
source assertion in `settled_absent` and the audit log.

The background worker checks installation and source scope, keeps unknown
outcomes retryable, and is cancelled and joined before the spool closes.
None of this enables compaction, changes retention horizons, or removes
legacy tombstones. Steps 3–5 still provide those lifecycles.


## 11. Completed outcomes and tombstones (schema 5)

The schema-5 writer barrier prevents older writers from discarding terminal
producer identity or omitting reference protection. Opening schema 1–4
upgrades the logical marker; rollback requires an appropriate backup in
separate state. New terminal records retain their producer identity.
Legacy terminal identity is recovered only by deriving IDs within a
registered, settled producer prefix and matching the existing record key.
That backfill is bounded and resumable. Unsettled or unrecoverable rows
remain and their skips are reported; identity is never guessed.

Completed raw/derived outcomes, including cancelled attempts, use ordered
completion keys while unfinished work keeps its original keys. The subject
back-reference reads both representations. Migration builds action and
assessment protection before any provenance is removed. Incident references,
holds, preservation claims/marks and custody exceptions also protect history.

`metadata.outcomes.lookup_seconds` enables outcome compaction. A receipt
contains exact disjoint sequence runs within one installation, target,
producer, epoch, policy revision, phase and outcome. It is bounded to 512
members, 64 runs and 16 KiB. Duplicate cancelled attempts remain distinct
outcomes. Receipts and indexes commit with removal of the corresponding
individual rows and back-references. Lifetime retention status counts remain
counts of outcomes, rather than claims that every individual row remains.

`metadata.tombstones.lookup_seconds` additionally removes fully expired
records only after every individual outcome is compacted, both exact done
receipts exist, the replay floor covers the sequence and current protections
permit removal. A retry afterward receives terminal history, never a new
commit or an invented durability receipt. Obsolete blob digest markers are
removed with future derived expiry; pre-existing unknown orphan markers are
not silently adopted as expired evidence.

`metadata.outcomes.receipt_retain_seconds` ages receipts from their latest
outcome timestamp. A remaining tombstone pins its done receipts until the
record no longer depends on them. Zero retains receipts. Archive-segment
resource outcomes remain individual in this slice; the raw/derived receipt
format does not pretend that a segment belongs to one producer epoch.

`POST /v1/evidence/history/query` reads one source identity under existing
target-read scope (custodians use their retention grant). It distinguishes
committed membership, source-asserted settled absence, retired unknown history,
unsettled identities and an unfinished paginated search. Cursors are bound to
the principal, exact query and restore incarnation. Receipt integrity and
membership indexes are checked during backup and platform recovery.

Unknown evidence-ID lookups include `history_horizon` when tombstone expiry
is configured. Its basis is explicitly `derived_expired_at`, not observation
time; the response says not found within retained history available to the
caller. It never says that an unknown ID never existed or certainly expired.

The platform and deployment profiles accept the same `metadata` object.
Plans include the values and bind them to their digest. A customer release
must advertise `metadata_lifecycle`; an older release is refused before
installation. All horizons default to zero. No production preset or sustainable
capacity claim follows from this implementation.

The `catalog_metadata` health component reports committed progress and
failures. Maintenance uses bounded transactions and adapts its batch to a
50 ms target for the final attempt's writer hold, excluding admission wait.
When a committed pass advances a queue that still has due work, it waits twice
that hold, at least 10 ms, before the next pass. Empty, protected or unsettled
scans wait at least 100 ms; failed passes keep the idle retry delay and publish
no scheduling progress. Existing batch bounds and all protection checks remain.
This is a pacing objective, not a hard utilization, deadline or throughput
guarantee: storage stalls and retries can exceed the target.


## 12. Journal horizons and producer backpressure (schema 6)

The optional journal settings in section 2.3 are implemented. Count, age
and serialized-value byte horizons select a requested contiguous floor;
the lowest registered consumer checkpoint still caps it. With age or byte
limits enabled, a background worker advances that floor in bounded steps,
including when no new events arrive. Count-only installations retain the
existing bounded append-time pruning. No horizon is enabled by default.

The byte counter and recorded-time index are established incrementally
for an existing journal. The cursor and count survive restart and backup.
New control events are counted during conversion. When an admission cap
is configured, ordinary evidence delivery receives a retryable 503 until
accounting is ready, or when its next event cannot fit in the producer
budget. An exact duplicate keeps its original receipt. A refused batch
commits nothing; gateways and sensors keep their encrypted outboxes and
reduce their batch size after a capacity refusal. A single event that
cannot fit still waits for operator capacity/configuration repair; it is
never acknowledged as durable or turned into a permanent loss.

`metadata.journal.control_reserve_bytes` reserves space below the admission
cap (default: the smaller of one eighth of the cap and 1 MiB). Controls,
expiry and recovery can continue beyond that reserve. Consequently
`hard_cap_bytes` is a **producer admission ceiling**, not an absolute disk
bound. Existing pinned journals and essential control traffic can exceed
it; health reports this as protected overage. The serialized-value count
excludes keys, indexes, WAL, freelists and physical database overhead.

Health reports the accounting state, retained value bytes, horizons,
reserve, producer budget, overage, oldest retained event, and protected
consumer lag by age. Accounting/read failures and active pressure degrade
health. `consumer_lag_degraded_seconds` and `gap_alert_seconds` configure
the age alert and gap cooldown; an omitted gap cooldown remains 24 hours.

Evidence retention also keeps the input of an unfinished protected
consumer (`consumer_pending`). This can extend the configured raw/derived
lifetime until processing finishes. If a legacy record was already
expired by an earlier build, the detector records an explicit
`journal.consumer_input_gap` audit entry and its gap state in the same
transaction as checkpoint progress. Missing or corrupt input without a
known expiry remains an error; it is not silently skipped.

Logical schema 6 fences older writers that do not maintain the journal
counter/index. Snapshot validation checks their integrity, including a
partially converted journal. Deployment settings live in the lightweight
`metadataconfig` package so drostctl does not link platform storage or AWS
SDK code merely to validate a profile.

This implementation supplies no production preset or Q-01 throughput
claim. Repeated history-cycle, footprint and sustained-load measurements
remain required. Settlement-key history, security audit history, archive
resources and protected references must be reported separately; this
journal limit does not bound them.

Admission pressure also requests enough room for the refused event when
the journal is just below its soft byte horizon; it still cannot pass a
protected checkpoint. This can shorten external replay history below a
soft age/size target. An event larger than the entire producer budget
requires an operator capacity change instead. Health exposes a refusal
for one minute even if the journal is below its byte cap. This pressure
signal is process-local; a queued producer's retry re-establishes it after
restart. It is not a durability receipt or a permanent loss record.

## 13. Atomic terminal metadata retirement (candidate)

When all three explicitly finite history horizons have elapsed, completed raw
and derived intents can serve as the exact provenance for retiring their record
in the same transaction. This avoids creating already-expired receipt/index
rows and then deleting them. The source replay floor, every current protection,
absence of custody/envelope dependencies, exact intent aliases and a reference
count of two are checked. Additional/cancelled/unfinished cases use the existing
path; zero horizons retain their existing meaning. No raw evidence is removed
by this transition and no receipt is fabricated.

Existing receipts remain governed by normal expiry. Lookup after retirement is
unchanged: any retained receipt may still establish membership; otherwise the
API returns retired history under the source fence. Lifetime outcome counts
remain; health additionally reports direct retirements. See
[the implementation contract](metadata-terminal-retirement.md) for work bounds
and required validation. This is not yet a sustained-capacity qualification.

### Bounded settlement receipts (schema 8)

New gateway and sensor settlements negotiate the explicit v2 protocol from
producer state. V2 uses a canonical key naming the terminal prefix and retains
only the latest exact result in the epoch row. An older closed prefix gets
`settlement_receipt_unavailable`, never an invented receipt or a new commit.
Legacy v1 keys retain their immutable retry behavior; already-persisted pending
requests keep their exact format and body. Schema 8 fences writers that would
drop the format field. See [the protocol and qualification scope](bounded-settlement-protocol.md).
This bounds retry rows for negotiating producers, not legacy rows, audits,
source loss history or the entire catalog.

### Receipt-index candidate withdrawn

The transaction-local empty-gap cache evaluated in `ca97a51` reduced boundary
reads in isolated tests, but controlled run O showed no end-to-end capacity
improvement and higher HTTP completion latency. It is withdrawn. The current
receipt writer checks neighboring membership for every insertion. Exact range,
fragmented-hole, identity-scope and corruption regressions remain; horizons,
receipt membership and protected-record rules are unchanged. The candidate and
its measurements remain in the qualification history. The earlier validated
read cache used during tombstone compaction is a separate mechanism and stays.

### Blob retry hashes

Current `ExpireDerived` removes each owned `blobsha/` retry hash in the same
transaction as its blob metadata. The six-cycle fixture now checks that hashes
exist before expiry and that none remain afterward on bbolt and PostgreSQL,
while protected metadata references remain. Disabling that cleanup fails the
regression. This verifies current-format paths; it does not authorize deleting
orphan hashes left by historical formats whose ownership links are missing.

## 15. Compact atomic catalog outcomes (schema 9 candidate)

Status: reading and cleanup are supported; writing remains an explicit
build-time qualification experiment after screening failed to show capacity
benefit. Default builds write individual outcomes. No capacity or release claim
is made. This representation applies only when both raw and derived deletion
finish in the same checked catalog transaction, with no external file operation
and no individual raw/derived attempt already indexed for that record. Other
cases retain their existing planned, dispatched, cancelled and completed rows.
It changes no capture, retention, preservation or authority policy.

The `deletion_catalog_pairs` row names one evidence ID and target, the common
policy revision, and both original outcome IDs and creation/completion times.
It reconstructs the same two successful `CatalogOnly` intents. One due-index
entry replaces the two individual intent rows and their two subject aliases.
Lifetime outcome counts and reference counts still increase by two. The
expired record, pair, due index and counts commit together. No intermediate
success or external deletion is inferred.

Schema 9 prevents an older writer from ignoring these outcomes. Opening a
schema-8 catalog retains its old rows and enables the new representation for
future eligible completions; it does not rewrite history in an unbounded
startup pass. Rollback requires a compatible earlier backup in separate state.
Backup/recovery validation checks pair identity, record expiry, reference count,
phase alias exclusivity and both directions of the due index.

Metadata maintenance gives the legacy and paired queues one shared outcome
budget and alternates which goes first. Current source settlement, holds,
claims, preservation marks, incident/action/assessment references, consumer
progress and custody exceptions are checked inside the transaction. Within
retained receipt horizons, each compacted phase creates the existing exact
receipt before it is removed from the pair. A remaining sibling and its due
index stay intact; an absent phase must have an exact retained receipt. The
last phase removes the pair/index. A tombstone pins receipts until it no longer
needs them.

After every explicitly finite horizon has elapsed, a complete pair can use the
same terminal-retirement transition as the individual representation: require
two exact completed outcomes, two references, current replay floor/protections,
and no custody or payload dependency, then remove the pair, index, references
and tombstone atomically. Zero horizons retain their prior meaning. A corrupt,
contradictory or incomplete representation fails validation; it is never
interpreted as permission to discard provenance. The existing model theorem
still concerns abstract outcomes; concrete representation checks and trace
correspondence require their own qualification evidence.

## 16. Resumed scans and changed settings

Each cleanup pass clamps its persisted cutoff to the current configured
horizon. Extending an outcome, tombstone or receipt horizon therefore protects
work still pending after a restart, including paired outcomes. A previously
completed deletion is not reversed. Shortening a horizon does not expand an
already-started scan; the next scan uses the newer cutoff. Zero still disables
the corresponding cleanup. A backward clock step likewise cannot leave a
resumed cutoff ahead of the current safe boundary.

## 17. Direct completed-receipt references (schema 10)

Compaction now reuses the per-record phase alias as a typed reference to the
actual immutable done receipt until the tombstone is removed. This avoids
searching the source's receipt ranges to rediscover a proof just created in the
same transaction. Receipt contents, IDs, membership holes, timestamps and
configured horizons do not change. Cancelled outcomes never become done
references. Paired writing remains experimental; both individual and existing
paired outcomes can produce these references.

A reference is accepted only with a matching expired record, valid receipt
digest, installation/target/producer/epoch/phase, and the exact indexed run
containing that sequence. Missing or contradictory data is an error. Bulk
prefetching selects point keys only; it is not an authorization or membership
proof. Validated receipt objects are cached only within one transaction's
cleanup call and are rebuilt on retry. Legacy catalogs with no direct reference
retain the previous range lookup.

Tombstone removal deletes both phase references in the same transaction.
Receipts remain pinned while their record metadata exists. Snapshot/recovery
validation checks reference keys, records, receipts and membership indexes in
bounded batches. Schema 10 fences older writers that cannot maintain these
references. Existing catalogs retain their original rows and acquire references
as future compaction runs; there is no unbounded startup rewrite. Rollback
requires an earlier compatible backup in separate state.

## 18. Completed lifecycle cohorts (schema 12, experimental)

Schema 12 supports immutable frames holding exact terminal-record and completed
raw/derived outcome facts, with bounded member locators. Publication, consumption
of the individual rows, aliases and queue ownership commit in one store
transaction. Readers also accept the existing individual and paired layouts.
Old writers refuse schema 12; rollback requires a compatible backup in separate
state. New cohort writes remain disabled by default.

The frame is a representation, not deletion authority. Cleanup rechecks current
horizons, replay settlement, mandatory consumption, holds, claims, references and
custody. Each phase can expire independently. A rewrite preserves every remaining
member and byte, removes only authorized facts, and atomically retargets its
references. Extending a horizon never resurrects a phase already compacted.
Exact receipts remain pinned until their record metadata can be retired. Sparse
protected members remain in the frame; one protected group cannot indefinitely
hide later eligible groups behind the scan cursor.

Record locators and phase aliases are prefetched in bounded sets inside the
same transaction. This changes the number of database reads, not the checks or
the snapshot. Savepoint rollback and a new transaction attempt cannot reuse a
repacked or stale frame. The formal cohort and phase models, negative controls,
real predecessor refusal, backup/restore and both-backend implementation tests
are recorded in the [capacity qualification report](qualification/catalog-concurrency-2026-11-04.md).
Those proofs cover stated model assumptions, not arbitrary Go executions.

The integrated representation has not passed capacity qualification. The first
full-load runs were slower than individual metadata. Neither smaller frame
bytes nor a lower component query count establishes a production benefit.

## 19. Shared history outside the per-record lifecycle

Source audit at `ba28337`, 2026-11-05: these rows are still retained after ordinary
evidence expiry. They must remain in footprint and capacity accounting; the
per-record mechanisms above do not establish a whole-catalog bound.

| History | Current behavior and dependency | Required retirement boundary |
| --- | --- | --- |
| Archive segments | `archive_segments` retains member lists, exact object/manifest versions, wrapped keys and upload facts. Segment deletion completes its intent but retains this row. Custody reads, retries and archive overview still consume it. | Complete exact-version deletion and current absence of custody, preservation, active work and recovery dependencies; retain the required deletion proof under an explicit resource-history horizon. Unfinished uploads, conflicts and blocked deletion are active work. |
| Match handles | `match_handles` is shared by target/kind/name/value. Deleting one request's features deliberately keeps handles. Actions resolve them into policy literals. | An explicit supported lookup horizon plus current references from all retained features and policy/action uses; transactionally tracked ownership and migration of legacy references. A per-request delete or age alone is insufficient. |
| Audit | Audit entries append monotonically and the current API has `after`/`next`, with no retained-history floor. Raw-read receipts expose audit sequences. | A versioned retained-history/export contract, explicit historical reference rules, a truthful floor and durable export where promised. Silent age deletion would make a gap indistinguishable from missing audit. |

Y's final snapshot contains 814 archive-segment rows (30,948,113 logical value
bytes), 90,008 match handles (27,052,451 bytes), and 2,716 audit rows (806,246
bytes). These are one snapshot's logical values, excluding keys, indexes, WAL,
vacuum and physical high water; they are not steady-state sizes or forecasts.
The [sealed Y record](qualification/concurrency-runs/deferred-completion-screen.json)
retains the source measurements.

Next implementation order: explicit resource-history contract and bounded
archive retirement; reference-aware handle lifecycle; audit history/export and
floor semantics. Each requires both-backend restore, retry and active-reference
regressions before enabling deletion. Protected and deliberately retained
history must have separate metrics and admission/storage budgets. No finite
production sizing preset is qualified while these lifecycles remain open.

## 20. Consumer and representation audit (first reviewed hot path)

The serialized inventory includes all 265 contract/hot-path declarations and
1,824 fields; declaration presence is not semantic necessity. The linked review
enumerates every field in the reviewed evidence/projection/custody/lifecycle
types with its consumer, lifetime constraint and decision. Other declarations
remain explicitly unreviewed. No raw capture or information deletion is approved.
[Field inventory](qualification/concurrency-runs/storage-field-inventory.json),
[consumer decisions](qualification/concurrency-runs/storage-consumer-review.json),
[fixture sizes](qualification/concurrency-runs/storage-fixture-field-sizes.json).

The actual Q01 generator (1,000 synthetic records, no live platform/network)
produces mean raw/projected JSON sizes of 2,642/1,559 bytes for log fragments,
1,347/1,661 for exec, 1,129/1,456 for exit and 1,320/1,619 for sockets. These
include JSON field names; field-value sizes and distinct counts are separate in
the artifact. One producer/instant deliberately exposes repetition and does not
establish a production deduplication ratio. In every fixture record, workload
metadata contributes 248 value bytes and scope 173; source contains both shared
collector metadata and a unique native ID, so it cannot all be shared blindly.
Raw log contents and argv are already excluded from safe projections.

First selected change: keep every safe projection field, but derive its archive
state from the authoritative custody row in the same snapshot. Current custody
transitions rewrite the entire sensor projection solely to update that field.
Legacy compatibility, corruption detection, no-archive/custom-hook behavior,
citations, query pagination, expiry and backup/restore must remain valid.
Read-side costs must be included in the next workload; no capacity gain is
inferred from projected bytes avoided. Historical context normalization, HTTP
index review, event payload variants and whole shared-history budgets remain
open audit work.


### HTTP and journal consumer review

The [HTTP and event review](qualification/concurrency-runs/storage-http-event-review.json)
traces six HTTP storage groups and every public journal type, including both
coverage payloads and the custody-only incident variant. This closes the first
source-consumer pass for those groups; their per-field workload costs and the
whole-catalog audit remain open. No raw field or public payload is removed.

HTTP has one target/time observation index, consumed by bounded queries, expiry
and the platform's action-impact baseline. Method, route, source and status
filters do not each create another HTTP index. The index therefore has concrete
consumers; its read/write cost still belongs in the workload. Request features
provide safe opaque matching to independent agents. Recomputing them under a
later parser or target configuration would not preserve the historical view.

A journal event is an event-time fact, whereas an observation or action row can
change or expire. Current-row lookup cannot replace old event payloads. The
request ID, stage and completeness fields specifically keep full-capture
accounting valid after ordinary evidence expiry. Compact internal encoding is
a candidate; dropping these facts is not.

The next candidates exposed by this pass are HTTP archive-state normalization,
reference-aware retirement of shared handles, and closed-stream hash-checkpoint
retirement. Their priority depends on measured writer and footprint cost.
Representation equivalence, current authority/protection checks, backup/restore
and supported lookup horizons remain acceptance conditions. Full capture stays
fixed while redundant copies, rewrites and completed bookkeeping are reduced.


### Populated namespace review

The [sealed baseline namespace review](qualification/concurrency-runs/storage-bucket-consumer-review.json)
assigns every one of its 46 populated catalog namespaces to a purpose, consumer
and lifecycle decision. This is complete for that snapshot's namespace coverage,
not for field-level necessity or product workflows absent from the fixture.
Its 2,149,639,542 logical key/value bytes and the separately sampled database
size exclude different costs; neither is a steady-state sizing result.

Sensor indexes have concrete node, pod, container, process-lifetime and audit
query consumers; parent-process indexing deliberately finds a child's exec from
its parent. The time index also carries plane/kind so a filtered read can skip
payloads. Their representation and write amplification remain optimization
candidates. Removing them without equivalent bounded query behavior would
change the investigation interface.

The lifecycle review explicitly keeps shared archive resources, handles, audit,
incident/authority history and legacy producer state in the unfinished scope.
A bounded record or bounded evidence list does not establish a bounded number
of such objects. Capacity acceptance requires complete expiry and all metadata,
with active/protected growth measured separately from ordinary retained history.


## 21. First audited reduction: matched screening result

The [sealed comparison](qualification/concurrency-runs/custody-normalization-screen.json)
compares `48765d5` (schema 12) with `8ca394c` (schema 13): one writer, individual
outcomes, identical full HTTP/sensor workload, local archive, history settings,
4 CPU/8 GiB and strict guards. Both fresh runs completed and every remote seal
entry verified (21 baseline, 23 candidate). Selected source records and their
hashes are retained under `custody-normalization/`.

| Measured result | Baseline | Normalized custody lookup |
| --- | ---: | ---: |
| HTTP actual durable receipt p95 | 546.8 ms | 464.4 ms |
| Sensor actual durable receipt p95 | 243.2 ms | 208.9 ms |
| Committed escalation observation p95 | 657.1 ms | 564.6 ms |
| Complete raw and derived expiry | 475.0/s | 550.6/s |
| Tombstones retired | 345.7/s | 388.9/s |
| Newly eligible records | 860.5/s | 860.5/s |
| Required complete expiry with 20% reserve | 1,032.6/s | 1,032.6/s |

Both windows account for all 30,000 HTTP requests and 228,157/228,158 sensor
records, with no incomplete final HTTP evidence or unexplained loss. The
archive writer's logical value bytes fell from 833,426,366 to 459,352,516;
this agrees with eliminating repeated full projection writes. Writer occupancy
remained about 99%. The candidate's eligible backlog still grew from 112,023
to 204,991 during measurement. Capacity is **not met**.

This one pair does not establish a replicated causal performance gain or final
latency qualification. Different expiry progress also leaves different live
states, so the separately sampled database sizes are not an isolated byte-saving
comparison. The measured change preserves information and is an encouraging
screen, while full field/lifetime review, larger production work reduction,
finite shared histories and sustained reserve/fault qualification remain open.


## 22. Committed namespace-write audit

The opt-in `SENTRY_Q01_BUCKET_AUDIT=1` diagnostic records successful catalog
commit observations by fixed writer class and explicitly allowlisted namespace.
It is separate from the ordinary attempted-work counters. Collection traverses
only the final successful attempt's overlay, after the backend reports commit
success and releases writer admission. Savepoint rollbacks, aborted retries and
grouped child counters do not count again. Overwritten overlay keys count once.

The ordinary debug API permits at most 128 declared namespaces and expires
within 10 minutes. Qualification uses a separate bounded API: at most 256
compiled namespaces and a declared duration of at most two hours. This includes
the sealed-custody proof and scheduling namespaces without suppressing unknown
work. Both APIs use bounded classes and retain no evidence key, value, target,
request ID or SQL text. Unknown namespaces contribute only unlisted-read or
unlisted-mutation counts; either makes qualification incomplete.

Q01 starts qualification collection after warmup, stops it before drain, records
the flag and coverage result, and emits the window boundaries in `writer.json`.
Acceptance requires coverage of the entire measurement interval. A captured old
window cannot redirect a late observation into its successor.

Puts and deletes are final logical requests, including deletion of absent keys.
Value-byte totals count put values; they do not estimate bytes reclaimed,
physical IO, WAL, affected rows or per-namespace latency. Counter-only namespaces
are included. Backend commits with uncertain/lost replies are not observed by
this collector; durable receipt and replay accounting remain separate. These
metrics are not a physical commit ledger or a replacement for capture accounting.

The initial small public-loop run preserved capture and executed expiry, but
reported 895 unlisted mutations: a row-footprint snapshot omitted counter-only
namespaces and transient archive indexes. Adding the counters exposed 641
remaining mutations in the transient indexes; the explicit coverage gate refused
that second run. Source inspection identified `archive_active`, `custody_pending`
and `custody_exceptions`. The final smoke observed 652 successful commits across
43 active namespaces with zero unlisted mutations, all 75 HTTP/248 sensor items
accounted for, and 217 records completing raw and derived expiry. Both incomplete
runs are retained. The corrected allowlist also uses the actual reference and
settlement namespace names. These small local runs validate measurement, not
capacity or native sensor behavior.


[Diagnostic qualification](qualification/concurrency-runs/bucket-write-audit-checks.json)
retains both incomplete runs, the complete smoke, actual check exit codes and
negative controls. The normal suite passed with 69 test packages; the final
store, diagnostic and benchmark packages pass with PostgreSQL required under
three-writer race checking. The last fixture-only change adds the transient
archive namespaces; its full package race and public-loop checks are separate
from the earlier frozen normal run. No performance gain is claimed here.


## 23. Full-workload namespace audit and selected structural reduction

The [sealed full-rate audit](qualification/concurrency-runs/namespace-cost-screen.json)
completed on the dedicated host at `cb07b56`: all 22 seal entries verified,
namespace coverage complete, all 30,000 HTTP and 228,158 sensor items accounted.
HTTP actual durable p95 was 492.3 ms; complete raw/derived expiry was 519.3/s
against 860.5/s becoming eligible. Metadata retirement was 401.2/s and writer
occupancy 98.54%. Capacity remains unqualified.

The audit observed 12,182,000 logical mutations. `work_items` and `work_due`
accounted for 2,075,479 (17.04%). Ingestion wrote 516,298 entries to each for
258,149 record commits: one archival job and one initial custody timer per
record. The archival target/class/bytes already live in custody; its queued time
and pending status already live in the pending index. These are duplicate work
representations, not extra captured evidence. Physical cost is not inferred
from a mutation count, and underperforming cleanup is not a steady-state budget.

Select **indexed custody as the source of pending archival and initial-overdue
work** for the next bounded production candidate. It must replace common
per-record dispatcher/timer copies, not hide them in another per-record outbox.
Keep explicit fault checks, loss recovery and eviction work where they carry
new information. The domain's leases, current custody and tombstone checks,
bounded scans and crash rediscovery must still authorize every consequence.
A lost wakeup or a concurrent enqueue must not lose work. Existing work and
incomplete segments must remain recoverable across restart and upgrade. Public
record receipts, global journal visibility, full bytes and assurance history
remain unchanged. No reduction in retention horizons or lookup semantics is
approved by this decision. Source indexing and compatibility require explicit
qualification before enabling the candidate by default.

Retry state is a genuine exception, not duplicate scheduling data. `sealDue`
uses a job's `CreatedAt` to enforce maximum batch age; `DueAt`, `Attempts` and
`LastError` support scheduling, backoff and failure visibility. After a skipped
record is re-enqueued, its job age can differ from custody's original queued
age. Preserve sparse retry jobs or an equivalent durable exception representation;
do not derive their timing from the original pending key. Explicit local/remote
fault payloads also carry new information and cannot be discarded as initial
timer copies. The work ID is needed to distinguish replacement jobs with equal
keys and payloads, as the new negative control demonstrates.

A related field audit found that work identity is necessary for correctness:
the current helpers could consume a replacement under the same queue/key. Both
catalogs reproduce stale complete/retry/defer and an old custody timer consuming
a new remote check. Correct that boundary before compacting work. The proposed
fix uses the existing identity and scheduling/payload snapshot, with transaction
rollback on change; it adds no new stored field. Shared immutable-byte storage
and finite resource/history lifetimes remain separate unfinished obligations.


[Work snapshot qualification](qualification/concurrency-runs/work-snapshot-checks.json)
records the original assertion failures on both catalogs, the full normal suite,
seven affected PostgreSQL/three-writer race packages and five deliberately unsafe
variants. A real concurrent PostgreSQL update forces serialization retry before
the stale input is rejected and its consequence rolled back. The correction is
committed separately as `de34114`; no capacity gain is attributed to it.


The [indexed archive-work implementation contract](indexed-archive-work.md)
fixes the next candidate's production scope, legacy/sparse exception handling,
control-role independence, old-writer fencing and qualification gates. It is a
selected design, not an implemented or accepted scheduler.


## 24. Feature, shared-handle and work-field review

The [expanded review](qualification/concurrency-runs/storage-feature-work-review.json)
adds 88 explicit field decisions: all 66 fields in seven nested request-feature types,
15 durable work/lease fields,6 indexed cursor/legacy payload fields, and the new
custody dispatch field. The refreshed declaration inventory contains 270 types and
1,846 fields. Inventory remains a syntactic count, not proof that all fields are
stored, necessary, or reviewed.

The review separates current detector inputs from public investigation/matching
contracts and bounded diagnostics. Current HTTP detection directly consumes path
and first-occurrence query handles, while reading raw evidence independently.
Many safe shape/detail fields are public API outputs; their presence does not
prove they are essential to the smallest possible detector. Removing them would
change the existing product contract, and the effects on independent agents are
not qualified. Lossless encoding or normalized immutable snapshots can preserve
those outputs without persisting repeated JSON representations.

Feature versions, parser ambiguity, capture completeness and historical route or
trust facts must not be reconstructed under later mutable configuration. Raw
bytes can also expire before a supported derived view. A shared mutable context
row is therefore not an equivalent replacement for a historical snapshot.

Shared handles remain a specific unbounded lifetime: deleting request features
intentionally keeps their encrypted target/kind/name/value entries. Policy
compilation resolves those values and emits literals or salted digests, while
stored action requests retain their original handle references. Before retiring
handles, trace all create/renew/revalidation/restore consumers and retained
feature/reference owners under an explicit supported history contract. Do not
assume one compiled policy removed every future reference.

The audit also identifies unconditional feature-delete requests during sensor
derived expiry. The logical write observer includes absent-key deletion requests;
adding an existence read could cost more than deleting an absent key. This is a
measured-cost question, not an automatic optimization or permission to leave
unexpected data behind. No runtime deletion rule was changed by this review.

Common archive scheduling duplication is now addressed by the experimental
indexed candidate. Work identity, sparse retry age/backoff, exception payloads,
current-owner fencing and durable scan coverage still carry necessary protocol
facts. Whole-catalog field costs and finite shared histories remain open.


The next [production shared-byte boundary](shared-byte-integration.md) is concrete:
prepare immutable encrypted bytes before writer admission, atomically publish
current authorized references and ordered receipts, and qualify independent
member expiry, relocation, read/backup lifetimes and exact physical collection.
A file pinned by one protected member must not silently retain unbounded expired
unprotected bytes. This is an implementation contract, not a completed storage
change or capacity result.

## 25. Archive and preservation field review; corrected inventory

The [resource field review](qualification/concurrency-runs/storage-archive-preservation-review.json) follows every direct field in routine archive segments, nested part/skipped data, manifests, wrapped keys/bindings, preservation segments, preserved-copy references and public preservation outcomes. It distinguishes active protocol facts, immutable public evidence, deliberately protected data, completed scratch and declarations with no named consumer. No raw information is removed.

The [expanded inventory](qualification/concurrency-runs/storage-field-inventory-resources.json) corrects a real coverage bug: the earlier tool skipped exported fields without JSON tags, although encoding/json stores them. In particular, archive.Segment.Key is persisted as `Key`. The new tool checks actual archive serialization, includes default names and marks embedded declarations explicitly. Its 301 types and 2,006 declaration entries are not flattened JSON fields or proof of necessity; historical smaller inventory counts remain historical evidence.

Completed routine deletion still leaves full segment membership and resource history. Routine cold reads require the live segment's exact version and size; preservation keeps separate resources and keys. The first finite resource boundary must therefore combine exact successful deletion, current reference absence and an explicit history horizon. A timestamp or zero routine body references alone is insufficient. Unresolved/conflicting uploads and blocked deletions remain visible work. Deliberately preserved resources require separate storage budgets and explicit release semantics.

Source review also identifies completed multipart scratch and duplicated wrapped-key metadata as candidates for smaller committed rows. `ReplacedBy` has no production assignment or read in the reviewed source and normally occupies no stored bytes because it is omitted when empty. These findings do not establish a throughput gain, authorize changing committed manifests or complete the remaining incident/authority/handle/audit review.

## 26. Incident, authority, matching and audit history

The [direct-field review](qualification/concurrency-runs/storage-authority-history-review.json) traces current incident/signal state and immutable revisions, original encrypted action/assessment requests, idempotency bindings, policy-set restore history, principals, grants, matching handles and audit entries. The [authority inventory](qualification/concurrency-runs/storage-field-inventory-authority.json) also names the actual sealed assessment wrappers. Embedded and nested coverage is stated explicitly; this does not finish the whole product data audit.

Per-object bounds are insufficient: dormant detector source rows accumulate across distinct sources; grant revisions and policy-set snapshots retain history; retained actions and assessments keep evidence metadata and matching-handle dependencies. Finite deletion therefore needs a supported query/retry/restore horizon plus current references, rather than raw-evidence age. Audit retention also needs an explicit ordered floor and export semantics. Current authority, evidence limits and historical coverage/uncertainty cannot be inferred from later mutable settings.

The executor instance fence retains only eight replaced lineages. That bound needs an oldest-lineage replay regression before claiming rejection across an arbitrary number of replacements. No authority or history rule is changed by this source review.

## 27. Shared-file capacity screen

The [same-source full-load pair](qualification/concurrency-runs/shared-payloads-comparison.json) at982e2d6 completed and verified22 sealed entries per mode. Both accounted for30,000 HTTP and228,158 sensor items, with no incomplete final HTTP evidence or unexplained capture. Actual durable HTTP p95 was412ms off/352ms on; escalation p95 was582ms/441ms. Complete raw and derived expiry was672/s off and69/s on, both below about1,033/s required with20% reserve. Shared metadata retirement was73/s and eligible debt grew423,562→660,984 during measurement. The integration fails capacity.

Post-run database sizes6.24GB and6.11GB are not a steady-state saving: the runs reached different expiry states, and the shared mode also holds external ciphertext files. Its committed counters reported65,856 files published,43,329 collected, about3.04GB published ciphertext and0.86GB unlinked. Orphan preparations, backups, WAL and independent physical scan coverage remain outside those counters.

The next correction separates physical collection from logical expiry scheduling and removes speculative inspections of live-only fresh files. This is a scheduling change whose result must be measured; fewer jobs alone cannot establish sustained reserve or bounded total growth. Historical shared-resource and authority lifetimes remain open.

## 28. Executor fencing and physical scheduling corrections

The oldest-lineage replay was reproduced through the real acknowledgement service after ten replacements. Schema16 replaces the rolling list with exact retired-lineage rows and a constant-size current row. Legacy lists shorter than eight migrate transactionally; saturated legacy lists cannot prove which old IDs were forgotten and therefore refuse unknown lineages while allowing the current process to continue. A new executor principal is the recovery boundary. Migration, restart, per-principal scope, rollback, malformed rows and real schema15 writer refusal are qualification cases. This is a correctness repair, not a finite authority-history bound: live unordered credentials need their old identity fences until a valid revocation/retirement protocol removes that authority.

The physical-collector correction keeps a separate leased queue and removes all-live publication jobs. Current retirement schedules collection atomically; legacy queued work is retained. These code changes preserve raw bytes, reference checks and the logical/physical distinction. They require fresh tests and a new unchanged-load screen; the failed982e2d6 run is not evidence for their capacity.
