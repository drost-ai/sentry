# E11 HTTP evidence groups: design under review

Status: proposal. Nothing here is implemented or qualified. The current
runtime, schema and every earlier qualification record are unchanged.

## Why

The aged reference run `e10-aged-reserve-0588e65-a` held the single catalog
writer about 1,492 of 1,512 measured seconds. Sealed-group custody (E10) made
sensor evidence cheap: 765 records/s cost roughly 23% of the writer and are
retired by dropping whole groups. HTTP evidence is still stored and retired
row by row and costs roughly 46% of the writer at 100 exchanges/s:

| HTTP work in that window | Writer time |
| --- | --- |
| Ingest callbacks (`http_commit`) | 198 s |
| Legacy `INSERT ... ON CONFLICT` for its rows (about 32 rows an exchange) | about 147 s |
| Retention selection (`retention_select`) | 240 s |
| Its share of intent dispatch (`retention_other`) | about 160 s |
| Metadata lifecycle for its outcomes and tombstones | 128 s |

A replay on the preserved aged catalog (cold caches, selection only) showed
the selection cost is not storage latency: it is 0.38 to 0.43 ms of writer
time per record and phase whether or not the pages were warmed first, and
smaller batches only bound the stalls. Each retired exchange takes about
twelve row deletes, two deletion intents, a journal event, an outcome
reference and a tombstone rewrite, then later compaction.

Retiring an exchange therefore costs about 1.3 ms of writer time, and the
reserve gate asks for 120% of arrivals plus the seeded stock. No batching or
tuning inside the current layout removes work that is proportional to
records. The target (writer at or below 80% with retention at reserve rate)
needs about 290 s back; the retirement rows above are 450 to 500 s.

## Intended change

Admit ordinary HTTP exchanges into native evidence groups, exactly as sensor
records are, so that raw and derived retirement, custody and physical
collection are per group. Per-record rows exist outside a group only as
exceptions, which reuse today's code.

Scope of the fast path: single-record exchanges (`http.exchange`, capture
gaps) whose bodies are committed inline in the record's transaction. Everything
else keeps the ordinary per-record path, unchanged:

- multi-stage transactions (open, stream segments, final) and upgrades;
- bodies staged before the commit or held as files;
- shared payload files;
- records admitted before the new mode, and catalogs without group retention.

## Representation

One open group per target for HTTP (`Kind: "http"`), opened and closed by the
same rules as a sensor group (bucket seconds, record and byte bounds).

| Row | Today | In a group |
| --- | --- | --- |
| `records`, `custody*` | legacy | derived slot (as sensor) |
| `record_envelopes` | legacy | raw slot (as sensor) |
| `observations`, `obs_by_time`, `request_features` | legacy | derived slot |
| `blobs` (metadata), blob digest (`meta` `blobsha/`) | legacy | derived slot; the digest moves to its own grouped namespace |
| `blob_bodies` | legacy | raw slot |
| `transactions` (single-record exchange) | legacy | derived slot |
| `match_handle_owners` | legacy | derived slot |
| `match_handles` | legacy, shared and reference-counted per record | see below |
| journal | grouped already | unchanged |

Placement of rows not keyed by the evidence ID (blob ID, request ID, time
key, digest) comes only from the transaction's actual native lookup of the
record that names them, as `Tx.placedRaw` does for sensor index rows. No
caller hint or persisted directory is trusted, and ordinary rows keep
precedence at every read.

### Match handles

A handle names a sealed literal (a path, a header or query value, a body
fragment). Three kinds of caller use it, and only the first is per-record:

- **Admission** registers the handles of each exchange and records them as
  owned by `feature/<evidence id>`. Today the handle row is shared and
  reference-counted, so every admitted and every retired record updates
  counts. In the reference load nearly every exchange registers new handles.
- **Equality matching** compares handle strings and never reads the row.
- **`features.Resolve(target, handle)`** opens the literal. It is internal,
  not an operator action: action compilation (`internal/action/compile.go`)
  resolves the handles of a request predicate into the compiled match, and
  verification (`internal/verify/verify.go`) resolves them again later to
  build its probes. Neither caller has an evidence ID: a predicate carries
  handles only, and that public contract does not change. An action records
  its predicate's handles under the owner `action/<action id>`, which keeps
  the shared row alive after the originating record is retired.

Proposal:

- A grouped exchange writes its handle rows (the same sealed bytes, bound to
  the handle and not to a location) and its `feature/` owner row into its own
  group. No reference count is kept for them: they go when the group goes. A
  handle seen in several groups is stored once in each. The catalog treats
  one key present in two groups as an integrity error, and that invariant
  stays: a group-local handle row is keyed by the handle and its group, and
  found by the handle prefix over the HTTP groups.
- The ordinary dictionary remains, unchanged, for ordinary records and for
  every durable owner. `SetHandleOwner` for a non-feature owner (an action)
  finds each handle in the ordinary dictionary or, failing that, in a live
  group, and in the second case copies the sealed row into the ordinary
  dictionary before counting the reference, in the action's own transaction.
  From then on the action depends on nothing in the group. If the handle is
  in neither place the action is refused exactly as today
  (`handle is not known for this target`).
- `Resolve(target, handle)` keeps its signature and meaning: ordinary
  dictionary first, then live groups of that target. The group lookup is by
  exact key through the group key filters, the mechanism that already bounds
  the uniqueness check on `records`; its cost over many live groups is one of
  the prototype's measurements. Where a caller does hold evidence context
  (a read of that record's features), the lookup is scoped to that record's
  group through the transaction's own placement of the record.
- After a group retires, a handle that no durable owner adopted is unknown,
  which is today's outcome once the last reference is released. Verification
  of an existing action is unaffected because the action adopted its handles
  when it was created.

Lifecycle requirements (tests required before enablement):

- Adoption and action creation commit or roll back together: an action never
  exists without its adopted handles, and a refused action adopts nothing.
  Test adoption racing the group's retirement, then verification after the
  group is collected and after a restart.
- A protected HTTP record copied out of a retiring group keeps its feature
  row, its handle rows and its `feature/` ownership, under the ordinary
  counted dictionary, so preserved evidence never shows a handle that can no
  longer create an action. Test: protect a record, collect its group, create
  an action from the preserved features.
- Exact-key lookup across groups is measured at the supported maximum group
  population; it needs a measured bound, not only a bounded design.

To settle on the prototype: the window between an operator reading a handle
from evidence and creating an action from it is bounded by the evidence's
derived period, as today; migration of the `state.Indexed`/`state.Actions`
handle lifecycle phases with mixed layouts; and the differential suite must
cover an action created from a grouped exchange and verified after that
group is retired and collected.

## Lifecycle

- **Admission.** In the commit transaction: uniqueness on `records` across
  groups (existing key filters), then rows routed by `Tx.RouteGroup`. Journal
  admission, epoch state, staging refusal and replay fences are unchanged.
- **Retention.** A grouped exchange is never visited by the per-record
  planner (as `ExtendSensor` already skips grouped sensor records). The group
  is retired for the target's current policy by `RetireEvidenceGroupForPolicy`:
  raw period, then derived period, each gated as today on custody, the
  consumer floor and source settlement.
- **Custody.** Sealed-group custody claims closed coverage for HTTP groups
  with the same seal, membership pages and publication proofs. The archive
  builder already writes envelopes and bodies for HTTP members.
- **Protection.** Holds, preservation, incident, action and assessment owners
  become group exceptions. Copying an exception out of a retiring group must
  carry the HTTP rows (observation, features, blob metadata, and bodies and
  envelope when an owner requires raw) within its reservation.
- **Deletion evidence.** Receipts and outcomes are recorded per group range,
  as for sensor groups; per-record intents remain for exceptions.
- **Physical collection.** Unchanged: truncate the slot.

## What must not change

One writer and serializable transactions; current-owner and lease checks;
global evidence identity; exact public responses for observations, bodies,
features, transactions, custody and incidents; journal events and their
order; raw versus derived distinction; hold and preservation semantics;
restore fencing of group identities; no sampling, deferral or weaker sync.

## Risks to settle before enablement

1. Readers by time (`QueryObservations`) need the grouped merge scan that
   `sensor_by_time` uses; its cost with many live groups must be measured.
2. A hold placed on many exchanges of one group turns into that many
   exception copies at retirement, bounded by the protection budget.
3. Mixed catalogs: a store schema fence must stop older binaries before any
   grouped HTTP row exists; restore, backup, offline migration and the bbolt
   development profile need explicit decisions.
4. Slot use rises by two per target per bucket.

## Cost oracle, part one (measured)

Same machine, same method, PostgreSQL, writer time from the store's own
counter so stages do not overlap. A development Mac with full-flush commits:
the absolute times are not the reference host's, the ratios and key counts
are what matters. `TestOrdinaryHTTPLifecycleCostOracle` (one retained
4096-byte body an exchange, so it understates the reference exchange) against
`TestNativeArchiveResourceLifecycleCostGate`.

| Stage | Ordinary HTTP, 1,024 exchanges | Grouped sensor, 1,000 members |
| --- | --- | --- |
| Archive custody | 0.153 ms and 9.0 keys an exchange | 0.226 ms and 7.1 keys a member |
| Retirement | 0.536 ms and 18.9 keys **an exchange** | 6.3 ms and 18 keys **for the group** |
| Physical collection | part of retirement (row deletes) | 13.2 ms for the group (two drops) |
| Deletion metadata afterwards | 0.58 ms an exchange at this size, with a large fixed part | about 102 ms and 27 keys for the group |
| Everything after archive, total | about 1.1 ms an exchange | about 227 ms for the group, whatever its size |

At the reference rate one five-minute group would hold about 30,000
exchanges. Retiring them one by one is about 16 s of writer time per group on
this machine before metadata; retiring the group is a fraction of a second.
This confirms the retirement half of the proposal: the work removed is
proportional to records and is replaced by a fixed cost per group.

Not yet measured, and required before a go decision: admission cost with HTTP
rows routed into a group (the ordinary fixture commits one exchange per
transaction, which is not comparable with batched sensor admission), read
cost by ID and by time over many live groups, handle resolution, exception
copy of HTTP rows, and the differential behaviour suite. These need a
prototype of the routing.

## Cost oracle, part two (measured)

**Admission write path** (`TestHTTPShapedAdmissionWritePathOracle`, PostgreSQL,
development Mac, empty catalog). The same HTTP-shaped row set (fourteen
derived rows, an envelope, two 4096-byte bodies; random values) written to
the ordinary relation and to a native group, two runs each:

| Exchanges a commit | Ordinary, writer µs an exchange | Grouped | Difference |
| --- | --- | --- | --- |
| 2 | 2,601 / 2,641 | 2,821 / 2,896 | +220 to +255 |
| 16 | 480 / 474 | 524 / 542 | +44 to +68 |
| 64 | 223 / 221 | 306 / 273 | +52 to +83 |

Grouped admission is not cheaper: it adds two statements a commit. The
reference runs commit about 1.6 exchanges a group commit, together with
sensor records that already pay for their group statements. Taking the worst
row for all 180,000 exchanges of a 30-minute window gives about 45 s of added
writer time. An empty catalog also flatters the ordinary relation, which in
the aged runs is tens of gigabytes; this was not measured.

**The reference host, aged, 1,800 s windows** (runs
`e10-aged-replication-4135e80-a` and `e10-aged-pgconfig-4135e80v2-a`, writer
held 1,774 and 1,773 s):

| Writer time held | Run D | Run E (tuned PostgreSQL) |
| --- | --- | --- |
| Retention selection (per-record, HTTP) | 263 s | 292 s |
| Deletion metadata lifecycle | 162 s | 148 s |
| Intent dispatch (HTTP and grouped together) | 242 s | 238 s |
| Archive custody | 134 s | 135 s |
| Group commits (all admission) | 904 s | 892 s |

PostgreSQL tuning (2 GB shared buffers, 16 GB WAL, lz4 full-page images)
removed a fifth of the WAL and two thirds of index reads. It did improve
throughput: sealed-custody debt grew by 50 members/s instead of 81, at the
same writer utilisation. The deficit remains, so the tuning sequence stops
there. The tuned profile is the provisional reference for both sides of the
E11 comparison; it is not the supported default until it is qualified, and
the original profile and its results are kept.

**Projection, not a result.** Selection and deletion metadata alone are 425
to 440 s, 24% of the writer, before any share of intent dispatch. If group
retirement replaces them at the fixed cost the sensor path shows (about a
quarter of a second a group, six groups a window) and admission costs the
45 s above, the net would be about 380 s, 21% of the writer. That combines
reference-host measurements with local synthetic ones and with the sensor
lifecycle, not the HTTP one. It justifies building the prototype. Only the
implemented HTTP path can establish the saving and pass the 15% gate.

The gate comparison on the prototype must include: admission with its
uniqueness check, reads by time and by ID over many live HTTP groups, handle
resolution and adoption, sealed custody of HTTP members, and protected
exception copies when many exchanges of one group are held. Passing the cost
gate permits further qualification. It does not establish release readiness:
the protection envelope and the custody-history byte bound remain separate
release blockers.

## Prototype state and safeguards

Default off (`experimental_grouped_http`). Implemented so far: a qualifying
exchange has, in an HTTP group of its target, its record, envelope, custody
rows, observation and time index, request features, transaction row, blob
metadata, catalog-stored body bytes (raw slot), blob digests and match
handles. It has no counted handle ownership row: its handles are uncounted
rows of its group, and a durable owner (an action) adopts the sealed entry
into the ordinary dictionary in its own transaction
(`TestControlFromAGroupedExchangeAdoptsItsHandles`: compile, verify,
enforce, restart, in both layouts). Nothing of a grouped exchange is an
ordinary row any more; retirement, exception copy and sealed custody are
what remain.

An exchange qualifies when all of these hold; otherwise the whole record
keeps the ordinary layout:

- a single-record transaction or a capture gap (no stage, segments or
  upgrade), not a shared payload file;
- its request ID has no transaction row yet (an open stage published
  earlier keeps that transaction ordinary);
- every body was staged as catalog bytes in the record's own commit
  transaction (the inline composition). A body staged earlier, or held as a
  file, already has ordinary rows;
- the catalog is under sealed-group custody.

Reads never search every group: rows keyed by evidence ID are placed by the
exact lookup of their record; blob rows by the record that names them (the
record says its blob rows were admitted with it); a transaction by one
lookup over the HTTP groups; scans visit HTTP groups only. The HTTP
namespaces are grouped only in a catalog durably marked as one that may
hold HTTP groups (set at the first open with admission on, never cleared).

Safeguards that must hold until the lifecycle is complete:

- **Retirement.** HTTP groups are retired under sealed-group custody only,
  and that path is no longer fenced: it passed the lifecycle proofs listed
  under "Lifecycle proofs and what they found". An HTTP group without sealed
  custody, which only a catalog from an early prototype build can hold, is
  never retired (`http_layout_incomplete`), with admission on or off
  (`TestHTTPGroupWithoutSealedCustodyIsNeverRetired`). The qualification
  hook that bypassed the earlier fence is gone.
- **Sealed custody only.** Grouped HTTP is admitted only in a catalog under
  sealed-group custody; any other catalog keeps HTTP on the ordinary path.
  Every comparison against the ordinary layout asserts that the grouped
  side's exchanges are authenticated sealed-custody members, so a pass can
  never have measured a fallback.
- **Backup and restore carry HTTP groups; offline migration refuses.** An
  online backup of a catalog holding HTTP groups is a complete copy, and its
  verification opens every body held in a group and compares it with its
  keyed digest (`TestBackupVerifiesBodiesHeldInHTTPGroups`: a damaged body,
  and a wrong digest, are reported; with the group-aware reading switched
  off the same test shows the body silently passed over, which is what the
  earlier refusal guarded against). Restore brings the groups back
  (`TestHTTPEvidenceThroughBackupAndRestore`, both layouts, sealed runtime,
  PostgreSQL): every observation, feature row, raw record and body from
  before the recovery point reads exactly as before the backup; what came
  after is gone; validation is clean; new exchanges are admitted in the
  same layout; a handle of a restored exchange still opens; the restored
  evidence expires and its group is collected; a held exchange stays whole
  through all of it. Offline migration to another catalog backend has not
  been taken through HTTP groups and is still refused on a marked catalog,
  with admission on or off (`TestMigrationRefusesACatalogThatMayHoldHTTPGroups`).
  Not yet exercised for HTTP groups: a restore from a backup taken while a
  group is partly retired, repeated restores, and a corrupt backup; the
  generic tests of those paths exist for the ordinary layout.

Implementation checklist, not yet done:

- Group retirement and collection (raw: envelopes and bodies; derived:
  everything else, with its settlement coverage); sealed custody of HTTP
  members; protected exception copies that keep features, handles and
  counted ownership.
- Handle lifecycle tests that need retirement: adoption racing the group's
  retirement; verification after the group is retired and collected and
  after a restart; protect a record, collect its group, create an action
  from the preserved features.
- (Done, see "Under load".) Measured cost of the handle prefix lookup and of
  the per-transaction group descriptor read at the supported maximum group
  population.
- (Backup and restore done, see above.) Offline migration of a catalog
  holding HTTP groups; restore from a backup taken in the middle of a
  group's retirement; repeated restores.
- The differential scenarios for expiry, holds, preservation, restart and
  actions that outlive their group.

Open qualification record:

- `TestPublicReadPathEndToEnd`, an existing test of the ordinary layout with
  no group retention configured, failed once in a suite run on the default
  catalog. Its message was not kept. It did not recur in 12 isolated runs or
  three complete package runs. Unexplained; not attributed to the prototype
  and not excluded
  (`qualification/e11-runs/prototype-features-transactions-20261113`).
  Suite runs keep complete output from here on.
- One run of the differential tests on PostgreSQL with the grouped layout
  failed and its output was not kept; 20 following runs passed. Two later
  failures under full-suite load (one ordinary against ordinary on bbolt, one
  ordinary against grouped on bbolt) were captured and explained: the custody
  status field `pending_seconds` is omitted while zero and appears once a
  read happens a second or more after queueing, so a slow run showed it on
  one side only. It is a measurement of the run and is now left out of the
  comparison by an explicit rule. That is a plausible cause of the first
  failure too, but the first failure left no evidence, so it stays recorded
  as unexplained. Failed runs keep both sides' transcripts, configuration
  and service logs (`SENTRY_E11_DIFFERENTIAL_FAILURES`).

## Retirement: findings and decisions (2026-11-13)

The expiry scenario of the differential suite
(`TestHTTPLayoutDifferentialExpiry`: one held and three unheld exchanges
through the raw and the derived period) passes ordinary against ordinary.
Run against the grouped layout with the retirement fence bypassed in the
test, the existing group retirement path differs from ordinary HTTP expiry
in these observable ways:

1. **Custody at raw expiry.** Ordinary expiry appends a custody revision
   (`expired`, "routine raw period ended") to each record and a
   `custody.changed` event, a default event type. Group retirement writes
   neither.
2. **After the derived period.** An ordinary expired exchange answers
   `evidence_expired` (410) for as long as its tombstone is kept (the
   metadata lifecycle's tombstone lookup horizon; indefinitely when that is
   not configured). A group-retired exchange answers `not_found` (404),
   because its record row went with the group.
3. **Protected copies without sealed custody.** The unsealed group path
   re-archives a held record into a segment of its own before retiring the
   group's segments, which adds a custody revision and a `custody.changed`
   event and changes the record's segment and object version. An ordinary
   held record is untouched.
4. **Policy status.** The retention policy's count of completed deletions
   stays at zero for group-retired exchanges.

One difference is intended and stays: a group's periods run from its
sealing, a record's from its observation. Grouped evidence is kept at least
as long as ordinary evidence and up to one bucket (plus sealing) longer,
never shorter.

Decisions:

- **Sealed custody only.** The release runtime uses sealed-group custody.
  Grouped HTTP will be supported under sealed custody and nowhere else; a
  catalog without it keeps HTTP on the ordinary path. (The prototype so far
  did the opposite while sealed membership was missing.) This removes item 3
  as a supported configuration instead of reproducing a legacy path.
- **No public retirement event.** Ordinary HTTP expiry emits none, so HTTP
  group retirement appends no `sensor.group.retired.v1`. The group's
  last-event sequence only delays removal of the retired group's summary
  until the journal floor has passed that event, so a reader of the event
  can still resolve the group; nothing else reads it and nothing consumes
  the event internally. Without an event the summary is removed on its
  history horizon alone.
- **Per-record custody events are kept.** `custody.changed` at archive
  publication and at raw expiry is part of what a client sees. HTTP members
  get them as bounded, resumable journal appends, with the custody history
  a client reads showing the same revisions. This is per-record work that
  remains, and the cost gate counts it.
- **Expired stays expired.** A group-retired exchange must answer
  `evidence_expired` for the tombstone lookup horizon. That needs a small
  per-member tombstone that outlives the group's derived data; its storage
  and its lookup on the not-found path are costs the gate counts.

Done so far for retirement: the exception copy carries every HTTP row and
restores counted handle ownership (commit `0ad388e`), still behind the
fence.

## Lifecycle proofs and what they found (2026-11-13)

Tests, all under sealed custody, on both catalogs unless noted:

| Test | What it establishes |
| --- | --- |
| `TestSealedHTTPGroupLifecycleGateByGate` | Each retirement gate holds in turn (open membership, raw period, incomplete archive custody, derived period, unsettled producer); members answer as ordinary expired evidence at each stage; one expiry announcement per member; no sensor retirement event and no last-event sequence; summary and tombstones go at the history horizon |
| `TestProtectedHTTPExchangeOwnersAndReclamation` | A protected exchange survives collection as an ordinary record; overlapping owners; repeated and bogus releases; one refund per record; actual reclamation by ordinary retention; an empty budget at the end |
| `TestCitedGroupedHTTPEvidenceKeepsProvenanceOnly` | Evidence cited by an action, assessment or incident expires normally and keeps only its provenance row; a hold keeps the evidence |
| `TestControlsOutliveTheirGroupedEvidence` (PostgreSQL, end to end, both layouts with identical outcomes) | A control created before retirement is still verified and enforced after its evidence group is collected and the platform and gateway restart; a handle nobody adopted is refused once its exchange expired; a new control created from a held exchange's preserved features verifies and is enforced; a control created during retirement is complete; a transaction that adopts a handle and fails leaves nothing |
| `TestHTTPLayoutDifferentialExpiry` | Client-visible equivalence through raw and derived expiry with a held exchange |

Defects these proofs found and fixed:

- **Released protected copies leaked.** Reading a copied-out exchange's
  projection consulted the group's custody for a record that was no longer a
  member, so its derived expiry failed once its own custody row was
  deleted. The overlay now applies only to projections read from a group.
- **Citations kept evidence.** An action, assessment or incident reference
  created a protected copy of a grouped exchange (and charged the protection
  budget), where ordinary HTTP evidence cited that way expires normally and
  keeps only its terminal record row. Grouped exchanges now behave the same:
  no exception, no budget, and a provenance row written with the group's
  derived retirement.
- **The per-record planner scanned grouped rows.** Its time-index scan
  visited grouped HTTP exchanges; it now visits ordinary rows only.
- **Existing defect, not specific to this work.** With group retention
  configured, recording an action's or assessment's references failed with
  "expired" once a cited record had expired. Every later change of that
  owner failed, including the gateway's fetch of its policy set, which
  answered an undocumented `evidence_expired`. The reference now pins the
  provenance row and no longer fails. This affected the ordinary layout in
  the release runtime; the end-to-end test above covers it in both layouts.

Adoption racing retirement: `TestControlsOutliveTheirGroupedEvidence` now
also creates six controls from six further exchanges concurrently, spread
over the seconds in which their group is retired, under a grant of their
own. After collection and a restart every one is whole: a control that
exists owns its handle in the dictionary, verifies and is enforced; one
that was refused left no dictionary entry. In the grouped layout the
repeated runs gave two created and four refused (three because the handle
was gone, one because the impact estimate widened as its baseline expired);
`formal/sealed-custody/http_members.py` covers every ordering of the atomic
steps. One difference between the layouts was observed and is accepted: in
the ordinary layout all six were created, because a dictionary entry
outlives its expired exchange until the periodic handle sweep, so a handle
stays usable for a short time after its evidence expired. The grouped
layout refuses as soon as the group's derived data is retired. Both end the
same way (a handle nobody adopted is refused); the grouped layout is the
stricter of the two during that interval.

Still to prove: the archive's own deletion of a retired group's segments,
which the gate-by-gate test applies directly.

## Under load: findings and the lookup bound (2026-11-13)

The workload benchmark can now run the grouped layout (linker switch
`q01bench.benchmarkGroupedHTTP=1`, sealed runtime only). Its summary states
whether the layout was requested and used, and how many exchanges were
admitted to groups or fell back; a run that requests the layout and does not
use it for every eligible exchange fails. Short local runs on a laptop (not
measurements) found four defects that no functional test had reached:

- A new body's rows were looked up in every group before being written.
  Staging now writes them as ordinary rows directly; the admitting
  transaction moves them to the group.
- A group with more than 256 members could not announce its raw expiry: the
  step asked for more membership than one authenticated page holds, and
  retention deferred with an integrity error. It now reads page by page
  (`TestSealedHTTPGroupWithManyMembersAndEqualPeriods`).
- The namespace audit did not list the four new namespaces.
- The detector intermittently failed a batch with "group changed" and paused
  two seconds, which would threaten the two-second escalation bound. Reading
  a sealed group's certificate was refused whenever the transaction held any
  unflushed record write; a grouped write transaction is shared with
  concurrent ingest commits, so the detector was refused whenever it
  processed a custody change of a cited grouped exchange beside ingest. The
  refusal now applies only to an unflushed write into the same group, which
  is what the value fence it protects is about
  (`TestSealGetterAcceptsUnflushedRecordWritesOutsideTheGroup`; the existing
  review test for a write to the group's own record still passes). A
  group-changed conflict raised in the store now carries its source location
  and the detector logs it, which is how this was found. After the fix, four
  consecutive local runs logged no detector failure (two of them were
  disturbed by another test competing for the disk; neither logged it).

### Exact lookup cost against the number of live groups

`TestHTTPGroupLookupCostAtPopulation` (run on request) fills a catalog with
live HTTP groups until admission reports it full and times each exact lookup,
200 times, each in its own read transaction. PostgreSQL on a laptop, 50
members per group; mean per lookup:

| Live HTTP groups | 1 | 8 | 24 | 48 | 62 (256 slots full) | 96 | 192 | 254 (1024 slots full) |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| Transaction by request ID, absent | 0.18 ms | 0.25 | 0.41 | 0.60 | 0.66 | 1.05 | 1.57 | 1.92 |
| Handle, absent | 0.14 ms | 0.21 | 0.28 | 0.40 | 0.47 | 0.76 | 1.24 | 1.39 |
| Group descriptor listing | 0.13 ms | 0.17 | 0.22 | 0.32 | 0.45 | 0.61 | 0.98 | 1.18 |
| Exchange by evidence ID, present | 0.46 ms | 0.64 | 1.4 | 2.4 | 3.0 | 6.0 | 8.6 | 39 |
| Exchange by evidence ID, absent | 0.20 ms | 0.37 | 1.0 | 2.0 | 2.8 | 5.6 | 21 | 38 |
| Tombstone, absent | 0.29 ms | 0.54 | 1.1 | 2.6 | 3.6 | 7.1 | 27 | 44 |
| One admission in its own transaction | 5.5 ms | 6.6 | 5.6 | 8.3 | n/a (full) | 11.7 | 31.7 | n/a (full) |

Reading it:

- Lookups keyed by something other than the evidence ID (a transaction, a
  handle) probe only the HTTP groups and cost about 7 microseconds per live
  group. They are not a concern at any supported size.
- Lookups by evidence ID first place the record, which probes every group
  that holds records (a sensor record has the same key space). That costs
  about 45 microseconds per live group up to about 100 groups and then grows
  faster than the population. This path is not new, sensor records use it
  today, but HTTP groups add both groups and lookups to it.
- 256 slots, the reference configuration, hold at most 62 live HTTP groups
  (three slots each, eight reserved, and journal history takes slots). There
  the worst lookup is 3.6 ms and a single admission 8 ms.

Decision: at most 64 HTTP groups hold catalog rows at one time
(`store.MaxLiveHTTPGroups`; a group counts until its tombstones are retired
at the history horizon). At the bound no new HTTP group is opened. An
exchange that would need one is stored in the ordinary layout, which is
always correct, and counted (`population_full_records` in the admission
counters); the benchmark fails a grouped run in which that happens
(`TestHTTPGroupPopulationBoundKeepsFurtherExchangesOrdinary`). The bound is
on live groups, not slots, because the aged reference profile legitimately
configures 512 slots while holding far fewer groups. Raising the bound
needs the evidence-ID placement made independent of the number of groups
first; that is recorded as open work, not assumed. The reference workloads
run far below it: about ten live groups at a 10 s bucket with 60 s periods
and a 180 s history horizon, and about fourteen at a 300 s bucket with
one-hour periods.

Also noted: the configuration check that the retention window fits the
slots counts two slots a group. An HTTP group takes three and its tombstone
slot lives to the history horizon. An undersized catalog still refuses
admission atomically rather than overwriting anything, so this is a sizing
aid that is too lenient, not a safety defect; G-10 customer sizing must
count three.

## Found on the way (affect the ordinary layout too)

- **Journal recount after a restore.** Under the sealed runtime the journal
  is kept in groups, and only events before the group boundary have rows in
  the journal time index. The recount that follows a restore indexed every
  event. Validation then reported "journal time index differs from its
  counted events" for good, and the extra rows were never removed. The
  recount now indexes only events of the individual journal. Found by the
  restore test in the ordinary layout; fixed in the same change.
- **Preview with raw-expired baseline samples** (`45a53a3`): failed with an
  undocumented `evidence_expired`; now counted as indeterminate.
- **Eligibility in real gateway traffic.** In the restore test's traffic
  only 8 to 11 of 14 otherwise identical exchanges were admitted to groups;
  the rest stayed ordinary because their body was staged in an earlier
  transaction than their record. The benchmark's exchange mode groups every
  one. The share of real traffic that is eligible decides how much of any
  measured saving a deployment sees, and has to be measured (G-10 sizing);
  it is not established here.

## Cost gate on the implemented path: first aged pair (2026-11-14)

Two diagnostic runs on the dedicated host, no acceptance credit. Same source
commit `4ef4c67` (tree `324ea6b`), same PostgreSQL profile
(`capacity-4c8g-v2`), same aged reference workload (`mature-reserve`,
`one-hour-reserve-v1`: 765 sensor records/s and 100 HTTP exchanges/s of
4096+4096 bytes, 48 GiB dataset cap, 4 CPU / 8 GiB including PostgreSQL,
1,800 s measured). The only difference is the linker switch that admits
HTTP exchanges to evidence groups. Runs
`e11-aged-cost-ordinary-4ef4c67-a` (window 09:42:46 to 10:12:46 UTC by its
report) and `e11-aged-cost-grouped-4ef4c67-a` (07:47:02 to 08:17:02 UTC),
under `/var/lib/sentry-eval/qualification/` on the host. One run a side.
Checksums of their outputs and binaries are in
`docs/qualification/e11-runs/aged-cost-pair-20261114/`.

| | Ordinary | Grouped |
| --- | --- | --- |
| Harness result | pass | **fail** (reserve) |
| Records committed in the window | 865.5/s, none missing | 865.5/s, none missing |
| Receipt p95, HTTP / sensor | 125 / 91 ms | 126 / 93 ms |
| Escalations on time, p99 | 585 of 585, 253 ms | 587 of 587, 240 ms |
| Operator operations | 14,400 of 14,400 | 14,400 of 14,400 |
| Eligible exchanges grouped | none (by design) | 637,161 of 637,161, no fallback |
| **Writer held, total** | **1,723.0 s** (95.7%) | **1,695.8 s** (94.2%), 1.6% less |
| Writer held: ingest group commits | 874 s | 1,237 s |
| of which HTTP commit callbacks | 285 s | 566 s |
| Writer held: retention selection | 307 s | 2 s |
| Writer held: retention, other | 242 s | 277 s |
| Writer held: metadata | 149 s | 83 s |
| Writer held: archive | 133 s | 67 s (doing far less work, see below) |
| Sealed custody pending, start to end of window | 35,399 to 29,597 | 2,266,455 to 3,231,075 |
| Logical retirement, raw / derived (required 1,869,537) | 2,034,091 / 2,033,332 | 1,834,968 / 1,810,843 |
| Sensor members collected (required 1,653,537) | 1,832,666 | 1,600,918 |
| HTTP members collected, raw / derived (required 216,000) | not applicable | 234,112 / 210,706 |
| Protection refusals (a healthy run requires none) | 210 | 251 |
| Journal age overrun, maximum | 95 s | 107 s |

**The gate fails on this candidate.** The grouped run held the writer 1.6%
less, against the 15% required, and that 1.6% is not an efficiency gain: the
grouped run completed less work for it. It retired about 10% fewer records
(1,834,968 against 2,034,091), and its custody backlog grew by 964,620
members in the window while the ordinary run's did not grow, so it committed
archive custody for roughly 0.6 million members against the ordinary run's
1.56 million. Per unit of completed work the grouped candidate was the more
expensive of the two. It also made the run worse where the ordinary layout
is healthy: archive custody fell about an hour behind and
retirement stalled for six and a half minutes near the end of the window
waiting for it, which is what missed the reserve.

Where the saving went, from the same runs:

- Retention selection and deletion metadata did fall as designed (about 370 s
  less).
- Admitting an exchange to a group cost about 280 s more than committing it
  ordinarily. With about 190 live groups, every transaction that touched an
  HTTP namespace listed and decoded every group descriptor to learn which
  slots to look in, and asked the registry again for each namespace.
- The archiver read and decrypted the whole record again for each of its
  bodies and searched the live groups for it twice per body. HTTP members
  went through at well under the 100 a second arriving, and sensor members
  queue behind them in the same loop.

None of these is inherent in the layout. Corrected in `fce2d6e` (slots from
the catalog registry, one registry snapshot per write transaction, placed
single-transaction body reads for claimed members; searches of the live
groups while archiving 40 exchanges among 24 other groups went from 112 to
13). **The corrected candidate has not been measured.** Its comparison must
count completed work beside writer time: records committed, members whose
archive custody was committed, and records retired, each within the window,
with the pending stocks at both ends. A lower writer time with less work
done is a failure of the gate, as here. Until a pair of
runs on it exists, the gate stands as failed, the layout stays off by
default, and no saving is claimed. A rerun needs disk space on the host
that only removing earlier runs' retained database directories can
provide.

### Second pair, on the corrected candidate (2026-11-14)

Source `d3bdf91`, both sides with the declared protection profile (one-hour
horizon, 2,048 records / 128 MiB), predeclared rule: at least 15% less
writer time and at least as much completed work. To make room the owner had
the retained databases of the earlier runs B to E removed from the host
(recorded in `records/space-recovery-20261114.jsonl` there); their reports,
logs and manifests remain, but those database states cannot be replayed.

Grouped run `e11-aged-cost-grouped-d3bdf91-a`: the measured window completed
with every record committed, but the run **failed and has no summary**. The
harness's post-window scan of expired requests was refused a slot retired
under its snapshot (see "Open: a read that meets a slot retired under its
snapshot"). What follows is from its `measured-phase-diagnostic.json`, which
the harness marks `UNQUALIFIED_PENDING_FULL_ACCOUNTING`: receipts,
escalations and operator results were never assessed for this run.

| Measured window, grouped, corrected candidate | |
| --- | --- |
| Writer time (store counter, as in the first pair) | 1,665.3 s |
| Writer held, summed by class | 1,724.5 s |
| ingest group commits / of which HTTP commit callbacks | 1,223 s / 483 s |
| retention selection / retention other / metadata / archive | 0.4 / 203 / 89 / 133 s |
| Sealed custody pending, start to end | 56,568 to 81,658 |
| Records retired, raw and derived (required about 1.87 million) | 2,066,724 each |
| Retirement debt at the end, raw / derived due | 0 / 0 |
| Protected records at the start of the window (budget 2,048) | 1,240 |

The corrections did what they were for: the archive kept up, retirement
exceeded its reserve and left no debt. **The cost gate still fails, and no
control run is needed to say so.** Fifteen percent below the ordinary
layout's 1,723 s is 1,465 s; this run used 1,665 s, and it could not pass
against any ordinary result, because an ordinary run cannot hold the writer
for more than the 1,800 s of the window and 85% of that is 1,530 s.

What still costs: admitting exchanges to groups takes about 350 s more
writer time than committing them ordinarily (the search for an existing
transaction row across the HTTP groups 134 s, the record search 125 s
against 82 s, about 110 s more flushing because an exchange's rows go to
three slots, and half again as many commit transactions). That is about
what retention selection and metadata save.

**Outcome, by the rule agreed before the run:** the grouped HTTP layout
stays disabled and is not part of this release. It is functionally complete
enough to keep (admission, reads, sealed custody, retirement, protected
copies, backup and restore, with the bound on live groups), and the
remaining admission cost is the place to look if the 500 HTTP exchanges a
second engineering target needs it. The ordinary layout goes forward to
qualification. Its run on this source and protection profile
(`e11-aged-cost-ordinary-d3bdf91-a`) was started after the grouped result
was known; it is the first ordinary run under the declared profile, not a
control the gate decision depends on. It passed: writer time 1,721.5 s (so
the corrected grouped run used 3.3% less, by the same counter), retirement
2,045,458 against 1,869,534 required with no debt left, custody pending
29,010 to 22,103, and no protection refusals (1,207 then 1,176 records
protected against 2,048). Details, checksums and an independent-assessor
what-if are in `docs/qualification/e11-runs/aged-cost-pair-2-20261114/`.

Also learned from the pair:

- The ordinary layout on the current source passed every harness check in
  this case, with custody stable and retirement at 130% of input. The
  earlier ordinary runs on older source (C, D, E) showed custody debt
  growing. One run is not a qualification, and the 210 protection refusals
  remain; but the claim that the ordinary layout cannot keep up in the aged
  case does not hold for this source and needs re-examination before more
  is built on it.
- Protection refusals appear in every aged run because the reference
  configuration sets no incident protection horizon, so claims never expire
  and the budget fills after about 95 minutes. The benchmark can now set a
  horizon (`SENTRY_Q01_INCIDENT_PROTECTION_SECONDS`) and records the budget
  in use; a profile with a declared horizon and budget still has to be
  chosen and run (docs/incident-protection-lifecycle.md, "Capacity
  envelope").
- In the grouped run groups closed on their 64 MiB size bound, not on the
  300 s bucket: about 23,400 members a group, a sensor log group every 43 s.
  The number of live groups (about 190) is therefore several times what the
  bucket length suggests, which is what made per-group costs matter.

### Explained: the intermittent differential failures (2026-11-14)

`TestHTTPLayoutDifferentialExpiry` failed once in a full regression run.
Repeating it with more state captured found two separate causes, neither a
defect of the grouped layout.

1. **Archive segment deletion seen at different moments.** The retention
   status counts deletion intents by state. In the grouped layout a held
   exchange is kept as its own protected archive copy, so once the other
   members of its group have expired the group's segment has nothing left
   to keep and is deleted by an intent of kind `segment`. In the ordinary
   layout the held exchange is still in the shared segment, which stays.
   Depending on when the status was read, that one intent was absent, in
   flight (`dispatched: 1`) or finished (`done` one higher). This follows
   from the documented difference in how protected copies are archived. The
   comparison now waits until nothing is in flight, checks segment
   deletions on their own (none in the ordinary layout, at most one here),
   and compares record expiry without them.
2. **A gateway defect, in both layouts.** Two ordinary runs disagreed on
   `request_written` of an upstream attempt: one record said the request
   had not been written although it was written and answered 200. The
   gateway took the attempt record when the response arrived, and Go's HTTP
   client reports the outcome of the write slightly after the write. Fixed
   in `cf26e7b`: the attempt is settled when the record is finished.

After both changes all five differential tests passed 40 of 40 in each
pairing.

A third, separate failure: `TestProbeHeaderIsReservedAndFailedProbesNeverReachTheApplication`
failed once in a full run ("probe-body-expired-true: body received 0
forwarded 0") and passed 20, 30 and then 160 times in a row under parallel
load. The test required a refused probe's whole body to have been received.
Sentry answers a refused request at once and then drains its body within
bounds, and a client that already has the answer may stop sending (Go's
HTTP/2 client resets the stream), so the body is received whole or cut
short depending on timing. The probable cause is that timing; it was not
reproduced, so that is a judgement, not a finding. The test now checks the
guarantee instead of the timing: nothing of the body is forwarded, and the
record says truthfully whether it was received whole (complete, bounded
drain) or cut short (incomplete, with its termination). If it recurs, the
failure message names the termination. The first failure's evidence remains in
`docs/qualification/e11-runs/recovery-http-groups-20261114/attempt-1-one-differential-failure/`.

### Resolved: a read that meets a slot retired under its snapshot

Under the sealed runtime a read transaction is refused a group slot that
was retired after its snapshot began and before it first read from it
("native group snapshot expired"). The refusal is deliberate: it stops a
reader taking a collected slot for an empty one. A public read that met it
answered an internal error, and the corrected grouped aged run's harness
ended on it. Not specific to grouped HTTP.

`Store.View` now starts such a read over on a fresh snapshot, which sees the
slot retired (at most `maxReadAttempts`, 8, times; then the refusal is
returned, recognisable with `store.IsReadSnapshotExpired`). A backup
snapshot, whose callback copies outside its transaction, is never started
over; it holds the global pin that keeps every slot in place. Starting over
requires what `Store.Update` already required because PostgreSQL retries
writes: a callback must not carry anything over from an earlier run. Every
store transaction callback in the repository was reviewed for this and
about forty were changed to start from a clean state, including two that
would have gone wrong rather than merely duplicated output (a sealed
custody batch that refused a group it had already seen, and blob staging
that kept a per-blob error from the refused run).
`TestTransactionCallbacksStartOverCleanly` (internal/architecture) now
fails the build for accumulation into an outer variable without a reset in
a store transaction callback; it reads syntax only and is a guard, not a
proof. Tests: `TestReadIsStartedOverWhenASlotIsClosedUnderItsSnapshot` and
`TestReadRefusedEveryTimeReturnsTheRefusal` (both catalogs). Audit is
unaffected: a raw access writes its audit entry in its own write
transaction before the read, and the read itself has no effects to repeat.

## Gates

- A differential suite: every public read and event for the same input must
  be byte-identical between the ordinary and grouped paths, including
  expiry, holds, preservation, incidents and restart.
- Cost oracle on PostgreSQL: writer time and rows per exchange for admit,
  retire and collect, ordinary versus grouped. Reject the design if the
  grouped path does not remove at least 15% of whole-writer time on the
  reference mix, or if a time-range read regresses beyond its budget.
- The finite models for sealed custody extended to HTTP members. Done as a
  reference model of one group (`formal/sealed-custody/http_members.py`,
  exhaustive, six negative controls; its README section states what it does
  and does not cover). The existing sealed-custody reference models were
  rerun on this source and reproduce their recorded results. The TLC and
  TLAPS suites were not rerun for this change: no modelled protocol changed,
  and that is stated here rather than implied.
- Then the unchanged fresh and aged reference qualification.
