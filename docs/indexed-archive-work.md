# Indexed archive work: implementation contract

Status: experimental production candidate qualified for the recorded correctness scope at `7a3fe0d`. The first capacity comparison failed the fixed target; default admission is off.
Owner: Codex. Baseline cost: `cb07b56`, source-correctness prerequisite `de34114`.

The sealed namespace audit found 2,075,479 generic work-item/index mutations
out of 12,182,000 logical mutations in five measured minutes. Ingestion created
two jobs per record: archival and an initial pending-age timer. Their common
facts already exist in custody and its pending index. The target is fewer
persisted work copies and mutations while retaining full evidence and the same
publication, assurance, recovery and expiry semantics. Logical counts do not
establish physical IO savings or capacity.

## Representation and compatibility

- Add an explicit experimental archive setting, initially off. Qualify the real
  ingestion/archive/retention path in both modes; do not ship another isolated
  queue prototype as completion.
- Fence old writers before writing indexed-only work. The baseline schema is 13;
  schema 14 refuses incompatible downgrade. Opening an older
  catalog must not require an unbounded startup rewrite.
- Mark custody's dispatch representation explicitly: legacy queued work,
  indexed common work, or sparse queued retry. Missing fields mean legacy.
- Derive a compact pending-index value from authoritative custody dispatch,
  segment assignment and pending/overdue state, in the same transaction. Readers
  must safely handle older empty index values. An index value never authorizes
  a consequence without rechecking custody and current record state.
- Retain existing per-record jobs for legacy work, exceptional retries and
  explicit local/remote fault checks. Their due time, creation time, retry state
  and payload are real information. In particular, a re-enqueued skipped
  record's batch age can differ from custody's original queued time.
- Disabling new indexed admission must still drain already indexed work. Persist
  a feature marker and discover existing work independently of the current
  admission flag; do not strand old rows when configuration changes.

## Bulk archival

The archiver already has a fenced role, periodic scans and wakeups. Use the
committed pending index as its durable source for newly indexed, unassigned
records; no generic per-record archival job is needed for this common path.
Keep the existing queue path for legacy and sparse retry entries.

Bound scans and prefetches, preserve target/class grouping, record/byte limits
and maximum batch age. A cursor is a discovery aid, not deletion or publication
authority. Do not advance past a young, unsealed group in a way that loses its
age deadline. Assigned prefixes must not indefinitely hide later unassigned
work, and restart must rediscover outstanding work without a wakeup.

Claim membership and assign the segment in one transaction under the current
archiver lease. Recheck dispatch kind, unassigned/current custody, target/class,
record identity and lifecycle. Concurrently retired/reassigned members must not
be adopted from a stale scan. Create no empty or cross-scope segment. External
build/upload stays outside the transaction, with the existing exact-version,
durable-intent, uncertain-outcome and restart rules.

## Initial pending-age control

Use one durable sweep marker in a separate control queue/role, independent of
bulk archival and explicit fault-check work. New records can move its due time
earlier idempotently, but do not create a timer row per record. The marker carries
a bounded scan checkpoint. Update its progress, custody consequences and next
deadline atomically under its current lease and captured work snapshot.

Process only records still pending and past the current configured bound;
retention expiry is not a loss. Already overdue/assigned/legacy entries must not
cause infinite rescans or hide newly due input. Keep unfinished scan debt visible
and avoid starving explicit fault checks. Restart, lost wakeup and changes in
the pending set must leave a recoverable discovery path. An empty index may
sleep until the next bound; arrival brings an earlier deadline forward.

## Safety and tests required before enabling

- Preserve per-record receipts, same-commit global journal publication, exact
  bytes, IDs, safe projections, current policy/authority and assurance history.
- Keep worker/process fencing and `work.CheckItem`; a dispatcher snapshot is
  not current-domain authority. Never erase a replacement or refreshed request.
- Prove/test no lost discovery across enqueue, claim, completion, retry,
  retirement, pending-age transition, restart and rollback. Include bounded
  fairness, sparse exceptions and legacy/indexed coexistence.
- Verify actual old-writer refusal, upgrade with pending work, backup/restore
  during mixed representation, both catalogs, PostgreSQL serializable retries
  and three-writer races, local/S3-fixture faults and public clients.
- State formal assumptions and map the new protocol to implementation. Existing
  model counts do not automatically prove the indexed scheduler.
- Keep health's work units and record backlog truthful; expose the experimental
  scheduler mode without presenting one dispatcher as one pending record.

The first capacity comparison uses the same committed source with admission
mode off/on, identical measurement code, full byte mix, archive and metadata on,
4 CPU/8 GiB, horizons and strict guards. Verify complete capture, namespace
coverage, complete raw/derived expiry, metadata progress and physical footprint.
A positive short screen still needs repeated/control and sustained fresh/aged,
protected, recovery and 20% reserve qualification. Shared immutable-byte storage
and bounded archive/handle/audit/incident/authority history remain required work;
this candidate does not redefine the full goal around queue savings alone.


## Implementation checkpoint

Schema 14 fences writers without indexed discovery. Producer hooks write the
custody representation, typed index and one shared control marker atomically.
Bulk scan, current-state checks, claim and durable cursor update use one catalogue
transaction; producers read/rewind that cursor in their commit. New input also
revisits deferred groups that may now be full. A resolved deferred anchor is
rewound and replaced, not retained indefinitely. Sparse retries retain generic
jobs and their real creation/due times. Existing indexed state drains after the
admission setting is disabled.

The new finite model passes 16 checks:8,435,610distinct states in the positive
case, 11 unsafe variants and 4 reachability witnesses. It exposed an old deferred
deadline undoing an earlier-arrival rewind; the production regression reproduced
it, and both model and Go now clamp revisits backward. This is bounded model
checking, not an unbounded proof or general Go refinement. A three-entry config
is present but has not been checked.

The pinned TLC tool verified. The current TLAPS prerelease download failed its
pinned digest and was not used; its pinned asset ID returns404. Prior scoped
proof results remain historical; no new theorem or full proof replay is claimed.
The lock was not relaxed to accept the mismatching bundle. A subsequent separately
reviewed replacement tool pin and full 142-case / 861-obligation replay are recorded
in the qualification report; the indexed model still has no inductive theorem.

Initial integration passed; a broader indexed PostgreSQL race run found a
confirmed-loss timeout caused by failing to reconsider a young group when a
second member arrived. The unchanged loss/recovery test passes after correction.
A stronger restart test found skipped records had not been tagged as sparse
retry; corrected classification preserves both backoff and new batch age. Final indexed integration/race runs and seven code fault controls now pass
on both catalogs. The full-byte off/on performance comparison remains required
before any capacity acceptance.


## Model correspondence and limits

`IndexedWork.tla` models routing entries, not raw evidence bytes. Its positive
configuration has two entries, two worker roles and one entry per scan page.
Time and lease changes are finite; record admission can move queue time backward.
The implementation does not depend on that two-entry bound. The checked model
is evidence for the listed transitions, not a cutoff theorem for arbitrary
catalog sizes or a proof of Go, PostgreSQL, filesystem or network behavior.

| Model boundary | Production boundary and concrete regression |
| --- | --- |
| `Admit` plus cursor rewind | `enqueueInitial` writes routing state and reads/rewinds the durable cursor in the producer transaction. Earlier-arrival and actual overlapping PostgreSQL serialization-retry tests cover publication conflicts. |
| Atomic `Bulk`/`PublishPage` | `sealIndexedDue` scans, rechecks current custody/record facts, claims same-scope members and writes the cursor in one transaction under the current lease. The split-cursor unsafe model is rejected. |
| Deferred discovery coverage | Young groups retain an earliest anchor; admission revisits it when a new member can fill the group. Expired/resolved anchors rewind coverage. A deadline revisit never advances over a producer rewind. The model counterexample was reproduced as a Go failure before correction. |
| `Retry`/`Queued` | Skipped or conflicting records change to sparse retry dispatch and retain a real queued job with its own creation time and backoff. A restart regression checks that indexed discovery cannot bypass either deadline. |
| Sticky `Toggle` | Persisted feature marker enables discovery/control after new admission is disabled. Restart plus mixed legacy/indexed tests show both paths drain. |
| `Timer` | Independent control lease and shared marker publish only pending-to-overdue transitions; they never infer loss. Bounded multi-page restart tests keep pending debt recoverable. |
| `Retire`/`Clean` | Current record tombstones exclude retired members from new segments. Assigned/uncommitted records retain pending custody. Exact-version external deletion and protection safety remain obligations of the existing custody/retention protocol. |
| `Takeover`/`Acquire` | Current durable lease is checked within both consequence transactions. Deliberately removing the bulk check makes the Go stale-membership regression fail on both catalogs. |

The full-byte public smoke predates the final corrections and is retained as
intermediate evidence only. Its namespace observer saw no common per-record
queue puts. Actual throughput and physical storage savings remain unmeasured for
this candidate. A finite safety model, reachability witnesses and successful
crash/retry tests do not establish unconditional progress or wall-clock deadlines.

## Reproducing predecessor checks

The retained `indexed-work/predecessor/` evidence holds helper source text and
hashes. In a separate checkout of `c04bc81652c717d1f284b4918a416a211f60f266`,
copy each helper into its own `cmd/schema13probe/main.go` or
`cmd/schema13state/main.go` and build it with Go 1.27.3. These helpers link actual
schema 13 store/archive code; changing a version field in a new catalog is not
the upgrade test. Set `SENTRY_SCHEMA13_WRITER_PROBE` and
`SENTRY_SCHEMA13_CREATE_PROBE` to those executable paths when running the new
archive tests. Actual old-state creation is bbolt; predecessor refusal is also
exercised with a PostgreSQL catalog. Mixed-representation backup/restore tests
run under either configured source catalog.


## First full-workload screen

The same-binary off/on pair is complete and sealed. Common queue mutations fell
99.55 percent, but complete expiry measured 543.8/s and 519.8/s against 860.5/s and
861.1/s becoming eligible. Both writers remained about 98.5 percent occupied;
metadata retirement stayed below input. Full capture was accounted for. This
candidate is not a capacity solution and remains off by default. The comparison
and profiles are retained in the qualification report; no sustained/repeated,
aged or physical-growth acceptance is claimed.
