# Indexed archive work: implementation contract

Status: selected production candidate; implementation and qualification are open.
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
- Fence old writers before writing indexed-only work. The current schema is 13;
  the next writer version must refuse incompatible downgrade. Opening an older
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
