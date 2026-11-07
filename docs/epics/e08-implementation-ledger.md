# E08 implementation ledger

E08 remains in progress. No sustained capacity, whole-product acceptance, public release or provider qualification is claimed. The isolated branch is `codex/e08-group-retirement`; earlier uncommitted experiments in the other worktree are preserved.

## Implemented and verified

- Native bbolt groups and PostgreSQL reusable physical slots, namespace registry, exact generations, overlay/savepoint merging, reader/backup-gated disposal, consistent virtual export/restore and owned-destination wipe.
- Actual sensor admission with immutable membership and post-publication retention anchor; raw/derived/source/consumer/custody fences; exact independent protection owners, budgets and authenticated local exception extraction.
- Independent native journal groups, global same-commit ordering, exact bounded versioned custody frames and indivisible detector checkpoints. No later-numbered partition outbox replaces receipts.
- Isolated remote raw-protected copies (`65028c4`): retain original commitment through replacement proof; publish exact segment/version together only under current source/reservation/owner/lease; recover conflict/restart/stale work and cancel unpublished copies into durable collection. The public journey removes the shared original and reads the held replacement after local eviction/restart.
- Durable final-custody wake (`bfba153`), current resource-history/reference boundary (`159e834`) and authenticated sparse mixed-segment collection (`6eaf2da`). Exact successful deletion, active work, native metadata, aggregate legacy references and current configured history protect metadata retirement. Referenced headers keep required version facts while completed member/key/upload scratch disappears. Older data has bounded backfill and conservative fallbacks.
- Privacy fixes: version-fenced AEAD sensor checkpoints and correct all-class logical spool accounting/recovery; exact retained-feature/active-request matching-literal owners, bounded legacy backfill and valid operator-restore handling. Archive ownership dependency reads are batched across ingestion and both expiry paths (`5f597f0`); original read-budget tests pass unchanged.
- Reviewable customer grouped-retention configuration, release compatibility fence, explicit seal clock, plan drift binding, bounded pressure health and truthful expired/unknown opaque-ID answers.
- Decoded transaction cache (`ad08c12`): detached structures, owned raw snapshots, current-value/rollback checks, dynamic expiry and an encoded-snapshot budget. In-place raw mutation regression caught the initial alias and is retained.

The native coordinator at 1,000 and 10,000 members with one fixed protected exception has the same 23 Store reads and 16 buffered changes on both backends; native request counts stay flat. Physical cost is measured separately. This is not a whole-lifecycle or capacity theorem. The [assurance map](e08-assurance.md) and evidence under `docs/qualification/e08-runs/` state scope and limits.

The pinned group model explores 49,858 states, checks nine guard-removal controls, three witnesses and 19 selected obligations. The resource-history bounded model checks complete backfill, native/legacy references, active work and current horizon, with five negative controls. These are scoped model results, not a complete inductive, Go/SQL, storage-engine or deadline proof. Current whole-module normal tests, complete affected race suites, focused PostgreSQL checks and the pinned vulnerability/source-history exclusion scans pass at the recorded checkpoints. Later changes require matching evidence.

## Capacity evidence

Short ingest-4 met its fresh ingestion latency gates. Mixed screens 1–8 failed capacity; evidence is retained individually. Mixed-1 had incomplete delivery/observation and must never be called loss-free. Mixed-2–8 fully account for measured offers, but do not establish spare capacity. Within the original 4 CPU/8 GiB limits and full workload, recent expiry rates were 363, 497, 564, 525, 565 and 792 records/s against about 861 arriving/s. Mixed-8 actual p95 was HTTP 632 ms (fail), sensor 284 ms (pass) and escalation 706 ms (pass), with no capture gaps. Targets remain HTTP/sensor ≤500 ms, escalation ≤2 s, expiry with 20% reserve and debt drain.

A bounded sequential writer-mode comparison at `5f597f0` uses identical source, workload and limits with the corrected ownership batching. It does not enable the experimental mode by default. Earlier three-lane correctness failures were read-budget regressions reproducible in one writer; both original tests now pass unchanged. The comparison must earn a result from latency, throughput, retries, actual overlap and complete accounting.

## Required remaining work

- Actual archive-resource N-to-10N cost evidence including signed member bytes/CPU, creation, sealing, exceptions and physical effects; current partial-copy/resource/native backup/restore and migration assurance.
- Operator runbooks and bounded recovery for the archive conflict budget; visible deliberate protection/authority/audit history budgets and footprint. No silent audit/history deletion or loss of forensic inputs.
- Repeated reserve and at least 30-minute/two-history-cycle measurements on fresh and genuinely aged catalogs exceeding assigned memory, with all maintenance and operational reads active, overload/burst/debt recovery and worker/restart/restore faults. Qualify actual durable completion, not before-commit timestamps. Neither short screens nor smaller bookkeeping counts discharge this.
- Final current-source compatibility/race/PostgreSQL/fuzz/vulnerability/exclusion checks, implementation/model mapping and lead review. E03/E05/provider/release work stays separately open.

Only the dedicated Sentry VPS is used. example-app/Aurora/AWS/EKS are outside scope. Preserve all run directories and existing resources; no cleanup, merge, push or publication follows from this epic. The old `fv-collector-20261106i` is terminal failed and must never be restarted from its stale historical launch label.
