# E09: sustained custody recovery

Canonical epic #1313. Codex owns research, product, engineering, formal assurance and implementation. E08 remains open; this recovery work supplies its missing engineering and qualification evidence.

The failed long run exhausted physical group capacity after archive custody lag. Global lookup/scan fan-out increased writer cost; the fixture skipped refused batches and froze settlement. Per-member overdue work, global collection coordination, unnecessary journal slot admission and lifecycle error propagation amplify the problem. The failed artifacts remain evidence, not a successful capacity claim.

## Required guarantees

Preserve every captured record and retained byte, stable identity and exact duplicate/conflict behavior, current authority/source/protection/custody/consumer/replay checks, and same-commit global journal/state/receipts. No artificial loss declaration may manufacture settlement progress. Unknown or incomplete routing metadata cannot exclude storage. Restore history and group generation fence references. Do not assume kind-local groups share an admission bucket or source sequences are contiguous. Membership filters and source/bucket indexing require explicit completeness/mutation/rollback/restore arguments before exclusion is enabled.

## Tickets

| Ticket | Board | Objective |
| --- | --- | --- |
| CR-01 | #1314 | Instrument custody, slots, queries and delivery over time |
| CR-02 | #1315 | Deliver benchmark sensor records through a faithful bounded outbox |
| CR-03 | #1316 | Reserve actual slot growth and preserve lifecycle progress |
| CR-04 | #1317 | Specify and model source/admission routing completeness |
| CR-05 | #1318 | Preserve synchronous global identity integrity with bounded discovery |
| CR-06 | #1319 | Carry validated group references through custody and archive |
| CR-07 | #1320 | Represent overdue custody without per-member amplification |
| CR-08 | #1321 | Scope reader pins and coordinate collectors safely |
| CR-09 | #1322 | Isolate stalled sources and size group capacity honestly |
| CR-10 | #1323 | Migrate and fence routing across backup and restore |
| CR-11 | #1324 | Gate safety and cost as live groups grow |
| CR-12 | #1325 | Qualify sustained fresh and aged custody recovery |
| CR-13 | #1326 | Integrate recovery into the deployable platform and review acceptance |
| CR-14 | #1327 | Fence snapshot readers across PostgreSQL owner handoff |
| CR-15 | #1328 | Qualify operator reads and raw protection under full reference load |
| CR-16 | #1329 | Bound mature journal lookup plans and measure complete windows |
| CR-17 | #1330 | Publish native sensor custody through authenticated segment state; first gate is complete-frame publication with ordinary rows |

## First implementation checkpoint

CR-01 adds bounded per-interval writer query classes/states, explicit failed/unclassified samples and live group/slot/blocker observations. It reuses existing activity samples without storing SQL or payloads. Group descriptor and service samples are closely bracketed, not one atomic observation. Statement-planning, CPU and delivery measurements and their observer-overhead controls remain part of this ticket.

CR-02 uses the actual encrypted production sensor spool through the generator's capture and delivery paths. Parent registration and independent accounting use the persisted spool epoch. Allocation checkpoints commit with capture, pending records recover after reopen, and transient refusals retain stable records. Settlement uses the production outbox's contiguous terminal prefix; loss declarations are forbidden. Overflow/permanent failure fails the fixture explicitly with pending evidence retained, and delivery cancellation fits inside the total parent drain deadline. Full package races and a real subprocess/public-API PostgreSQL smoke pass; a real API503/recovery journey closes both source prefixes without dropped records. Hard-process-kill and overflow controls now pass, including committed-but-lost receipt replay and recovered independent offer accounting. Sustained overload and final overhead qualification remain required. No sustained capacity pass is claimed.

CR-03 moves native-slot admission to actual journal allocation. An HTTP record may append to an existing journal without reserving a slot it does not use. A new journal allocation still preserves the control reserve; producer byte limits and control exhaustion behavior remain intact. A real failing-before/passing-after Store regression covers both reuse and rotation. Native transactional capacity accounting, classified contention isolation and durable settlement wakes now pass component/integration races on both backends. Full capacity qualification remains required.

## Qualification

Unchanged full100HTTP exchanges/s with4KiB request AND response plus765nominal sensors/s,4CPU/8GiB including PostgreSQL, archival/operational reads/protected examples. Require actual receiptp95<=500ms, committed escalation<=2s, raw AND derived20%reserve/debt drain and bounded ordinary logical/physical/index/journal growth. Add growing-live-group8->128cost gates, normal interleaving, overlaps/fragmentation, source stalls, failed commits, restart/restore and meaningful guard-removal controls before repeated long fresh/aged qualification. Include indexing/filter maintenance, CPU, bytes and physical work; no hidden relocation of costs.

No throughput or full implementation theorem is claimed by these first component tests. Preserve all previous failures. operator delegated autonomous control of dedicated Sentry VPS192.0.2.10 on2026-11-08, including routine cleanup without further approval prompts; note#1331 records the instruction. Strict qualification guards and evidence preservation still apply. No example-app/Aurora/AWS/EKS, main merge/push or public release is inferred.

