# E08: group retirement and sustained evidence capacity

Owner: Codex. Canonical epic #1282; BR-01..BR-13 are #1283..#1295. Implementation branch `codex/e08-group-retirement`, isolated from the prior unfinished batch experiment. No merge/push/release is authorized by this epic.

## Product contract

Grouped mode is explicit, capability-advertised and writer-version fenced. Initial admission covers all configured sensor kinds, preserving every normalized record and retained byte. HTTP keeps its established receipt/capture behavior and participates in the full qualification load. Existing data and installations retain their configured observed-time policies. New grouped mode never silently changes a legacy record's retention clock.

Grouping uses monotonically issued admission epochs, not source occurrence/observation time. Publication preserves those source clocks separately. A group's membership becomes immutable when sealed; late first arrivals go to a currently open group, even after wall-clock rollback. A duplicate returns the original receipt and cannot refresh retention. Sealing waits for earlier admissions to serialize and records a retention anchor after their publication. Expiry is no earlier than `sealed_at + configured period`; the allowed additional ordinary retention is the configured bucket width plus measured sealing/cleanup debt. Clock assumptions and unhealthy backlog are reported, not hidden.

Raw, derived/ID lookup, journal replay, group summaries/audit and protected evidence have independent lifetimes. Every enabled class requires finite raw and derived periods with derived >= raw; the new-install plan requires explicit values. No invented production sizing preset or default keep-all is advertised as qualified. The reference fixture keeps its declared 60-second raw/derived windows and ten-minute journal; accelerated retention is test-only. Production profile validation bounds live group/partition cardinality and refuses unsafe capacity configurations before admission.

Exact raw/derived reads and opaque-ID lookup work while their corresponding retained data exists. After an opaque-ID mapping is gone, the answer is "not found within retained history" without claiming the identifier ever existed or expired at a particular time. Identity-based replay still uses durable producer epoch settlement floors. A floor is not a fabricated durability receipt or proof of exact historical membership. Group summaries retain counts and explicitly labeled source bounds; exact per-record history is only promised inside its supported horizon. Legacy historical APIs retain their established formats.

Protected data has per-owner references and explicit byte/count budgets. Releasing one owner cannot remove another's hold/citation/claim. Existing protection is never erased because a new budget is exceeded. New protected work can be refused with a truthful budget diagnostic. Protected growth is separate from ordinary retained-history growth.

## Storage and state protocol

Retirement groups, archive segments, backend physical units and journal segments have distinct identifiers and bounded mappings. The catalog gains grouped storage, atomic logical retirement and exact physical disposal. PostgreSQL groups are physically isolated so their data and local indexes can be removed without per-record DELETE/vacuum. Runtime gets only validated owner-defined group functions, not broad DDL authority. bbolt preserves the same transaction/snapshot semantics; physical page reclamation cost is measured separately and is not called constant time.

The common path is OPEN -> SEALED -> RAW_RETIRED -> DERIVED_RETIRED -> HISTORY_RETIRED. Each transition checks current group version/owner/policy, source and mandatory-consumer fences and group-level dependency summaries. Group membership is implicit in storage placement. No extra per-record membership outbox, ordinary deletion intent, receipt, tombstone or cleanup alias is created merely to expire an ordinary member.

Holds, citations, preservation and unfinished custody/work register their exact owner/member exceptions with the group in the same transaction as the protected operation. Retirement races on that current group record. The operation either protects available data before retirement or reports too-late/expired; success must never reference lost data. Legacy protection backfill must establish complete ownership before fast retirement is eligible. Raw protection and derived citation history are distinguished so a citation does not implicitly retain every raw byte forever.

Protected members are copied/rebound into exception storage before a group's ordinary physical units retire. Cost may scale with exceptions and their bytes. One protected member cannot pin all unrelated expired data. Current views/scans merge exception and group data without duplicate identities.

Logical retirement is atomic with current metadata and its event. External unlink is never inside a retryable database callback. Physical deletion has durable intent, exact identity, reader/backup pins, directory/version confirmation and restart/restore reconciliation. A failed or partial effect is pending, not successful reclamation. Backend transactional physical operations can be used where their lock/cost protocol is verified.

Journal replay retains its global ordered sequence and same-commit state/event publication. Journal storage is segmented independently and pruned behind protected checkpoints and the declared external history floor. Sensor custody can notify an exact group/segment membership through an explicit versioned event; incident assurance and revalidation still observe every relevant change. An event cannot point at membership data already reclaimed inside its replay horizon.

## Gates

1. Executable safety models, selected proofs and real transaction races cover owner takeover, register/release versus retirement, policy change, settlement/restore, partial physical effects, old readers and backup. Every model assumption is explicit; no Go/SQL/OS refinement or deadline theorem is inferred from tests.
2. At fixed exceptions/resources, compare N and10N ordinary members. Serialized retirement operations/backend reads/keys do not contain a per-member loop. Include group creation/sealing, exception maintenance, notification/index work and physical page/byte work in the full-lifecycle accounting.
3. Both-backend normal/race/mixed-format/backup/query/independent-client tests pass; meaningful guard-removal controls fail. Frozen checks never use a concurrently edited source tree.
4. Dedicated authorized VPS qualification uses unchanged full100HTTP/s with4KiB request and response plus~765sensor records/s,4CPU8GiB, archive, operational reads and protected subset. Actual durable receipt p95<=500ms, committed escalation<=2s. Complete raw AND derived expiry has20%reserve and drains debt; ordinary metadata/index/journal AND physical bytes remain bounded.
5. Repeated comparisons/control, >=30minutes and two configured history cycles, fresh AND aged working set larger than memory, overload/bursts/restart/restore and protected exceptions. Failed or incomplete observers are not capacity passes. Native/EKS/provider/legal/release qualifications remain separate.

Privacy repairs from DA-01/02/03 are independent correctness work, with their own tests and no throughput claim. Final acceptance maps every gate to committed source and evidence. A prototype, a fast call hiding per-row work, or reduced key count is insufficient.

## Implementation checkpoints

- `291434d`: native storage/overlay foundation and initial N/10N primitive gate. This does not qualify the complete lifecycle.
- Grouped sensor admission, independent protection owners, raw/derived retirement, archive segment summaries and snapshot verification are under implementation. The wider race suites and native/aged/throughput gates remain required.
- Group model (`formal/groups/README.md`), with [retained results](../qualification/e08-runs/group-formal/results.json): bounded model, negative controls and selected proof obligations passed; no full Go/SQL refinement or deadline theorem is claimed.

Grouped mode caps archive segment membership at256records by default (`archive_max_records`,1..4096), taking the smaller bound when the archive configuration already asks for fewer. Every record and byte is retained; smaller segments trade more archive objects for shorter atomic custody-publication holds. The effective archive configuration is reported and qualified, and a different bound requires its own performance evidence. The first reference fixture requested4096records per archive segment and produced a925ms writer hold even before expiry; this packaging bound addresses that measured tail without splitting a segment's commitment into partially published chunks.
