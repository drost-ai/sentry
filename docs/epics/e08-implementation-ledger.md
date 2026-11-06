# E08 implementation ledger

This epic is in progress. No throughput or product acceptance is claimed by the checkpoints below. The isolated branch is `codex/e08-group-retirement`; the earlier shared-collection experiment is preserved in the other worktree.

Implemented checkpoints:

- `291434d`: native bbolt/PostgreSQL groups, stable snapshot export, Store overlay/savepoints/read merging, slot identity and reader/backup-gated physical collection.
- `98bbe00`: actual grouped sensor admission, transactional source/custody summaries, per-owner exceptions, raw/derived retirement, archive associations and backup payload checks.
- `fe7c98b`: group safety model, nine negative controls, three witnesses and 19 selected proof obligations. It is not a full inductive or Go/SQL refinement proof.
- Current work: independent journal groups, exact versioned custody frames, indivisible detector checkpoints, post-publication retention anchoring, control slot reserves, due-only maintenance, group-aware policy planning, copy-origin ownership/budget continuity, physical-operation telemetry and complete native storage accounting in the benchmark.

Evidence retained under `docs/qualification/e08-runs/` is checkpoint-specific. Newer focused runs are being collected before the next checkpoint. The N1000/N10000 coordinator gate passed on bbolt and PostgreSQL with the same 23 Store read requests and16 buffered key changes; native request counts also stayed flat. Physical cleanup is separate and is included in writer telemetry. The wider affected-package race run at the earlier lifecycle checkpoint passed; that result does not cover later edits.

The public API journey on current grouped code passed: source/credential/epoch, real archive proof, two raw-hold owners, release of one owner, settlement, scheduled raw/derived expiry and physical collection, exact custody events, merged exception queries, platform restart and replay fencing. The journey advances a mock clock and proves no latency objective.

Open implementation/verification obligations:

- Full current-source normal/race/PostgreSQL/backup/migration/client suites and implementation negative controls. Re-run the complete coordinator gate after subsequent changes, including planning/scheduling/resource costs.
- Raw archived exceptions currently retain their original shared remote segment. Independent protected re-archival is needed before claiming that one raw hold cannot pin unrelated bytes in that segment. Local native groups already extract exact exceptions. Derived-only citations do not require raw retention. This must remain visible in protection/resource qualification.
- Archive-resource GC currently uses the established per-segment member fallback for mixed HTTP/sensor segments. Account for its full reads/CPU; batch protection reads. If the whole-lifecycle cost gate finds member work here, split immutable membership from the small GC header and keep exact legacy/protected subsets. A fast local retirement alone is insufficient.
- Privacy findings DA01/DA03 are implemented and verified: sealed version-fenced checkpoints and complete logical spool accounting. Sensitive matching-literal ownership is committed and passes affected race/PostgreSQL tests; final lifecycle review remains open under BR10.
- Customer profile/configuration, group history/retained-ID messages, health/pressure reporting, backup/restore transition cases and durable due-index upgrade validation remain to finish.
- Final capacity: unchanged100HTTP/s4KiB request+response plus~765sensors/s,4CPU8GiB, archive/operational reads/protected subset; actual receiptp95<=500ms, escalation<=2s, complete expiry20%reserve, bounded ordinary logical/physical growth; repeated fresh/aged >=30minute/twohistorycycle runs and recovery/fault evidence. Provider/native/release qualifications remain separate.

Dedicated VPS screens are recorded under `docs/qualification/e08-runs/screens/`. The short ingest-4 case met actual receipt and escalation latency at full load, but mixed-1 and mixed-2 failed sustained retention. Mixed-2 accounted for every offer yet retained an increasing backlog; no capacity acceptance follows. Subsequent real PostgreSQL diagnostics reproduced cached generic plans searching every provisioned group partition, and a correction is under verification. The old `fv-collector-20261106i` is terminal exit1 with incomplete accounting; its historical launch record's running label is stale and must never be treated as live or successful.
