# ADR: sealed-group native custody

Status: implementation and qualification in progress. The explicit `sealed-v1`
runtime is available for engineering qualification. No capacity, support-tuple
or whole-program proof is claimed.
Owner: Codex. Epic E10 #1337, tickets SCG-01 to SCG-14.
Current results and unresolved gates are in the
[qualification record](qualification/e10-sealed-group-custody.md).

## Problem and evidence

Ordinary native custody currently creates custody and pending keys at admission,
rewrites them during claim, then rewrites/deletes them at publication. The
shared writer also pays current-state checks and merged pending scans. Query
experiments did not demonstrate sustained capacity. Their failed results stay
in the E09 qualification evidence.

An isolated, unshippable erasure oracle removes this work while retaining input
capture, paid sealed-key discovery, merge/packing, real archive objects and
manifest proof, and complete custody frames. Six zero-debt PostgreSQL pairs
showed a 30.25% median backend-held reduction. Larger single-pair pilots showed
19.2% and 24.7%. Omitted protection, member validation, API resolution, recovery
and migration costs make these optimistic sensitivities, not product results.

## Representation

Store schema29 and PostgreSQL schema12 fence incompatible prior writers.
SQL12 is an explicit protocol fence with no table-layout change. A real SQL11
predecessor otherwise acquired ownership before discovering Store29; the SQL
fence makes it refuse before ownership changes. Existing SQL migration9 uses
the same protocol-version mechanism.
A signed catalog boundary records the group sequence through which unsigned
legacy descriptors are allowed. Every subsequently created group has a signed
immutable identity, including legacy-mode new groups. This prevents deleting a
new group's mode marker from silently converting it into legacy semantics.

The identity binds version, original catalog, a random admission nonce, mode,
archive class, logical ID, target, kind and UTC opening observation. The signed catalog origin must match the containing catalog; a supported restore
keeps that catalog identity while changing preparation history. A signature
from another catalog sharing the key cannot change a group's stored mode. Mutable
counters and current physical placement are not part of that immutable identity.
Identity and group-summary caches return detached metadata.

`sealed-v1` selects structural custody for new groups. Mode and class changes
close the current open group before creating another; no backfill interprets
old groups as structural. Disabling new admission does not change stored mode.
Archive-disabled/local-only groups and required old-format rows keep their
meaning. The platform requires `custody_runtime: "sealed-v1"`, explicit grouped
retention, metadata/journal budgets, indexed archive settings and a single-writer
PostgreSQL catalog. New sealed admission also requires the configured class and
overdue bound to match the archive. The installer binds this selection to
`sealed_group_custody_runtime_v1` in the selected release. Omitting the runtime
refuses a catalog that has ever required sealed readers, even after new sealed
admission is disabled. The runtime enables scoped native collection and the
existing complete-frame publication path; query-only v3 remains separate.

New structural records receive a one-based immutable ordinal in their existing
record row. Point lookup therefore gives group and ordinal without a separate
per-record locator. The record's transaction observation is the versioned
admission/queued clock; it is not actual durable-commit completion. Receipt
latency continues to use consumed acknowledgements. Opening/sealing clocks do
not replace individual admission observations.

## Membership and claims

Before closure, admission owns the next ordinal and commits record identity,
digest and ordinal together. A committed sealing barrier prevents late joins.
The seal authenticates complete canonical membership pages: exact ordinals,
IDs, immutable scope/digest/size facts and admission observations. Counts,
producer min/max bounds, Bloom summaries and opaque-ID ordering are not exact
membership proofs. Value-only mutation must also be detectable, not just key
changes. Supported base writes after seal are forbidden; any allowed sparse
change invalidates the relevant publication version. Storage-level revision
tracking or an equivalent authenticated mutation fence covers bypass paths.

Claims reserve disjoint ordinal slices linked to this sealed root. Group cursor,
claim owner/generation, exact coverage, segment and durable work commit in one
serializable transaction. Independent small cursor/counter keys avoid rewriting
a large descriptor per member. Pack across groups only within immutable
class/target, at most 256 records and within the real byte bound. A blocked group
must not prevent unrelated ready work.

Authenticated coverage also counts unfinished assignments, including a grant
whose active member set became empty through sparse materialization. Only its
first successful publication or cancellation decrements that count. Derived
proof cannot retire while a grant remains unfinished. Authentic old states
without the counter reconstruct it from every authenticated allocated cell;
absence or a missing cell never supplies zero. Conversion and other pending
proof writes commit before a later transaction retires their derived slot.
Raw-retired groups still permit exact cancellation and stopped restore recovery,
without reopening native admission queues. Old proof already discarded by an
older writer cannot be synthesized by this conversion.

Sealed-only discovery introduces eligibility delay. Every test and status report
includes that delay and all open/young debt. Profiles whose bucket/closure delay
cannot satisfy their declared archive bound must be rejected. No benchmark may
move the clock, reset queue age or withhold the old path's publication opportunity
to hide this difference.

## Publication and sparse ownership

The durable base partition is exact and disjoint: unclaimed, exclusively claimed,
committed or explicitly materialized/excluded. Scalar counts summarize that
partition and cannot prove it. Committed plus excluded count equals membership
only when authenticated coverage proves no overlap and no hole.

The builder reads and verifies every payload and exact archive object/manifest
version. Publication rechecks current writer lease/history and claim, sealed
proof and exception/disposition versions. All facts skipped by member-level
reads must be immutable or covered by those bounded invalidation checks.

Coverage, group counters, complete 16-change custody frames, maximum journal
dependencies and the terminal segment commit atomically. The existing segment
work and active marker then represent durable local-staging cleanup, rather
than further custody publication. They remain until a current owner removes
and syncs the exact scratch files and commits completion. Cleanup batches at
most 16 terminal items: one transaction validates every captured work item and
terminal segment, exact unlinks run outside the writer, and one directory
barrier precedes a second transaction that revalidates every input and completes
the batch atomically. A partial unlink or barrier failure completes no item
from that failed attempt; a later healthy sub-batch may complete;
retrying an already absent file still pays the barrier. New native and indexed
segments share this cleanup before a successful archive Step returns. Frames retain exact
IDs, revisions, transitions, event order and versioned timestamp semantics.
Failed or ambiguous outcomes get no completion credit; retry is idempotent.
The Step-local collector captures only successfully observed terminal work; it
never advances a newly failed segment during final cleanup. Cancellation before
cleanup returns an error and leaves the durable obligations for a later owner.
Header publication is last, or uses an explicit old-state view, so same-transaction
legacy hooks cannot observe a premature synthetic commitment.

Explicit per-record exceptions always win. Materialization copies the effective
prior history, not an invented pending default. Holds, citations and preservation
retain independent owner sets and raw versus metadata-only requirements.
Protection, requeue, raw exclusion, skipped members and supersession modify the
same bounded conflict version. Old claim A cannot steal or requeue B's members.
Reference transfer and legacy counts precede exclusion in the same transaction.
Unknown IO/key failure never proves loss.

## Resolution, reclamation and restore

One authoritative resolver serves custody APIs, projections, action/grant checks,
retention, eviction, reconciliation, validation and export. Stored mode selects
it. An explicit malformed override, missing required old row or missing structural
proof is an integrity failure. Missing state alone never enables the new mode.

Raw retirement requires no unresolved native coverage plus the existing policy
and protection checks. Source and consumer floors still gate derived retirement.
Sparse protected records are prepared in bounded commits before raw retirement.
A metadata-only verified copy and its raw expiry commit together in one bounded
preparation transaction. That transaction reloads owners after materialization
callbacks and rechecks protection and policy after authorization. Ordinary cleanup
continues to honor every remaining metadata owner after extraction. The later
final group transition rechecks the sealed base and current protection. This
keeps the record-override fence intact and counts each record's expiry once.
Coverage and indexes drop with their group; physical file deletion remains a
recoverable, ownership-fenced protocol. Membership/history proofs survive every
live derived member, claim, exception and backup dependent. Existing segment
compaction must not erase those proofs prematurely.

A sealed group's descriptor also survives delayed remote deletion while any
exact archive segment/group reference remains. Local slot collection and the
history horizon alone cannot discard the retirement facts needed by the
remote collector. Resource-history cleanup may release those references while
the descriptor is present; afterward group-history cleanup can remove it.

Restart recovery also repairs older canonical terminal staging files whose
catalog identity remains known. It reads and repairs at most64 entries per
batch, keeping unknown files and symlinks. Total startup work still depends on
directory size. Local cleanup failure remains durable work and cannot silently
erase its retry obligation; custody is already committed and is not republished.

A verified native upload whose grants are cancelled can receive an authenticated
unpublished disposition in that same cancellation transaction. It binds the
catalog/origin history, exact membership and exact object/manifest versions and
digests. The collector checks it and all current references before dispatching
deletion of those versions. A generic conflict, restored unfinished upload,
unknown manifest or forged unbound flag grants no deletion permission. Integrity
and portable-restore checks validate this disposition too. The local adapter
removes an empty key directory only after its last exact version, with a parent
durability barrier; other versions, unfinished contents and structural directories
remain protected.

Durable admission identity differs from current preparation history. Restored
committed proofs may retain their authenticated origin; pre-restore preparations
cannot publish in the new fork. Numeric IDs alone are insufficient. Restore
rebinds physical slots/generations atomically, validates exact coverage and mixed
modes, and preserves payload references and source/consumer floors. Offline
migration stops only the owned platform when needed and refuses surviving old
runtime sessions. Old binaries never restart after an irreversible schema change.

## Stored-mode compatibility and conflict matrix

These are implementation contracts. Capacity and the final epic verdict remain
separate gates in the qualification record.

| Situation | Authoritative state and required behavior |
| --- | --- |
| Imported legacy group before the signed boundary | Keep required per-record custody; a missing required row is an integrity error |
| New legacy group after the boundary | Require its signed identity; removing its mode marker cannot make it old legacy |
| New sealed admission | Persist mode/class/admission identity and exact ordinal with the existing record; no ordinary native custody/pending rows |
| Open or not-yet-certified sealed group | Pending age remains the original admission observation; closure/seal is not an archive proof |
| Claim reservation | Check current lease/history, immutable root and exact disjoint cell ownership; commit segment/work with the reservation |
| Object uploaded but publication not committed | Never resolve it as committed; reconcile the exact object/manifest under current ownership |
| Published native coverage | Resolve commitment only with authenticated coverage and matching exact member/object proof |
| Explicit ordinary override | It wins; malformed state is an error, never a pending default |
| Materialized protected member | Transfer effective history/references before excluding its bit; independent owners remain independent |
| Last owner released after extraction | Ordinary cleanup owns that member's expiry; native derived credit still excludes it |
| Raw hold becomes metadata-only | Commit authorized ordinary raw-expiry preparation before the next sealed-base check and derived retirement |
| New admission disabled | Existing stored modes remain readable and retain their own semantics |
| Current history changes after restore | Reject old uncommitted preparations; retained committed proofs keep their authenticated admission origin |
| Raw or derived retirement | Recheck current policy, protection, consumer/source floors and exact current coverage; counts alone grant no authority |
| Proof collection | Keep every live native/ordinary/claim/backup dependency; physical collection remains recoverable and ownership-fenced |
| Old executable against upgraded format | Refuse before serving or acquiring a new catalog ownership generation |

The actual writer lease/history, native slot/generation and coverage/exception
versions are the conflict points. Read-side discovery, including namespace
filtering and queue-page batching, supplies candidates only. It cannot replace
those transactional publication or retirement checks. The bounded models and
Go/PostgreSQL tests are mapped in the source checkout's
`formal/sealed-custody/runtime-mapping.json`; their stated assumptions and limits
are part of the contract, not a whole-program proof claim. The Step collector,
local metadata final barrier, confirmed whole-operation observers and corrected
seed census are source/regression properties; none is represented by the finite
assignment or expiry-accounting models.

## Verification and acceptance

SCG-03 maps executable reference/refinement models and decisive broken controls
to actual Go/SQL boundaries. Bounded/truncated exploration is labelled as such.
Actual tests cover membership holes and wrong equal-count sets, stale claims,
same-transaction and cross-transaction exceptions, two-owner releases, partial
object failures, lost commit replies, future/late timestamps, restore ID reuse,
proof-GC lifetime and actual predecessor executables on both backends.

SCG-13 measures complete lifecycle cost and all shifted work. The real protocol
must recover at least 80% of matched oracle savings, avoid ordinary native
per-record custody/pending rows, keep archive cost within 10% across debt levels,
and avoid a material bbolt regression. These are local gates only.

SCG-14 retains one writer, 4 CPU/8 GiB including PostgreSQL, 100 complete 4 KiB
HTTP exchanges/s and 765 nominal sensor records/s, archive/detection/metadata,
public operators and protection. Full fresh/aged sustained, 20% raw/derived
retirement reserve, bounded debts/growth and recovery gates remain unchanged.
Retirement reserve, linear throughput headroom and writer idle are distinct.

## Tickets

SCG-01 #1330 contract; SCG-02 #1338 oracle; SCG-03 #1339 model;
SCG-04 #1340 mode/schema; SCG-05 #1341 membership;
SCG-06 #1342 claims; SCG-07 #1343 publication; SCG-08 #1344 resolver;
SCG-09 #1345 exceptions; SCG-10 #1346 retirement/proof GC;
SCG-11 #1347 restore/migration; SCG-12 #1348 runtime;
SCG-13 #1349 complete-work gates; SCG-14 #1350 sustained acceptance.


## Qualification checkpoint at 4ced7ab

This is engineering evidence, not E10 acceptance. A clean b8704a8 snapshot
passed all six affected PostgreSQL race suites. Later current-head tests cover
public sensor backup/restore, exact multi-group rollback, bounded page batching,
owner protection, explicit missing/corrupt recovery, independent overdue work,
local eviction and physical reference boundaries. Full current-head checks are
running independently of the fixed cost package.

A new finite timed two-group abstraction exhausted its declared 2,136 states
and checked 6,438 transitions, with four decisive broken variants. The original
single-group graphs remain explicitly capped/truncated. The
`formal/sealed-custody/runtime-mapping.json` (source checkout only) states
what is tested and what authentication/database assumptions remain; neither
model proves source code, SQL, cryptography, liveness or capacity.

Six controlled Linux nominal triples use one test-only binary and the same
1,024 identities, 5,838,908 plaintext bytes and per-record public custody
transitions. Median backend-held reduction was 34.586% for the real protocol
and 35.416% for the optimistic erasure experiment; median paired realization
was 97.166%. All 18 arms passed. One triple's realization was 79.604%; it remains
in the result. The real path used five archive segments rather than four, so
semantic equivalence is not a claim of identical packing or frame ordering.
The `formal/sealed-custody/cost-gates/linux-nominal-20261109a/assessment.json` (source checkout only)
retains every arm. Earlier matched Mac series missed the cost gate and remain
preserved; their medians are not pooled with this Linux series.

The comparison used four CPUs and 8 GiB including PostgreSQL. It excludes
retention, detection, public operator pressure and recovery from its cost
window. Larger all-input cohorts, fixed-arrival backlog, small-target/young
cases, bbolt cost and full fresh/aged sustained acceptance remain open. Writer
savings here are not a retirement-reserve or throughput claim.

Native sensor admission currently keeps split envelopes even when the shared
payload option is set. The native/shared cleanup test explicitly constructs
that representation before sealing; it does not prove a different normal
admission path. No old unsupported grouped-shared discovery/backfill claim is
made. Per-transaction sealing is limited to eight new pages plus metadata;
eight prepared groups can retain substantially more pages off the writer.


## Owned upgrade implementation checkpoint

The installer stages reviewed native platform bytes in an owner-only,
content-addressed artifact before execution. Inspection, dependency preflight,
migration and serving use those bytes even if a concurrent build replaces the
ordinary binary path. On Linux, a recorded process is identified by boot ID,
process start time, user, executable inode and digest, and exact arguments;
pidfds bind signals and exit checks to that instance. A legacy live PID record
without this proof is refused for automatic migration and requires an explicit
operator stop. Other development operating systems do not get an unsafe PID
fallback for automatic migration.

Native and Compose operations hold one installation lock and persist stop intent
before stopping only the verified platform. The migration-start checkpoint
forbids restarting old artifacts before a potentially irreversible command.
The backend still holds its actual database lease and refuses surviving runtime
sessions; observations alone never authorize migration. Keys, configuration and
Owned must be ready before the new platform starts. Compose inspection,
migration and platform startup use an admitted image ID and no dependency
recreation. Its exact container witness binds installation labels, role,
configuration, secrets and state mounts; stopping uses the recorded container
ID. Same-schema grant repair leaves the serving platform running.

For first initialization, the durable operation chooses a random catalog ID
before startup. An owner-only identity file passes it to Store initialization,
which checks or writes it atomically with catalog metadata. A retry after the
candidate initialized and exited may bind only that exact ID in the same target,
installation and history. Matching an installation name alone is insufficient.
The schema floor remains authoritative even if a release checkpoint was not
updated after migration.

These are implementation safeguards, not sustained-capacity acceptance. Real
native binaries on an isolated development Linux container passed initialization,
occupied-listener failure after database initialization, repeated apply/start,
bootstrap response-loss recovery and restart. The actual previous-schema and
Compose upgrade/failure matrix and final whole-source checks remain open.
