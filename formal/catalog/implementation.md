# Implementation correspondence and remaining obligations

The proofs establish their models' invariants. This document maps concrete
commit points and tests to those models; it is a reviewed correspondence,
not a machine-checked refinement of Go, SQL, operating systems or providers.

| Property | Concrete boundary | Evidence / scope |
| --- | --- | --- |
| C-01, C-10 publication | Store overlays flush inside the backend transaction; producer receipts and `onCommit` callbacks follow success | Grouped-lane overlap test forces three real conflicting snapshots and checks final receipt sequences against the journal. Aborted transaction results are reset in action acknowledgment, create, recovery and verification callbacks (`2195104`, `e7fde9a`). |
| C-02, C-07 source history | `Settle` checks the registered binding, restore incarnation, prefix completeness and immutable key digest in one update; record publication checks identity and replay floor | Existing replay/settlement/restore tests run on both catalogs; source-history model proves one epoch of a fixed target/producer source; credentials bound to that source share its history. Cryptographic identity and multi-epoch composition are outside the theorem. |
| C-03, C-04 detector | Input is protected by the checkpoint; `ProcessAvailable` validates lease and checkpoint and publishes consequences/checkpoint together | Existing detector and retention protected-input tests pass under the three-lane PostgreSQL mode. Journal allocation uses transactional counters, never a PostgreSQL sequence. |
| C-05, C-06 protection | Claims, holds, expiry authorization and applicable policy/index reads are in SERIALIZABLE transactions | The retention/preservation suites include concurrent holds versus expiry, policy revision, absent bytes, copy verification and recovery. Physical deletion remains a distinct operation. |
| C-08 worker fencing | Owner row and worker lease use shared row locks through commit; store opening generation is checked | `a1697cc`; tests pause the checked transaction while another connection attempts takeover. It cannot overtake the checked consequences. A prior opening's lease is refused. |
| C-06 local files | Upload lease before creation, ownership check before orphan snapshot, exact non-reused blob IDs, directory lock through shutdown/cleanup | `6459ccb`; regression reproduces deletion of an acknowledged body on the old ordering. Subprocess exclusion, blocked upload/background shutdown, offline reservation, backup/restore and schema-6 refusal tests pass. |
| C-09 current decisions | Action/hold/preservation scope and current sensor-source/configuration checks remain in their committing transactions | Existing bounded-authority tests run in concurrent mode. The model's fixed producer owner is not a proof of mutable grant semantics or cancellation of an already authenticated HTTP request. Those broader semantics require separate model/implementation work before claiming them proved. |

In the lane prototype (`1bd81d5`), explicit ingest and retention updates have
separate bounded group queues and backend admission slots. Other updates
stay on control. A conflicted attempt retries exclusively: the retry gate
waits for current attempts and holds newer attempts back. Every successful
transaction still uses SERIALIZABLE, the same catalog-owner fence and the
same transaction overlay. A group is an ordered finite composition of its
successful callbacks; a failed callback rolls back to its savepoint, and a
failed whole transaction publishes none. This is the correspondence being
tested, not a theorem about the Go group-commit code.

The prototype's tests require actual overlap, shared-key conflicts, whole
callback retries, queue cancellation and contiguous journal publication.
Its broad PostgreSQL run covers store, worker, retention, preservation,
archive, detection, action, API and platform packages. Its race run covers
the changed concurrency domains; the full default-mode check also passes.
Cumulative lane timing includes retries/waits and is not single-writer CPU
utilization. No throughput or deadline follows from these correctness tests.

## External restore obligation

`RestoreBoundary` proves sufficient conditions for restoring references to
immutable remote versions: prior irreversible deletion is quiescent, and
every restored version exists before publication. Its negative controls
show failures if either condition is removed. A database owner change alone
cannot cancel an object-store request already in flight.

The current backup explicitly leaves archived versions in the customer's
object store. The local directory lock and distinct restore directory do
not enforce remote quiescence. Restoration of shared external archive references (including a filesystem
archive outside the platform's isolated state directory) therefore remains an
open provider obligation (O-EXT-RESTORE, SC-17): enforce and verify quiescence,
or materialize and verify isolated required copies before acceptance.
AWS/EKS/provider qualification remains gated. The prototype is local
experimental work; these proofs do not promote cloud custody to qualified.

## Evidence discipline

A successful model run must match the current model/config/tool hashes.
A runtime change needs its own frozen implementation checks. Recorded failed
runs are not upgraded to success after a later fix. The committed evidence
contains synthetic model traces; runtime test and benchmark records are
reported separately. Hosted CI, official release signing and publication
have not been performed by this workstream.

The observed-trace checker now follows 38 real Store steps on bbolt and on
three-lane PostgreSQL through the source-history model. It also rejects a
mutated observation. This closes the trace bridge for that declared storage
scope; concurrent custody/authority/provider execution still relies on its
separate tests and explicit obligations.

## Metadata read optimizations

Commits `4e634ff`, `7f18e61` and `c8ab1e4` reduce reads without moving
protection checks outside the committing transaction. Each cached receipt
range has passed exact index-key, endpoint, receipt-digest and source/phase
validation. The cache exists only within one tombstone-compaction call; that
call does not change receipt indexes. It caches the indexed run that was
validated, not other runs named by the same receipt. Missing or altered
indexes fail the transaction, including already-buffered tombstone deletions.

Database page-size hints change fetch size only. Forward and reverse seeks
still merge the transaction overlay, including deletions and savepoint
rollback. Catalog scan conformance checks several page sizes on both
backends. This is a tested correspondence argument for unchanged abstract
transitions, not an additional formal proof of the cache or SQL engine.

## Indexed counter helper

Schema version 2 (`75f443a`) changes only how counter reads are planned.
Counter values remain in the caller's SERIALIZABLE transaction; shared keys
still conflict and abort/retry as required. The helper runs as the invoker,
with table privileges checked and its planner preference scoped to the call.
The independent-counter negative control reproduces the old false conflict;
shared-counter, privilege, caller-setting restoration and predecessor tests
pass. The current helper's [38-step observed trace](../traces/runs/postgresql-counter-helper/results.json)
matches 39 model states, and an [altered observation](../traces/runs/postgresql-counter-negative/results.json)
is rejected. This remains a finite trace check, not a PostgreSQL planner proof.

## Speculative body-feature preparation

Body shape and bounded fragment discovery are pure functions of at most
64 KiB of authenticated request-prefix bytes. Ingest can compute them before
writer admission. The prepared value is immutable and private to that call;
it retains a SHA-256 binding, length, shape and at most 16 fragments of
64 bytes each. It contains no grant, target configuration or registered handle.
Preparation reads a bounded batch's request part in one read-only snapshot and
closes it before the CPU calculation. At most two ingest batches prepare or
retain prepared results through commit at once; queued cancellation starts no
work. It does not spawn work or publish state. Out-of-scope records do not
enter the preparer; unavailable bytes leave the ordinary commit path in charge.

Every committing attempt still reads/authenticates the current prefix and
compares its length and digest. A changed prefix is analysed again. Segmented bodies retain the ordinary
transaction-only projection path. The transaction reads current target
configuration and registers/seals all handles together with the features,
record and journal event. Aborted attempts publish none of these. This removes
pure work from the critical section without moving a mutable decision or a
commit point. Digest collision resistance remains an explicit cryptographic
assumption, outside the state-machine proof.

Bounded settlement v2 is implemented with schema8's writer barrier. The latest
receipt's format is explicit; v1 key rows remain immutable, v2 keys canonically
name their prefix, and unknown closed prefixes return no receipt. Gateway and
sensor workers preserve pending requests across negotiation and unknown
outcomes. The 18-step bbolt and PostgreSQL-three-writer traces under
`../traces/runs/bounded-protocol/` match `BoundedSettlement`; a corrupted floor
observation deadlocks as required. API/completeness, backup/restore, predecessor
refusal and negative controls supplement that finite correspondence. The
current-source, complete-prefix and cryptographic-fingerprint assumptions do
not become general implementation proofs through these tests.

The pure body analyzer also shares each trait's regex match set between its
boolean flag and bounded fragments. Flags reflect any raw match, including a
match too short, duplicated or beyond the fragment-output cap. Regexes, byte
extent rules, order, deduplication, prefix limits and current authenticated
prefix revalidation are unchanged. Independent `Shape` equality (its existing
MatchString implementation), exact fragment examples and differential fuzzing
cover this equivalence; the operation order preserves the original hashing and
classification before fragment extraction. This is tested pure-function
correspondence, not an additional model theorem or live throughput result.

## Archive and detector batch boundaries

Archive publication prefetches record type, custody and HTTP/sensor projections
in chunks of 256 within the original segment transaction. Clearing read caches
between chunks preserves buffered writes, counters, savepoints, sticky errors
and locks. Segment state, every custody notification and work completion still
commit together. A late projection error rolls back earlier chunks; the live
PostgreSQL test observes all 600 records pending until a successful retry.
Legacy embedded record rows can still contain encrypted envelope bytes; the
helper does not decrypt them or fetch separately stored payloads.

The detector scans at most 512 selected events and prepares at most 64
observations. Its transaction allows at most 64 observation/linked-custody
steps. An unlinked custody notification is cheap only after checking the
current transaction's incident index, including earlier writes in the batch.
The committed checkpoint ends before the first unprocessed step. Effects,
input-gap records and checkpoint remain one atomic transition under the
current worker lease and checkpoint check. Serialization retries reset both
the computed prefix and escalation outputs and reread current incident links.
Tests force retries that shorten and lengthen the prefix, rollback after a
finding, and links created earlier in the same batch. A no-op notification is
processed, not deleted from the journal. These are implementation tests of the
C-03/C-04 correspondence; no new Go-refinement or deadline theorem is claimed.

## Compact catalog deletion outcomes

`a5d0e2a` uses a common-scope pair for two fresh catalog-only outcomes that
complete in the same expiry transaction. Both original IDs, policies, creation
and completion times reconstruct exactly. It omits only fields fixed by
eligibility (done, catalog-only, empty reason/blobs, zero attempts) and duplicate
scope. External, cancelled and separately completed phases keep individual
rows. Schema 9 fences actual schema-8 writers on both backends; existing rows
are not rewritten at startup.

The new and old queues share one outcome budget with alternating priority.
Both require the same current protection, replay-floor and horizon checks.
Pair phases retire only into exact receipts, or both retire with the tombstone
after all promised horizons. Pair/index/counts and original expiry commit
together; partial receipt compaction retains its sibling and requires a real
receipt for an absent phase. Validation checks row/index/record identity and
reference consistency. Backup/recovery and mixed-format lifecycle tests run on
both catalogs; intentionally disabled guards, wrong decoding and doubled budget
fail their regressions.

The four packing laws prove the abstract constructor/decoder mapping. The
four-way implementation differential test compares legacy/paired storage and
ordinary/fused cleanup with the same retained history, counters and replay
results. Neither establishes all Go executions or a performance bound. Broader
capacity and external-restore obligations remain open.

Screening S did not demonstrate a capacity benefit. Default construction now
writes individual outcomes; the explicit qualification build can select pairs,
and existing schema-9 pairs always remain readable and compactable. The benchmark
records the actual mode. Unsupported resource rows have a bounded scan budget
separate from the shared record-outcome budget. Both record queues still share
one effect bound; resource-only history cannot crowd out their work.

Segment deletion checks now read only record facts, custody and current
holds/claims, in chunks of at most 256. They stop at the first live or blocked
member. The policy, worker lease and exact-version deletion protocol are unchanged;
all eligibility reads remain in the same serializable transaction. Read-cache
resets release neither predicate locks nor buffered transaction state. Tests
forbid unused projections/blob/outcome reads and retain each deletion guard.

Metadata scan cutoffs now clamp to current settings when a pass resumes
(`3a227bc`). Four real partial-pass/restart tests cover extending individual,
paired, tombstone and receipt horizons; their old-code failures and both-backend
qualification are recorded. This is implementation evidence. The existing
terminal model still assumes monotonically maturing horizons and does not
claim a general policy-reconfiguration theorem.

## Schema-10 direct proof references

`9b6fb0e` reuses each compacted phase's alias as a typed reference to its actual
done receipt. It validates digest, source/phase, record expiry and exact indexed
membership. The tombstone and references are removed atomically; a remaining
record pins receipts. Legacy absent references use the former range lookup.
Cancellation cannot become a done reference. Schema-8/9 writer probes are refused
by the new marker, and snapshot/restore tests preserve full and partial states.

Receipt caching lives inside one cleanup call/transaction. A real deferred
PostgreSQL abort followed by deliberate proof corruption is rejected on retry;
a deliberately persistent cache fails that test. Wrong-source, wrong-index and
missing-reference-cleanup variants also fail their assertions. On PostgreSQL,
32 fragmented tombstones require40 backend reads instead of104, with no range
searches and identical protected membership. This is component evidence only.
`ReceiptReferences` proves its stated abstract lifecycle; validator assumptions
and general implementation refinement remain explicit.

## Bounded range-query optimization and journal scheduling

Receipt insertion can prove exact nonoverlap by reading a bounded predecessor
and forward window inside the transaction. Each existing index entry must match
its validated receipt. A complete window is compared with the proposed ordered
runs; an incomplete window uses the original per-run checks. The shared visit
budget is local to an attempt and resets on retry. Tests include transaction
writes, protected holes, corrupt indexes, foreign scope and deliberate unsafe
fallbacks; a separate all-pairs oracle fuzzes the ordered merge. This adds no
abstract lifecycle transition and does not constitute a Go refinement proof.

Journal maintenance has a separate 1,024-event quota within the prior supported
bound. It preserves the same protected floor, configured horizons, exact bytes
and rollback behavior. This is a scheduling correction with measured tests, not
a proved throughput or deadline guarantee. The syntactic inventory remains at
142 update sites; only the metadata entry's line number changed.

## Isolated lifecycle-cohort prototype

`internal/lifecyclecohort` is not imported by shipped commands. Its bounded
codec preserves exact record/outcome bytes, outcome IDs and sparse source
membership. Plain single-member frames avoid allocating a compressor for each
retained exception. Content identity, decoded size, complete framing and caller
reference context are checked; the codec itself grants no deletion authority.

The repository prototype publishes frames and locators in one catalog
transaction. Its source-claim callback must validate and consume the exact
current standalone facts there; leaving a reusable source behind would permit
resurrection under another cohort ID. Existing-publication replay checks the
current owner/history and exact locators. The retirement decision callback must
read current guards in the same transaction, once per attempt. Returned facts
are independent copies. Failed attempts publish no counts. Retained exceptions
are copied before their shared frame is removed, and single-member bounds are
checked on ordinary reads as well as offline validation.

Real bbolt and PostgreSQL fixtures exercise sparse retained exceptions, lost
responses, rollback between mutations, fresh decisions after a retry, and two
restores of one consistent prototype snapshot. PostgreSQL tests include a real
deferred SQLSTATE 40001, loss of the test database's catalog owner connection,
an accepted concurrent protection, and a history update blocked by the active
transaction's shared fence. These are implementation tests, not a Go refinement
proof. The snapshot-copy fixture is not a production backup tool.

`LifecycleCohorts` models one immutable cohort, exact source consumption,
current eligibility, retained exceptions, exact reported membership and
owner/history rejection. Its two-valued data abstraction represents equality
and corruption; it does not prove the byte codec or cryptographic assumptions.
The inductive theorem has 64 checked obligations. Small and sparse finite cases
explore 11,776 states each; ten broken variants and two reachability witnesses
produce the expected counterexamples. Initial parsing and proof failures are
preserved under the run's development-failure directory. The integrated suite
passes 81 checks and 583 obligations, while general implementation flags remain
false.

Production integration still requires:

- Reuse the existing `store.Tx` and its owner/lease checks. Do not call a new
  `Backend.Update` inside an already-open store transaction.
- Bind source claims and retirement eligibility to actual current policy,
  detector, settlement, custody, holds/preservation and all references. Handle
  prior cancelled outcomes and mixed individual/paired/receipt histories.
- Preserve public lookup IDs and per-phase history semantics. Cohort compression
  must not delay an expiry or retain a stale lookup after policy changes.
- Add explicit mixed-layout readers, validation/migration and older-writer
  fencing before any new representation is written into production buckets.
- Bound retirement results and retained exceptions, integrate backup/restore,
  and measure the complete lifecycle footprint and full capacity workload.

The syntactic inventory has five additional prototype-only entry points;
142 pre-existing entries are unchanged in scope. The current capacity failure
and experimental writer settings remain unchanged by this prototype.

## Production transaction adapter and per-phase repacking

The adapter uses store.Tx directly. It does not open nested prototype repository
transactions. Source publication compares current terminal bytes, validates
source identity and consumes current individual outcomes with record/alias/index
replacement. Repacking may only remove facts or members; retained bytes cannot
change. Cache entries are bounded, attempt-local and compared with the current
overlay value before reuse. Savepoint rollback restores the matching view.

CohortPhases models individual detail, exact part references, retained proofs,
current horizons and protected records. It permits horizon extension/shortening
for pending work without resurrecting removed detail. The inductive theorem
has 54 obligations, with negative cases for early/unsafe compaction, missing
proof, wrong references, extra phase removal, premature record/receipt removal
and resurrection. Combined verification is 95 cases / 637 obligations. This is
not a proof of Go compression/SQL or all external authority behavior.

The production integration is still under an explicit qualification switch.
Schema 12 fences the earlier complete-frame reader. Default writing remains
individual until full capacity acceptance. Prior references, cancelled history,
phase-specific receipts and backup/restore are part of the implementation tests.
Remaining resource/shared history and sustained/aged capacity are still open.


## Prepared ownership and atomic publication prototype

`internal/preparedpublication` is isolated from shipped commands by an
architecture test. It uses real catalog transactions and existing encrypted,
versioned object-store contracts. Partition routing distributes one hot target
by evidence identity. This is independent ownership of preparation, not a claim
of independent database commits or linear scaling.

| Protocol step | Concrete boundary | Evidence |
| --- | --- | --- |
| Reserve and stage | `Prepare` pins the current history and partition generation while recording a reservation, then encrypts and durably writes outside the catalog transaction | A blocked object writer permits unrelated catalog work; staged records and journal events remain invisible |
| Publish | `Publish` rechecks history, pinned partition owner, exact reserved facts and the caller's current-authority validator, then writes record bindings, global event positions and immutable receipts in one transaction | Two preparation domains for one hot target; exact content replay; damaged bindings refused; real PostgreSQL 40001 followed by authority withdrawal returns no aborted receipt |
| Cancel | `Cancel` changes reservation state before late publication can succeed | Cancellation while object preparation is blocked; the late object remains unacknowledged |
| Logical retirement | `Retire` calls the current consumer/settlement/protection/custody adapter inside its transaction and retains identity bindings | Protected, unread and unsettled records remain visible; retirement events commit with visibility; a new preparation cannot resurrect the retired identity |
| Restore/reopen | Current repository history is checked on every operation; root includes encryption-key identity; old preparation leases cannot cross a new history | Reopened staging recovery, original published bytes/receipts retained after history change, wrong-key refusal |

`PreparedPublication` checks one-record transition boundaries, with two independent
preparation owners in its two-record case. The inductive theorem discharges 125
obligations. Nine faulty variants have reachable counterexamples; three witnesses
show overlapping staging, publication and retirement. The combined pinned suite
passes 110 cases and 762 obligations. Initial parser and proof-development failures
are retained with source snapshots in `runs/prepared-publication/development-failures`.

The model assumes immutable durable bytes, exact content binding and atomic
catalog transactions. The Go prototype uses batches of up to 128 members/8 MiB
encoded plaintext; lifting the per-record model to every batch is not formally
proved. It tests atomic batches and real retries, not general Go refinement.
Current application grants, sources, detector floors and preservation are required
transactional callbacks, represented by explicit guard fixtures in these tests.
Production adapters, admission and staging-byte budgets, streaming/large-record
paths, automatic interrupted-job discovery, bounded receipt/reservation history,
read-pin/physical garbage collection and an integrated performance workload remain
open. Logical retirement deliberately retains staged bytes; it proves no storage
reclamation or sustained capacity. Existing runtime paths and default writer mode
are unchanged.


## Local physical collection and storage lifetime

The isolated prototype now binds its version-2 root to an exclusively reserved
local storage scope. All repository handles share a `Lifetime`; admitted
operations finish before shutdown releases the directory or `Reincarnate` changes
history. Preparation owners also carry the current process session. Old session
work cannot revive simply because its persisted owner name/generation remains.
Only local adapters created in that scope are accepted for this experiment.

Read and staging pins are durable catalog rows backed by active-operation tokens.
Collection reaps only ended local operations, never by elapsed time. A committed
`gc_pending` intent names the exact immutable version before deletion, and its
completion commits afterward. A retry can adopt an inactive collector and repeat
only that version. Real PostgreSQL commit failures at authorization and completion
prove external deletion is outside retried callbacks. Real child-process death
at a read or delete boundary proves local scope reopening and recovery.

Cancellation is checked against publication references; record lookups also
validate the complete owning publication, member slot and original receipt.
A contradictory state cannot make referenced bytes eligible. Claim admission
and logical retirement serialize through current bindings and guards. One live
or protected member still retains its whole bounded batch; exception repacking
is not implemented yet.

`PhysicalCollection` proves the conditional safety of pins, authorization,
exact-version removal and quiesced local history changes, including ended reads
or staging whose durable pin removal failed. Its 99 obligations pass; nine
unsafe variants fail and three witnesses are reachable. The complete suite is
126 checks / 861 obligations. Model callbacks assume correct application guards
and immutable durable object versions. The model does not prove the adapter's
filesystem implementation, all Go executions, a full backup rollback or remote
request cancellation. Host-power-loss qualification remains open, including the
specific ancestor-directory/owner-marker obligation in `assurance.json`.

The full software suite passes on the initial frozen candidate. The final added
cancellation-reference guard has separate normal/architecture and three shuffled
race runs on its final snapshot. Nine unsafe implementation variants fail their
expected regressions. The local adapter deletion correction is committed
separately as `583f2e6`. Results, source hashes and exact scopes are in the
qualification artifacts. No production routing, finite-history or capacity claim
follows from this prototype.


## Local archive directory and recovery barriers

The O-LOCAL-DIRECTORIES code gap is corrected in the local adapter. Initialization
synchronizes the owner file and directory ancestors; a retry repeats those
barriers even when an earlier attempt left the paths visible. New object/upload
parents, metadata renames and both sides of data renames are synchronized before
success. Recovery reads cannot turn an uncertain publication or absence into a
successful result without completing the relevant barriers. A bounded cache of
256 complete immutable metadata identities avoids repeated range-read barriers;
a changed metadata value needs a fresh confirmation.

Unpublished files are rolled back only while their final metadata is absent.
Visible versions remain for recovery. Incomplete artifacts return ErrIncomplete
rather than ErrNotFound, so collection cannot misinterpret unknown bytes as
confirmed absence. Multipart metadata failures are retryable, and replacing a
lock no longer discards its existing metadata before synchronizing the new copy.

Ten unsafe variants fail the matching regressions. The full normal suite and
affected PostgreSQL/three-lane race suites pass from an immutable source snapshot.
The existing formal models are unchanged: these checks strengthen their concrete
object-durability boundary, but do not prove Go, filesystem or device behavior.
Hardware power-loss qualification remains open. The next workload must include
the added barriers and recovery costs; this change is not a capacity result.


## Sensor preparation integrated into the existing commit path

`Store.CommitSensorRecords` now prepares the unchanged SSB1 envelope in bounded
workers before entering its grouped write transaction. It does not prepare a
durable receipt or cache a mutable projection. Current source registration,
epoch/replay fences, identity conflicts, journal admission/sequence assignment
and all sensor hooks remain in `commitSensorRecord`. Savepoint and whole-attempt
rollback behavior is unchanged; each attempt constructs its projection afresh.
The store operation lifetime includes preparation and shutdown drains it.

Real-backend tests prove unrelated writes can proceed while encryption is
blocked, a source retired during preparation is refused, partial batches and
exact replay remain valid, and a forced PostgreSQL commit retry executes
publication hooks again while encrypting only once. Counterfactuals moving
encryption into the writer or bypassing source validation fail. The initial
agent coverage test failure and its test-only synchronization correction are
retained in the qualification record. No storage-format change or capacity win
is claimed; the next integration boundary is durable shared-byte storage using
the caller's existing store transaction, source settlement and snapshot leases.


## Sensor archive-state normalization (schema 13)

The consumer audit selected a duplicated mutable field: archive transitions
rewrote the full sensor projection solely for Durability.Archive. New archived
sensor rows now declare a custody link. Store.SensorObservation resolves only
that public field from the same transaction's authoritative custody row;
immutable projection bytes do not change on archival transitions. Legacy rows,
unarchived data and explicit setters retain their existing behavior. Missing,
foreign or invalid declared custody fails closed. Public shape, journal events,
raw capture and source/permission checks are unchanged. Older writers refuse
schema 13; no startup-wide projection rewrite is needed.

Queries prefetch bounded projection/custody batches and retain cursor/filter
semantics. Unlinked records retain the original detector read budget. Derived
index cleanup uses stored immutable facts after custody deletion; it does not
need assurance from a public-view reader during teardown. Backup/restore and an
actual schema-12 predecessor check pass. Existing late-corruption segment
atomicity assertions are preserved. A real 603-record archive commit uses 18
backend reads, and all 600 sensor projection values remain byte-identical.

The full normal suite passed before the final conditional-prefetch correction;
affected PG3 race packages all passed except that original read-budget assertion.
The final store/detect/API race and static checks pass after the correction, plus
three focused repetitions. The initial failures and five causal negative controls
are retained. This is a data-refinement integration result, not a new formal
whole-program theorem or a measured capacity gain. Include added custody lookup
and normalization costs in the matched workload comparison.


## Committed-write observation for the storage audit

The bounded namespace diagnostic observes `Store.updateLane` only after the
backend returns success. It traverses the last attempt's final write overlay
outside the catalog transaction, without reading evidence values or changing
catalog state. Savepoint rollback already removed failed members. Grouped calls
are counted at the group's successful commit, and retry attempts are not added
to committed-work totals. Explicit allowlists, finite windows and captured window
handles bound the diagnostic and prevent old observations entering a new window.
Uncertain commit replies remain outside this observer's knowledge.

This adds no catalog update site or protocol transition. The syntactic inventory
still has 162 sites; regenerated differences are source line numbers only.
The existing 126 checks and 861 discharged obligations are scoped model evidence;
no additional theorem or whole-program refinement claim follows from telemetry.
Real serialization retry, rollback, privacy and window-fencing tests validate the
observer separately from the protocol models.


## Current queued-work snapshots

The storage consumer audit exposed a production input-fencing gap. A work
item's queue/key identifies a location, while its ID identifies a particular
job. A previous handler could complete, delay or attach failure to a replacement
at that location. An old initial custody timer could therefore consume a fresh
remote-copy check. Both catalogs reproduce the failure.

`work.CheckItem` compares the current ID, queue/key, lane, due time, retry count
and payload with the captured input. Complete/Retry/Defer propagate
`ErrItemChanged` from inside the transaction, so preexisting stale consequences
also roll back. Custody reconciliation checks its original captured item before
using the current item to complete or defer work. The runner rereads changed
work; lease loss remains higher priority. Absence retains the existing idempotent
completion behavior. Handlers still require their current-domain guards and
lease check; the helper does not authorize external effects.

The conditional argument is transactional: mismatched input aborts before a
successful mutation; a competing update after the snapshot conflicts with the
row mutation under SERIALIZABLE, and the retried callback checks again. A real
three-writer PostgreSQL test forces this ordering and verifies both the fresh
payload and the absence of the old consequence. Identical coalesced requests
retain their behavior. This is a keyed state-work queue, not a journal of every
enqueue: equal current input is equivalent work. Applications needing stronger
semantic versions must carry/check them in authoritative domain state or payload.

No new stored field or schema transition is introduced. Existing worker/process
fences, source/authority checks, custody and journal atomicity are not replaced.
The five unsafe field/handler variants reproduce their regression assertions.
This is implementation and conditional data-refinement evidence; there is no new
TLA+/TLAPS theorem or whole-Go proof. Existing scoped model/proof results remain
separate, and future indexed-work representation requires its own conformance
and failure qualification.

## Executor lineage history and collector scheduling (schema16 candidate)

The implementation audit found a source-level boundary not covered by the abstract owner predicates: `fenceInstance` retained only eight replaced lineage IDs and could re-admit the oldest after further replacements. A real service regression reproduces the failure. The correction stores exact retired IDs for the live executor principal, imports complete legacy prefixes transactionally and refuses unknown replacement when a legacy saturated prefix may already have discarded history. Current counters remain monotone; aborts publish neither a new current identity nor retirement. Older schema15 writers must refuse the new format. These checks do not add a credential/enrollment proof or a whole-authority space bound to the existing932 obligations.

Independent logical-expiry and physical-collection workers continue to share the catalog's serializable transactions and per-store relocation mutex. Both must supply current lease/work authority and the unchanged revision checks; adding a worker does not authorize deletion. Existing one-relocation/exact-version model assumptions remain explicit. Queue isolation, atomic retirement wakeups, legacy jobs and blocked-collector progress have direct regressions; unqualified throughput and general liveness remain separate.
