# Catalog concurrency contract

FV-01, 2026-11-03. Owner: Codex. Baseline: `1a55639` (runtime `147fded`).
This is a specification and implementation-obligation ledger. At creation,
no model-check or theorem-prover result is claimed. The intended first
prototype is three bounded queues in one platform process and one
PostgreSQL catalog: ingest, detection/control and retention. The process
keeps the existing catalog-owner fence. The bbolt backend stays serialized.

## 1. Scope and observations

The first protocol covers a logical evidence identity through staging,
durable publication, detector processing, preservation and routine expiry.
An identity includes installation, target, producer, epoch and sequence.
Restore incarnation scopes event cursors, settlements and pending work;
a settlement key is immutable within that full namespace. Requests naming a
discarded history are refused; they cannot silently become requests in the new
namespace. Surviving action-key bindings retain their separate API contract. The model uses
opaque distinct identities: it does not prove the cryptographic hash/MAC.

Catalog transactions are distinguished from source requests, pure
preparation, external effects, and replies. A successful job-creation
HTTP response is **not** proof that every selected record was preserved:
`preserve.Create` can return per-record missing outcomes. "Accepted claim"
below means the per-record claim committed, or a verified preserved copy
already exists. "Preservation complete" requires the verified replacement
and its manifest to have been committed and recorded.

The abstract catalog actions are atomic serializable transactions. The
concrete model must expose overlapping requests/preparation, aborts,
retries and ambiguous replies. Mapping to that abstraction requires all
safety-relevant reads/writes in the transaction or equivalent explicit
version/lock checks. An entire Go handler or external storage operation
is never assumed atomic. Commit order and allocated event numbers must
not be conflated with PostgreSQL's abstract serialization order.

## 2. Required invariants

| ID | Required property | Exact scope |
| --- | --- | --- |
| C-01 | New commit receipts follow durable record, required bytes and journal publication | The original commit must be durable before its receipt is issued. Duplicate replies retain that historical durability time; they do not assert present availability after intentional expiry. An uncertain commit is retried/looked up by the same identity/key, never acknowledged speculatively. |
| C-02 | Identity is immutable and retries do not duplicate committed effects | Exact duplicates return the original receipt; changed content conflicts. Retired/settled absent identities cannot be newly committed below the fence. |
| C-03 | Required detector input survives until processing consequences commit | Routine retention cannot remove input whose event is ahead of the protected consumer checkpoint. Pre-existing/externally caused loss must be recorded explicitly; this is not permission to manufacture a loss event to bypass protection. |
| C-04 | Detection consequences and checkpoint progress commit together | Aborted or stale-generation processing publishes neither. Parallel attempts for the same checkpoint cannot both advance it inconsistently. |
| C-05 | An accepted active claim/hold prevents deletion of the required copy | A verified preserved copy can replace routine bytes. Releasing protection is a separate authorized transition. |
| C-06 | Physical deletion follows committed, scoped authorization | Planned work may be cancelled; dispatched deletion is an irreversible decision. Repeats use the same resource/version and cannot delete a replacement object. |
| C-07 | Journal publication, counters and replay floors agree with committed state | No duplicate committed position or skipped retained journal entry; failed work publishes no entry. Floor respects protected consumers. Restore changes the cursor/settlement history. |
| C-08 | Stale catalog owners/work leases cannot commit consequences | Each applicable transaction checks its generation in the same serialization domain. This is not by itself an external-resource fence. |
| C-09 | Protection and current authority cannot be bypassed by prepared data | Mutable grants/source identity/configuration, holds, policies and generations are checked at the committing transition. Preparation never grants authority. |
| C-10 | Aborted/retried work has no escaped authoritative effect | Reset closure outputs, rollback savepoints and callbacks, emit replies/notifications after commit. Non-authoritative attempt diagnostics may count aborted attempts explicitly. |

The proof will use strengthened inductive invariants as necessary. Each
claim names the model, theorem, assumptions and implementation evidence.
Finite model checking, a parameterized model proof, and implementation
conformance tests are separate assurance levels.

## 3. Lifecycle and decision points

### Publication

1. A source allocates an identity and retains its outbox.
2. Bytes are staged and verified. File data and containing directories
   are synced; catalog-contained bytes are covered by their transaction.
3. `CommitEvidence` validates source/epoch/content and current guards,
   publishes the record/projection/journal and counters in one transaction.
4. Reply only after commit. A lost reply permits an exact duplicate retry.

Staging can precede publication. A staging failure never becomes an
acknowledgment. An orphan is not a committed record. Grouped requests have
individual savepoints; a whole-transaction failure commits none of them.

### Detection

`ReadInput` may precede a write transaction. The detector's registered
checkpoint pins the required input during that interval. `PublishDetection`
checks the lease and starting checkpoint, records consequences and moves
the checkpoint atomically. An old attempt must not overwrite newer work.
A known legacy expiry uses an explicit input-gap transition; corruption or
unknown absence remains an error. Active blob readers and backups have
separate lifetime protection for physical files.

### Preservation against expiry

`AcceptClaim(e)` checks the record and its deletion state, then commits a
claim. `AuthorizeDelete(e)` checks current policy, detector progress and
all relevant protections, then commits expiry/dispatched state. Their
read/write sets must conflict whenever both could claim to win.

- If the claim wins, deletion is refused/deferred.
- If irreversible authorization wins, a new claim against that copy is
  refused or explicitly reported missing. Job creation may still report
  other records preserved; it must not label this record protected.
- Arrival order does not establish priority. The transaction decision
  point determines the result.
- A planned deletion can be cancelled by a claim. Dispatched deletion
  remains a decision to finish, even if the policy is later disabled.

`CopyPreserved` writes a distinct immutable object, verifies its content
and manifest, then `PublishPreserved` commits its location/verification.
Only then can claim release rely on that replacement. Failed copies are
reported truthfully, with originals protected while the claim remains.

### External deletion and recovery

`ExecuteDelete` is outside SQL. It consumes a committed intent identifying
an exact local blob or object version. Crash after physical deletion but
before completion is handled by idempotent retry. `CompleteDelete` checks
the work/generation and records the observed outcome. A rollback of SQL
cannot undo the physical step.

Catalog ownership prevents stale catalog commits. For local restore,
separate destination state/blob paths prevent old local deletion work
from addressing replacement files. Remote object versions need an
additional argument: version identity prevents deleting a *new version*,
but does not protect an old version that a restored catalog references.
An old request may already be in flight when ownership changes. That case
is an explicit open obligation below, not solved by adding a lease check.

## 4. Fault model and trusted boundary

Model concurrent lane operations, abort/serialization retry, partial group
rollback, process crash/restart, lost or delayed replies, source replay,
lease/owner changes, restore and pending/in-flight external work. Durable
state survives modeled process crashes. Time/generation comparisons must
be explicit; no counter wrapping is introduced merely to bound a model.

Trust PostgreSQL's documented serializable committed-transaction and
configured durable-commit semantics; verified filesystem sync/rename and
object-version semantics are separate assumptions. Include predicate
reads when correctness depends on absence (claims, holds, indexes).
Read-only repeatable-read snapshots and preparation outside transactions
do not automatically acquire serializable-write protection.

Total loss/corruption of all durable copies and a malicious database are
outside the initial safety theorem. Such events must still be detected
and reported by the product. Cryptographic assumptions and platform/CNI
truthfulness remain outside this concurrency proof.

Liveness is conditional on available storage, eventual transaction success
and fair scheduling. Permanent outage or infinite conflict retries cannot
be assumed away in product health; they cause visible backlog/backpressure.
A safety proof gives no throughput or deadline guarantee.

## 5. Concrete transaction map

| Abstract operation | Current implementation anchors | Commit / external boundary |
| --- | --- | --- |
| Stage/commit/duplicate | `store.StageBlobs`, `Store.CommitRecords`, `Tx.commitRecord`, `Store.CommitSensorRecords` | Synced staging first; catalog publication and receipt after `UpdateGrouped` commits. |
| Settle/replay | `store.Settle`, `Tx.verifySettlement`, epoch/replay rows | Scope, incarnation, membership, floor and key binding in one update. |
| Detector publication | `detect.Detector.ProcessAvailable` | Reads inputs outside writer; rechecks checkpoint/lease and publishes consequences/checkpoint together. |
| Accept preservation | `preserve.Service.Create`, `retention.Claim` | Claim, selected per-record outcomes, idempotency and queued job commit together. |
| Hold/release | `retention.Service.PlaceHold`, `ReleaseHold` | Current authority, affected intents, hold state and audit in one transaction. |
| Authorize raw/derived expiry | `retention.planRecord`, `authorize`, `dispatchRawTx`, `dispatchDerivedTx`, `blockerIn` | Fresh policy/protection checks in the deleting transaction. Catalog-only expiry commits directly; external files leave a dispatched intent. |
| Physical deletion | `Store.RemoveBlobFiles`, `retention.Service.segment` | Outside catalog transaction, exact blob/version; completion in another transaction. |
| Publish preserved copy | `preserve.seal`, `upload`, `commit`, `finalize` | External creation/verification precedes committed location/marks and claim release. |
| Archive/eviction | `archive.Archiver` stages, `Store.EvictLocal`, cold readers | Versioned object verification, custody commits, local file removal and reader leases are distinct steps. |
| Metadata/journal cleanup | `retention.Metadata.Step`, `Tx.MaintainJournal` | Recheck replay/consumer/protection conditions in the same bounded update as removal. |
| Owner/work fencing | `pgcat.Backend.attempt`, `work.Lease.Check`, `BeginRestoreGeneration` | Owner generation check held through SQL commit; worker generation checked by domain operations. |
| Backup/restore/migration | `Store.Snapshot`, `migrate`, `platform.Restore` | Snapshot/read leases, external copy/verification, exclusive destination setup and new history fence. |

For a completed online backup, the `Backup` action in `ReplayHistory` describes the recovery point chosen by one source snapshot. The implementation keeps that source transaction open while `migrate.copyTx` writes successive batches through `writeCopyBatch` to an exclusively owned destination. Each destination commit may leave a partial catalog on disk. Restore requires the manifest, which the backup writes after checking the full catalog and its referenced payloads. A concurrent source commit can therefore precede manifest publication while remaining outside the recorded snapshot. The migrate controls exercise concurrent source mutation, partial destination failure, cancellation and retry.

`write-sites.json` is generated by `go run ./scripts/formalinventory`.
It inventories syntactic update selectors in non-test `internal/` and
`cmd/`, with candidate lanes and explicit categories for backend adapters,
offline lifecycle, conformance fixtures and separate component spools.
It is not a whole-program alias/side-effect proof. Direct SQL belongs to
the reviewed catalog adapter; helpers and callbacks inherit the enclosing
transaction. Changes to the inventory require review. Candidate lane
labels do not change runtime routing.

The `interactive` lane (`1f831ec`) is an admission class, not a writer: small
writes a request is waiting on (raw-read authorization and access audit,
incident close, assessment submission, audit-failure records) run on the
control writer and are granted ahead of queued work, at most four in a row
while others wait. Their sites call `UpdateLane` and keep the `control`
candidate lane.

Ingest hooks can update archive/retention state inside the ingest
transaction. Work leases, API audit, preservation and control transitions
also share rows with the proposed lanes. Splitting only the three main
loops is therefore insufficient.

## 6. Obligations before concurrent enablement

- O-RETRY: audit every outer result/callback in retriable transactions;
  force aborted attempts and verify outputs, notifications and external
  effects. A fresh Tx alone does not reset closure-local accumulated data.
- O-CONFLICT: enumerate critical absence/range checks and their SQL
  predicates; force claim/expiry, source/config/commit and checkpoint races.
- O-JOURNAL: preserve transactional counter allocation, retained prefix,
  floor and restore-cursor guarantees. PostgreSQL sequences are not a
  replacement for a rollback-safe contiguous journal counter.
- O-EXTERNAL: map each irreversible operation to a committed exact-version
  intent and prove idempotent completion; reject stale/new-resource reuse.
- O-EXT-RESTORE: discharge pending/in-flight remote deletion versus restore
  of references to the same version. Quiescence must be enforced, or the
  restored required copy must be isolated/verified before acceptance.
  The initial local-catalog proof cannot be presented as this provider proof.
- O-ROUTING: classify all direct/grouped writes, startup and migration;
  prove actual overlap while retaining one owner and bounded queues/pool.
- O-FAIRNESS: demonstrate progress/recovery experimentally and state what
  fairness the model assumes. No hidden successful safety check caused by
  a permanently blocked deletion or commit action.

## 7. Verification artifacts and claim ledger

Models/configurations and selected proofs live beside this contract. See
[the implementation correspondence](implementation.md) for qualified changes,
selected test scopes and explicit remaining provider/authority obligations.
Test traces must name transaction outcome, operation, evidence identity,
owner/history and externally observed effect using synthetic data only.
Counterexamples become deterministic implementation regressions.

`assurance.json` records per-property evidence and remaining obligations.
Each run records model/config/tool hashes, bounds, state counts, seed or
exploration mode, proof methods and outcome. No interrupted run, admitted
lemma or absent implementation mapping is called a completed proof.

References: [PostgreSQL serializable transactions](https://www.postgresql.org/docs/17/transaction-iso.html#XACT-SERIALIZABLE),
[TLA+ tools](https://lamport.azurewebsites.net/tla/tools.html),
[TLAPS](https://github.com/tlaplus/tlapm).


## Pure detector evaluation before writer admission

The production detector may evaluate its already-decoded immutable observation
snapshot before entering the shared writer. Only `Evaluate` / `EvaluateSensor`
and their fixed rule-set versions belong to that preparation. This moves CPU
work; it adds no durable state and carries no current publication authority.
The existing record-loading and mandatory-consumer protocol remains in force.

The committing transaction still checks the current process/role lease and
expected checkpoint, discovers current custody-to-incident links, evaluates
stateful burst history, filters rules already fired for the request, updates
incidents and assurance, and appends events with its checkpoint. Serializable
retries repeat those mutable operations and reset any transaction-local result.
Callbacks observing an escalation run only after committed publication.

Prepared findings live only for one bounded loaded batch. Every application
attempt owns fresh finding and fact slices: filtering or augmenting an aborted
attempt cannot change the next attempt's pure input. No current grant, policy,
source ownership, hold or checkpoint is cached as authority by this mechanism.
Rule-set versions are process constants in this implementation; adding mutable
rule configuration would require an explicit publication/version contract.

This correspondence uses the existing atomic-publication and retry assumptions.
It is not a new theorem about the regex engine or a general Go refinement proof.
Writer availability, takeover between preparation and publication, intentional
abort and actual PostgreSQL serialization retry are implementation obligations.
