# Production shared-byte integration contract

Status: experimental runtime `982e2d6` qualified for the recorded correctness scope; its full-load off/on capacity screen failed, with shared expiry regressing. Admission is off by default. The independent-collector correction is being qualified separately.
Owner: Codex. This continues ADR-CAP-01 and the isolated prepared-publication and
physical-collection work. Indexed scheduling is an independent measured step.

## What moves and what stays transactional

Move immutable encrypted record envelopes and eligible small body payloads out
of catalog value rewrites into durable shared local files. Preserve every byte,
per-record identity, content binding, current safe projection, receipt and journal
position. Begin with the existing prepared sensor-envelope path, then cover HTTP
and streamed/body inputs before claiming the complete storage integration.
Sensor-only success cannot complete the full workload or storage objective.

Current `store.prepareSensorRecords` prepares authenticated SSB1 envelopes outside
writer admission but still stores those envelopes in each catalog row. The
isolated publication repository demonstrates publication and collection rules;
it is not a production ingestion adapter. In particular, copying its two durable
pin transactions into every ordinary read would add writer traffic and must not
be treated as a free integration.

The catalog retains compact record metadata, exact immutable location, replay and
settlement fences, current custody, lifecycle/protection facts, projections,
ordered events and mandatory consumer progress. This changes representation,
not the information available to detection, agents, raw reads or preservation.

## Preparation and atomic publication

1. Admit preparation under the store's exclusive filesystem-scope lifetime,
   before entering a catalog transaction. Generate bounded immutable member
   bytes and a bounded member index. Reuse authenticated encryption/context
   rules; do not invent an unauthenticated offset-to-record mapping.
2. Complete and sync the file and every required directory before a catalog
   transaction can publish a location. Record an exact immutable version and
   authenticated member bounds. A changed/truncated/swapped member is an
   integrity error, never an empty record or an ordinary not-found result.
3. Publish each member only after current process/restore/source ownership,
   enrollment, scope, replay and settlement checks. A prepared object carries
   bytes, not authority. Serializable retries re-run all mutable checks and
   publish no aborted receipt, progress, event or reference count.
4. Existing identities replay their existing receipt only for the same content.
   Do not replace an old location or resurrect an expired member as a side effect
   of a duplicate request. Frame membership, record location and global ordered
   notification become visible together at the existing publication boundary.
5. Mixed old/new layouts need explicit decoding, bounded validated migration,
   incompatible-writer refusal, restart and real predecessor tests. Unknown or
   contradictory layout fields fail closed. No unbounded startup rewrite.

Orphan discovery must distinguish a live preparation from an abandoned file.
The scope lifetime and durable ownership/history fence must prevent collection
from racing a preparer or a superseded process. If a durable reservation is used,
it is genuine recoverable state with a bounded lifecycle, not a permanent
per-record outbox that recreates the scheduling cost just removed.

## Readers, collection and lock ordering

Admit store operations before their catalog transaction, and keep that admission
through any immutable IO they authorize. Scope quiescence refuses new admission
and drains existing operations before destructive history or filesystem changes.
Do not hold a catalog writer while waiting for a lifetime lock held by a collector
that needs the catalog. Do not open nested top-level store transactions.

Use existing snapshots and current record references to authorize reads. A cache
can reuse only confirmed immutable version metadata or verified immutable bytes;
it cannot cache current grants, source ownership, retention eligibility or holds.
Bound its memory and include misses/cold reads in the envelope.

Collection needs a durable exact-version intent and a current no-reference/no-pin
check. Commit completion only after the required unlink/directory barriers.
Unknown delete outcomes remain recoverable. Read, backup and preparation pins,
current owners and restore history must remain protected. A process-local counter
alone does not establish safe cross-process or restored-history collection.

## Mixed live and expired members

An all-members-retired collector is insufficient. One protected member can pin a
file containing many expired unprotected members indefinitely. Removing only
catalog pointers does not establish a physical retention bound or selective
erasure: a wrapped key stored inside a retained immutable file also remains.

Implement bounded live-member relocation or an equally qualified independent
physical/key lifetime. A relocation prepares and verifies a replacement outside
the writer, then rechecks each member's exact old location, current lifecycle,
owner and history before atomically rebinding unchanged evidence to identical
bytes. Concurrent expiry must not be undone; concurrent preservation must not
lose its readable version. Existing receipts and evidence/journal identities
remain unchanged. Failed or uncertain relocation keeps the old committed copy.

Collect the old version only after its current references and read/backup pins
are gone. Bound work and extra space while relocation is pending; expose
protected growth separately from reclaimable unprotected bytes. Partial-file
expiry/compaction under holds belongs in capacity and recovery qualification.

## Backup, restore and required evidence

A backup must capture and verify every immutable member its catalog snapshot
references, with a read/backup lifetime that prevents deletion while copying.
Missing or corrupt data fails the backup without a success manifest. Restore
checks exact versions, installs an isolated storage scope or enforces actual
quiescence, then creates a new history incarnation before accepting mutations.
Old acknowledgements, work handles and prepared locations cannot cross that
boundary merely because an ID or revision number matches.

Required before enabling:

- Executable publication/relocation/collection model with stale owner, stale
  history, partial expiry, hold/preservation, backup/read pin and failed-publication
  counterexamples; stated filesystem/provider assumptions and selected proofs.
- Both catalogs, real PostgreSQL serializable retries/three-writer races, public
  clients, exact bytes and projections, legacy/mixed restart and real predecessor
  upgrade/refusal. No standalone prototype is the final production result.
- Faults before/after file durability, commit/receipt, current-owner change,
  partial retirement, relocation, uncertain collection and restored history.
- Full archival/preservation/expiry/metadata workload with cold/aged reads and
  physical file/index/WAL accounting, unchanged capture and horizons, 20 percent
  cleanup reserve and bounded unprotected growth. Include preparation, pins,
  orphan recovery and compaction cost; count neither a pointer deletion nor a
  key-reference deletion as proven physical reclamation.

Shared handles, audit, incidents and authority histories still need their own
finite lifetime contracts. A bounded shared-byte file format does not bound the
number of retained resource or history rows.


## Current implementation checkpoint

An uncommitted schema15 candidate now connects real sensor and HTTP/stream
record envelopes to shared local files. It reuses original SSB1 ciphertexts
inside the existing authenticated DSA1 container; raw returned bytes, identities
and public receipts stay unchanged. Shared references bind catalog, installation,
target, record digest, exact file and member alias. The store's transaction gate
protects snapshots through file reads; long backups postpone collection. A
bounded borrowed index cache stores immutable file/index identity only.

Current-reference relocation, a durable deleting state, exact unlink/directory
barriers and restart recovery are implemented. Retention owns one work item per
file. A membership revision fences no-garbage queue completion, because an expiry
can coalesce into an unchanged generic work item. Physical deletion is never
inferred from the pointer change. Focused tests pass, including mixed backup and
restore and expiry while preparing a move. Broad Go/backend/race qualification,
actual schema14 predecessor refusal, small body packing, full metrics/budgets
and sustained performance remain unfinished. The feature is disabled by default.

The new model and its 71-obligation theorem are recorded in the formal ledger;
its assumptions do not automatically qualify the evolving Go implementation.


## Qualified experimental path at 982e2d6

The implementation now covers sensor, HTTP and stream envelopes plus small body
payloads. Large body files keep their existing streaming path. Existing SSB1
ciphertexts are packed into DSA1 without dropping or rewriting raw information.
File kind and current owner bindings separate envelopes from staged/committed
body references. Publication and replay still use current catalog authority.

Physical collection rechecks every current reference, copies live ciphertexts
outside the writer, atomically rebinds unchanged evidence and records deletion
intent, then drains old catalog readers before unlink/directory barriers.
Backup snapshots and current readers postpone deletion; old files are not kept
forever merely because another member remains live. The cache holds at most 64
borrowed immutable authenticated indexes and closes descriptors before unlink.
A membership revision prevents an older no-garbage inspection from consuming a
coalesced expiry hint. Committed status reports publication, relocation, pending
deletion and physical unlink separately from logical expiry. Unacknowledged
preparations/orphans, database/WAL, backups and remote versions remain distinct
physical accounting, not implied erased by those counters.

Full normal and eight-package PostgreSQL/three-writer race checks pass. Actual
schema 14 writer refusal, public HTTP/sensor preservation on shared storage,
real hold/physical-compaction and mixed backup/restore tests pass. Three unsafe
variants fail intended assertions on both catalogs; shared-reference metadata
fuzzing ran 60 s / about 2 million cases without crashes or content mismatch.
[Exact qualification and limits](qualification/concurrency-runs/shared-payloads-checks.json).

This does not establish a capacity tier or a whole-catalog history bound. The
same-source off/on Linux screen is next. Repeated/control, sustained fresh/aged,
protected-growth and physical footprint evidence, actual pending14 creation and
upgrade, whole consumer/lifetime audit and provider qualification remain open.

## Actual predecessor pending-work upgrade

The [normal and race checks](qualification/concurrency-runs/shared-payloads/actual-pending-upgrade/result.json) create real schema-13 and schema-14 bbolt catalogs using the pinned older source. The schema-14 case publishes new shared data after upgrade, restarts with shared admission disabled, and archives and reads both the old pending record and new shared record with exact bodies. This is local format/recovery evidence; PostgreSQL migration and capacity are separate scopes.

## First full-load comparison and scheduler correction

Both [sealed runs](qualification/concurrency-runs/shared-payloads-comparison.json) completed with all 44 hashes verified and every offered HTTP/sensor item accounted for. HTTP durable p95 improved from412ms to352ms, but complete raw/derived expiry fell from672/s to69/s against about1,033/s required with reserve. This is a failed single screening pair, not a capacity qualification or normalized physical-storage saving.

The candidate scheduled each freshly published file for a no-garbage inspection and used the same worker queue for target expiry and physical collection. The measured run had75,246 commits versus21,373 in the baseline and far less target-expiry service. The correction removes initial inspections and schedules the first collection atomically with a real member retirement, on a separate leased worker. Legacy file jobs continue to drain. Current member revision, queued-job identity, lease, preservation, old-reader and directory durability checks remain necessary. A blocked collector test must show target expiry continuing before another unchanged-load comparison.

## Independent physical collector

The correction uses `shared-file-collection` with its own `shared-file-collector` lease, independent of target/remote-segment retention. A newly published all-live file schedules nothing; the first real member retirement enqueues its resource in the same transaction. Existing `retention/f:` jobs still drain through the predecessor path, and new queue state survives ordinary backup/restart. The platform starts the new runner when shared admission is enabled or its catalog has published shared files, including admission-disabled recovery.

This changes scheduling, not collection authority. Both workers keep current lease and exact queued-work checks. The store still serializes relocations, rechecks membership/revision, protects old readers and backups, and confirms exact unlink before physical completion. Regression cases cover coalesced expiry, held-body relocation, a collector blocked at completion while target expiry commits, real retirement restart and legacy jobs. Capacity must be measured on the corrected source before it can be enabled by default.
