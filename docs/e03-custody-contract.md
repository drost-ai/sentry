# E03 evidence custody contract

This document fixes the storage and custody contract that E03 (evidence
custody, archival, catalog and retention) implements. It was written before
acknowledged durability or any persisted format changed (ticket SC-01), and
it is amended only with a dated entry in [section 15](#15-amendments).
What is built, and how far each part is qualified, is reported by the
capability document (`GET /v1/capabilities`), [capabilities](capabilities.md)
and the qualification report `docs/qualification/e03-evidence-custody.md`.
A section here is a contract, not a claim that it is implemented.

The product loop is unchanged: gateways observe, the platform makes evidence
durable and escalates, an external agent investigates and acts through
public interfaces under customer standing grants, and the platform enforces,
records and verifies. E03 adds no model, prompt, reasoning or agent runtime;
its clients are deterministic.

Terms used throughout:

- **Local custody**: the platform host's catalog plus its sealed blob
  files.
- **Archive**: a remote or separately managed object store holding
  encrypted archive segments and manifests.
- **Catalog**: the transactional metadata store, either bbolt or
  PostgreSQL.

## 1. Existing boundaries and what E03 changes

| Boundary | E01/E02 implementation | E03 change |
| --- | --- | --- |
| Catalog | `internal/store`: one bbolt file, buckets of JSON values, single writer, fsync per commit (`docs/evidence-storage.md`) | A backend seam (`internal/catalog`) with two implementations, bbolt and PostgreSQL, that pass one conformance suite. `store.Tx` keeps its API |
| Journal | `journal` bucket: gap-free sequence assigned inside the committing transaction; long-poll wakeups in process | Unchanged semantics on both backends ([section 5.3](#53-journal-order)) |
| Consumer checkpoints | `checkpoints` bucket, written in the consumer's own transaction | Unchanged; durable work queues and leases are added ([section 6](#6-durable-work-leases-and-fences)) |
| Blob staging and publication | `blobs/staging` → fsync → rename → catalog `staged` row → record commit binds it | Unchanged order. An ownership marker binds the blob directory to one catalog, and staging rows coalesce into group commits |
| Producer spool (gateway) | bbolt plus sealed files; records retire only after a durable receipt | Unchanged retirement rule. Delivery becomes concurrent and batched ([section 4](#4-live-delivery)) |
| Transactions and segments | Open, segment and final/abandoned records with platform-verified manifests and running digests; terminal record and checkpoint removal atomic on the gateway | Unchanged. Archive segments group whole records and never re-cut them |
| Actions, grants, verification | Authority checks, budgets, history and notification in one transaction; effective-policy and instance-scoped verification; catalog-backed due work | Unchanged on both backends. Grants gain evidence-custody conditions ([section 9](#9-standing-grants-under-changing-custody)) |
| Upgrades | One-way in-place catalog conversions (`action.UpgradeCatalog`), refused unchanged on any invalid record | Kept for bbolt. bbolt → PostgreSQL is a planned copy into a separate destination ([section 11](#11-migration-backup-and-restore)) |
| Deployment inputs | drostctl profiles, generated configs bound to the reviewed plan, owner-only secrets | Profiles add catalog, archive, key-provider and retention sections. Secret values stay outside profiles ([section 12](#12-profiles-roles-and-permissions)) |

## 2. Four separate custody facts

Every record has four independent facts. No API collapses them into one
boolean.

| Fact | Question it answers | Where it is reported |
| --- | --- | --- |
| Capture completeness | What bytes were observed, retained, inspected and forwarded? Is the transaction open, final or abandoned? | Record body accounting, `completeness`, transaction manifests (E01/E02, unchanged) |
| Local durability | Which component synced which bytes and catalog references, and what failures that storage survives | `durability.state`, `durability.local_durable_at`, `durability.domain` |
| Archive assurance | Has a verified remote copy and its exact manifest and object versions been committed? | `durability.archive` plus the custody history (`GET /v1/evidence/{evidence_id}/custody`) |
| Availability and retention | Can an authorized caller retrieve the bytes now, or are they expired, missing, locked, corrupt or key-unavailable? | Custody status `availability`. Raw reads return a distinct error for each case |

### 2.1 Timestamps

Each stage keeps its own timestamp and clock domain. A difference between
stamps from two hosts is reported only together with the skew bound
measured for those hosts. On one host, stage durations use the same wall
clock. The producer measures its own waits monotonically.

| Stamp | Clock | Set by |
| --- | --- | --- |
| `observed_at` | Gateway | First byte of the transaction (or connection event) |
| `completed_at` | Gateway | Transaction end |
| `sealed_at` (producer_sealed) | Gateway | Record sealed into the spool and fsync'd |
| `local_durable_at` | Platform | Record commit made durable by the catalog |
| escalation `recorded_at` | Platform | Journal event of the escalation |
| `archive_sealed_at` | Platform | Archive segment written and synced locally |
| `archive_uploaded_at` | Platform | Object store confirmed the segment version |
| `archive_committed_at` | Platform | Manifest verified and the catalog commitment durable |
| custody revision `at` | Platform | Each archive or availability transition |

Current timing limitation (Q-01 review, 2026-11-04): the implementation assigns
`local_durable_at` inside the transaction, before projection, flush and commit
finish. A record or receipt is still published only after durable commit, but
that stored stamp alone does **not** measure when durability was achieved.
Escalation event stamps similarly precede their publishing commit. Qualification
must use a separately observed postcommit upper bound: the producer consumes
its successful receipt, or a reader observes the committed escalation. The
500 ms / 2 s objectives are unchanged. Historical measurements based only on
stored transaction stamps do not establish those deadlines.

## 3. Identities and binding

| Identity | Definition | Stability |
| --- | --- | --- |
| Evidence identity | `(installation, target, producer, epoch, sequence)`; `evidence_id = ev1_…` derived from it | Never changes across delivery, batching, archival, eviction, migration, restore or preservation |
| Blob part | `(evidence_id, part)` with part in `request_body`, `response_body`, `upgrade_client`, `upgrade_server` | The plaintext SHA-256 and size come from the sealed record. They are verified on every complete read |
| Transaction | `(target, request_id)`. Its open, segment and final/abandoned records each have their own evidence identity | Segments stay immutable byte ranges `(part, index, offset, length, sha256)`. Archive segments never re-cut them |
| Archive segment | `sg_…` (random, opaque). One immutable encrypted object holding whole records of one installation, target, retention class and time window | The object key is derived from the segment ID only. The exact object version ID is recorded |
| Archive manifest | `drost.sentry.archive-manifest.v1` object for one segment | Binds the segment ID, object key and version, ciphertext SHA-256 and size, key reference, and every contained evidence ID with its keyed digests |
| Preservation copy | `pv_…` job writing preserved segments of class `preserved` | Distinct provenance; the evidence ID is unchanged |

The installation is part of every evidence identity, sealing context,
archive object binding and key-provider encryption context. An archive
segment authenticates its installation, target, class, segment ID, format
version and entry identity. Bytes moved between records, segments, targets
or installations fail verification.

## 4. Live delivery

### 4.1 Durability points

1. The gateway seals a record into its spool and fsyncs it. This is
   `producer_sealed`; it survives a gateway process crash.
2. The producer stages each blob with
   `PUT /v1/producer/blobs/{epoch}/{sequence}/{part}`. The platform answers
   only after the sealed blob file and its directory are fsync'd and the
   staging row is committed.
3. The producer commits records with `POST /v1/producer/records` (one) or
   `POST /v1/producer/record-batches` (many). A record is `local_durable`
   when the catalog transaction that publishes it is durable. That
   transaction contains the record, its projection and derived rows, its
   journal event, its transaction-manifest update, its producer statistics
   and its archive outbox entry (when an archive is configured).
4. The gateway removes a record from its spool only after a receipt for that
   exact record says `committed` or `duplicate`.

No receipt is returned before step 3 is durable. An archive is never in the
live path: the detector reads committed records immediately, whatever their
archive state.

### 4.2 Batch commit

`POST /v1/producer/record-batches` takes
`drost.sentry.producer-batch.v1`:

```json
{"format": "drost.sentry.producer-batch.v1", "records": [ /* producer records, as for /v1/producer/records */ ]}
```

It returns `drost.sentry.producer-batch-receipt.v1`:

```json
{"format": "drost.sentry.producer-batch-receipt.v1",
 "results": [{"index": 0, "evidence_id": "ev1_…", "status": "committed", "receipt": {…}},
             {"index": 1, "evidence_id": "ev1_…", "status": "duplicate", "receipt": {…}},
             {"index": 2, "evidence_id": "ev1_…", "status": "rejected", "error": {"code": "identity_conflict", …}}]}
```

- **Per-record outcome.** Records are applied in array order within one
  catalog transaction, each under its own savepoint. A record's rejection
  rolls back only that record's writes. The response is sent only after the
  transaction is durable, so every `committed` and `duplicate` result is a
  durable receipt.
- **Whole-batch failure.** If the transaction itself fails (catalog error,
  shutdown), the request fails with a 5xx error and nothing in it
  committed.
- **Unknown outcome.** A transport error or lost response means the outcome
  is unknown, not failed. The producer keeps every record and sends it
  again. Identical content returns `duplicate` with the original receipt;
  different content for the same identity is `identity_conflict`.
- **Permanent rejection.** A rejected record's error is permanent for that
  exact content (for example `identity_conflict` or the transaction-order
  conflicts). A transient condition (`epoch_unregistered`,
  `blob_not_staged` after a platform restart, catalog unavailability) has a
  retryable code, and the producer re-registers or re-stages.
- **Limits.** At most `max_batch_records` (256) records and
  `max_batch_bytes` (8 MiB of JSON) per request, with bodies of at most
  64 KiB inline ([amendment](#15-amendments)).
- **Negotiation.** Batching is advertised as the capability
  `evidence.batch_delivery`. A producer that does not see it uses the
  single-record route, and an old producer keeps working against a new
  platform. A producer never discards a record because a platform lacks a
  feature; it waits for one that accepts it, as with producer-record v2.

### 4.3 Producer pipeline bounds

| Bound | Default | Meaning |
| --- | --- | --- |
| `delivery.max_in_flight_uploads` | 8 | Concurrent blob uploads |
| `delivery.max_in_flight_bytes` | 32 MiB | Sum of blob sizes being uploaded. One larger blob is still sent alone, streamed, never buffered |
| `delivery.max_batch_records` | 256 | Records per commit request |
| `delivery.max_batch_wait_ms` | 0 | Extra wait to fill a batch. 0 means a batch is sent as soon as the previous commit returns (natural batching); a record waits at most one in-flight commit |
| `delivery.max_window_records` | 1024 | Pending records read from the spool ahead of commit |

- **Ordering.** Records of one transaction (open, then segments in index
  order, then final/abandoned) are committed in that order, never in
  parallel. Records of different transactions are independent, so a large
  upload never blocks other transactions' small records.
- **No content limits.** Full capture is never truncated, sampled or
  dropped to meet a throughput target. Body inspection bounds are separate
  and unchanged.

### 4.4 Platform group commit

Concurrent commits (batches from several gateways, staging rows) are
coalesced into one catalog transaction where the backend allows it. Each
caller keeps its own savepoint and result, so one caller's error never
affects another's. This trades a bounded queue wait for one sync per group.
The queue wait is published in delivery measurements.

## 5. Catalog backends

### 5.1 The seam

`internal/catalog` defines the backend contract:

- ordered byte keys within named buckets
- point reads, writes and deletes, and ascending or descending prefix scans
- per-bucket counters
- read-only snapshot transactions and serializable read-write transactions

`store.Tx` builds the platform's operations on top of it:

- journal, checkpoints and audit
- sealed values, records, transactions and actions
- a write overlay with savepoints, so both backends support per-record
  rollback inside a batch

| Rule | Meaning |
| --- | --- |
| Atomicity | A state change, its history, journal event, checkpoint and outbox entry commit together or not at all |
| No nesting | A transaction never opens another. `DetectNestedTx` remains enforced in tests on both backends |
| No external I/O inside | No network or model work runs inside a transaction. Sealed local-file reads used by projections (`BlobPrefix`) are allowed; they read only bytes this host already synced |
| Whole-transaction retry | A backend may run a read-write function more than once after a serialization failure. Functions have no effects outside their transaction; callers' result variables are reassigned on each run |
| Consistent reads | A read transaction sees one committed snapshot. Scans are paged internally without changing that snapshot |
| Ordered keys | Keys compare as bytes. Cursors, page tokens and journal positions are identical on both backends |

### 5.2 PostgreSQL

- **Server.** PostgreSQL 17 (pinned: [section 13](#13-dependencies-and-reference-artifacts)).
  Catalog tables live in one schema per installation:
  - `catalog_entries(bucket, key, value)` (primary key `(bucket, key)`)
  - `catalog_counters(bucket, value)`
  - `catalog_meta(key, value)`
  - `schema_migrations(version, …)`

  Values are the same sealed or JSON documents bbolt stores. The schema is
  a typed key space, not an ORM mapping.
- **Isolation.**
  - Read-write transactions run at `SERIALIZABLE`. A serialization failure
    or deadlock (`40001`, `40P01`) reruns the whole logical transaction,
    with jittered backoff, up to a bounded number of attempts.
  - Read transactions run at `REPEATABLE READ READ ONLY`.
  - Within the active platform, read-write transactions are additionally
    serialized in process, as with bbolt. This avoids retry storms on the
    journal counter that nearly every write updates. Throughput comes from
    group commit, not from parallel writers.
- **Ownership fence.** Opening the catalog takes an owner lease, the
  session advisory lock of the installation, and increments
  `owner_generation`. Every read-write transaction re-reads
  `owner_generation` and aborts if it changed. A stale platform process can
  therefore never commit after a newer one took ownership, even if its own
  lock connection was lost.
- **Roles.**
  - The schema owner (DDL, migrations) and the runtime role (DML on the
    catalog tables only, no DDL, no TRUNCATE) are different PostgreSQL
    roles.
  - drostctl and `sentry-platform migrate` use the schema-owner connection;
    the runtime uses its own.
  - Read-only data readers and backup roles are optional and separate.
- **Connections.**
  - DSNs come from owner-only secret files and are never logged or printed.
    Connection errors are reported without the DSN or password.
  - TLS with full verification (`sslmode=verify-full` and a CA file) is
    required unless the server is reached over a Unix socket or loopback in
    an explicitly local profile.
  - Statement logging is off for the runtime role's session. Parameters
    are opaque bytes. Server logs can still contain statement text on
    error; parameter values are not logged by default. This is checked by
    the leak scan.
- **Migrations.**
  - Versioned SQL migrations run under an exclusive migration fence (an
    advisory transaction lock) in one transaction each, verify their
    result, and record the version and checksum.
  - A database whose schema version is newer than the binary, or whose
    applied migration checksum differs, is refused unchanged.
  - The runtime role cannot run migrations.
- **Durability domain.** A PostgreSQL commit reported to Sentry has its
  WAL flushed on the server, and producer receipts rely on it. The catalog
  enforces this:
  - Each connection's effective `synchronous_commit` is checked when it
    opens, including after a reconnect. `off`, whether it comes from the
    DSN, the role or the database, is replaced by `on`. `local`,
    `remote_write`, `on` and `remote_apply` all wait for the local flush
    and are kept.
  - Every read-write transaction reads the setting with its owner check,
    in the same round trip, and refuses to commit while it is `off`.
  - Opening the catalog (start, `preflight`, migration tooling) refuses a
    server running with `fsync=off` or `full_page_writes=off`.

  The operator still owns the server's storage: a `wal_sync_method`
  that does not flush the device cache (macOS without
  `fsync_writethrough`), or a volume that acknowledges writes it has not
  persisted, is outside what a session can check.
  A PostgreSQL commit does not replicate the platform host's blob files.
  `durability.domain` names both: for example
  `catalog=postgresql,blobs=platform-host`.
- **Availability.** PostgreSQL availability is separate from application
  availability. One active platform is the supported topology (SD-02); a
  standby platform is not provided by E03.

### 5.3 Journal order

- **Gap-free and in commit order.** The journal counter is a catalog row
  updated in the committing transaction. On bbolt there is one writer. On
  PostgreSQL, two transactions that both update the counter cannot both
  commit with overlapping snapshots: one of them is retried. Sequence N+1
  is therefore never visible before N, and an aborted transaction leaves no
  gap.
- **No skipped holes.** A consumer that reads up to the head can never
  later see an earlier sequence appear.
- **Wakeups are hints.** Wakeups (in-process channels; database
  notifications if used later) only trigger reads. Correctness comes from
  reading the committed journal and from checkpoints.
- **Pruning.** Retention pruning raises a floor. A cursor below the floor
  receives `cursor_expired`, never fabricated continuity.

## 6. Durable work, leases and fences

| Mechanism | Contract |
| --- | --- |
| Outbox | Work (archive a record, re-verify a control, reconcile custody, run retention or preservation) is a catalog row written in the transaction of the transition that causes it. In-memory queues are caches of it |
| Discovery | Each worker scans its committed due work at start and periodically, so lost wakeups only add latency |
| Lease | `lease/<worker>` holds the owner, a monotonically increasing generation and an expiry. Taking or renewing it is a transaction |
| Fence | Every consequence a worker commits (state change plus checkpoint or outbox removal) checks the worker's lease generation in the same transaction. A paused or expired owner's commit fails. Its completed external I/O (for example an uploaded object) is not assumed to have failed or succeeded; the next owner reconciles it |
| Idempotency | Consequences are keyed by the work item. Repeating a step after a crash finds the existing result |
| Lanes | Control work (verification, revalidation, custody reconciliation, gap handling) has its own queue and worker, separate from bulk archival. Bulk archive backlog cannot delay control work |
| Observability | Queue depth and the oldest item's age per lane appear in platform health |

One active detector remains the topology. Its journal checkpoint is written
atomically with its incidents and escalations, unchanged. E02's
verification freshness is preserved:
- effective-policy, instance and membership scopes
- retirement of stale verification
- release verification
- catalog-backed due work (`action.Service.Due`)

## 7. Local blob custody

- The blob directory carries `blobs/OWNER.json`, binding the installation
  and the catalog's random `catalog_id`. Opening a catalog whose ID differs
  from the marker, or a non-empty blob directory without a marker, is
  refused. A new catalog never adopts or deletes another catalog's blobs.
- Schema 7 adds an exclusive OS lock on `.sentry-platform.lock` in the state
  directory, acquired before database ownership. The lock file is never
  unlinked by shutdown. Accepted filesystem operations, background workers,
  backup and offline migration/restore cleanup retain ownership until they
  exit. New operations fail once closing starts. A stuck worker keeps the
  lock until it exits or its process terminates; shutdown does not release
  it while the worker can still mutate files. Stalled HTTP uploads are closed
  after the graceful shutdown period. Local filesystems supporting `flock`
  are required; network filesystems are unqualified. Do not replace or move
  an active state directory or its lock file.
- Stop an older process before upgrading. Older binaries refuse schema 7 on
  reopening; the marker cannot stop an already-running old process or cancel
  an external object-store request. A restore must still respect provider
  deletion/quiescence requirements. The local lock is not an S3 fence.
- Runtime orphan collection checks upload ownership before its reference
  snapshot as well as before removal. Otherwise a body could be adopted
  between the snapshot and a later ownership check. Blob identities are
  never reused within the owned directory.
- References never commit before their bytes are synced
  ([section 4.1](#41-durability-points)).
- Orphan removal runs only for the owned directory:
  - at start-up, before serving
  - during operation, only for staging files older than the staging
    timeout that are not registered as in flight in this process
- Reader leases (in process) register every raw read and archive upload
  that reads a local blob. A retention or eviction delete waits for leases
  on that blob up to a bound. If a lease outlives the bound, the deletion
  is postponed (reported as `blocked: reader`), not forced under a reader.
  A read that loses its file mid-stream returns an explicit error, never
  truncated bytes.

## 8. Archive

### 8.1 Segments and manifests

Archive segments use format `DSA1` (`drost.sentry.archive-segment.v1`). The
byte-level specification is in [archive-format](archive-format.md).

- **Contents.** A segment holds whole records of one installation, target,
  retention class and time window: each record's sealed envelope plaintext
  and its body parts. It is bounded by `archive.segment_max_bytes` (64 MiB)
  and `archive.segment_max_records` (4096), and sealed when its oldest
  record has waited `archive.segment_max_age_s` (30 s).
- **Payload key.**
  - Each segment has a fresh 256-bit payload key from the configured key
    provider ([section 8.2](#82-key-providers)).
  - The wrapped key and its encryption context are stored in the segment
    header and in the catalog.
  - Entries are AES-256-GCM STREAM frames (the SSB1 construction with an
    externally supplied key). Their AAD binds the segment ID, entry index,
    evidence ID and part.
- **Index.** The entry index (offsets, lengths, plaintext sizes and
  plaintext SHA-256 digests) is encrypted under the segment key. Retrieving
  one entry reads the header, the trailer, the index (≤ 4 MiB) and that
  entry's byte range. Nothing is decompressed, and allocation is bounded.
- **Object key.** `<prefix>/seg/<segment_id>.dsa`. It contains no target
  name, URL, credential or personal identifier.
- **Manifest.** `<prefix>/manifests/<segment_id>.json`
  (`drost.sentry.archive-manifest.v1`). It binds:
  - the segment ID, object key, exact version ID, ciphertext SHA-256 and
    size
  - the key reference
  - the evidence IDs and identities it contains, each with a keyed digest
    (HMAC under the installation MAC subkey), never a plaintext digest

### 8.2 Key providers

| Provider | Profile | Behavior |
| --- | --- | --- |
| `local` | bbolt/local and engineering profiles | A separate owner-only archive key file (`drost.sentry.local-key.v1`). Several key versions can be loaded for rotation: new keys wrap with the newest, old ones only unwrap |
| `aws-kms` | Customer AWS adapter (SC-17 required before any provider claim) | `GenerateDataKey` (AES_256) and `Decrypt` with an encryption context of installation, target, class, segment ID and format. The key ARN is configured, never discovered |

- Key wrapping is separate from payload encryption. Unwrapped payload keys
  are cached in a bounded LRU (`keys.cache_entries` 256,
  `keys.cache_ttl_s` 300) in process memory only. Process memory, swap and
  core dumps can contain cached keys. Guaranteed zeroization is not
  claimed.
- Unavailable, denied or throttled key operations are an explicit state
  (`key_unavailable`):
  - Archive sealing pauses; local live custody continues within spool and
    disk capacity.
  - Reads return `key_unavailable`.
  - Nothing falls back to another provider or to plaintext.
  - A local provider is selected explicitly; it is never an automatic
    fallback for KMS.
- Existing SSB1 blobs and sealed values keep their readers. Archive
  segments add a reader. Old formats stay readable after rotation.

### 8.3 Object-store contract and commitment

Two adapters implement one object-store contract:
- `local`: a directory with immutable versions, used for engineering.
- `s3`: the AWS SDK for Go v2, against S3, or against the test-only
  protocol fixture in development.

| Operation | Rule |
| --- | --- |
| Publish | Conditional create (`If-None-Match: *`) on a versioned bucket, with a full-object SHA-256 checksum. The returned version ID is recorded. A precondition failure means an object already exists: it is adopted only if its checksum and size match the sealed segment, otherwise it is reported as a conflict and a new segment ID is used. Nothing is overwritten |
| Multipart | Used above `archive.multipart_threshold` (16 MiB). The upload ID is recorded before parts are sent. Restarts list the parts and either complete or abort only that recorded upload. Unrecorded uploads under the installation prefix older than the cleanup bound are aborted, never those of another prefix |
| Commit proof | A segment's records are `remote_committed` only after, in order: (1) the segment object version was confirmed by a HEAD returning the same size and SHA-256 checksum, (2) the manifest was published and read back byte-identical, (3) the trailer and index were read back and decrypted, proving the key unwraps, and (4) the catalog commit recording versions and per-record state is durable. A PUT response or ETag alone is never a commitment |
| Local copy | The last local copy of a record's bytes is kept until its commitment is durable, and then until the retention policy allows eviction |
| Roles | The archive writer can put objects and run multipart uploads; it cannot delete versions or change bucket configuration. Readers read. Deletion uses the retention role ([section 10](#10-retention-holds-and-preservation)) |
| Preflight | The adapter reports versioning, lifecycle rules, Object Lock and default retention, and encryption settings. A suspended or disabled versioning setting, or a lifecycle rule that would expire current or noncurrent versions under the prefix earlier than the policy, is an incompatibility. It is refused at plan time, not silently accepted |
| Never by default | No Object Lock enablement, bucket policy or lifecycle change, and no KMS key creation, scheduling or destruction |

### 8.4 Assurance states and history

`durability.archive` takes one of these values (E01 told clients to treat
unknown values as not remotely committed):

| State | Meaning |
| --- | --- |
| `local_only` | No archive is configured for this target or class |
| `pending` | Queued for archival or in an uncommitted segment |
| `remote_committed` | Commitment proof complete ([section 8.3](#83-object-store-contract-and-commitment)) |
| `overdue` | Pending longer than `archive.overdue_after_s` (default 600). Not a loss claim |
| `confirmed_lost` | Reconciliation established that no committed copy exists and the required local copy is missing or fails verification |

Custody history appends revisions; it never rewrites one. Transition names:
- `queued`
- `committed`
- `overdue`
- `lost`
- `recovered` (a later commit or restored copy after `overdue` or
  `confirmed_lost`)
- `expired` (retention)

Each revision records the time, the reason and the segment ID. A lost
notification or timeout never produces `confirmed_lost`. A commitment
appends `custody.changed`. It never re-emits `observation.recorded`, never
re-runs detection as new evidence, and never duplicates an incident or
action.

### 8.5 Retrieval

The raw-read endpoints are unchanged and return the same bytes under the
same evidence ID from local custody or from the exact archived version. The
platform chooses the source. Every response is verified against the
record's sealed digests; unverified bytes are never served as complete.

| Outcome | HTTP | Code |
| --- | --- | --- |
| Not in the caller's scope | 404 | `not_found` (no cross-target disclosure) |
| Missing raw-read capability | 403 | `raw_read_not_granted` |
| Expired by retention (tombstone) | 410 | `evidence_expired` |
| Required copy missing or lost | 410 | `evidence_missing` |
| Integrity failure | 500 | `evidence_integrity_failed` |
| Key provider unavailable or denied | 503 | `key_unavailable` |
| Archive temporarily unreachable and no local copy | 503 | `archive_unavailable` |

Raw-read audit entries record the source (local, archive or preserved) and
every failure. `GET /v1/evidence/{evidence_id}/custody`
(`drost.sentry.custody-status.v1`) reports the four facts and the custody
history to any principal that can read the observation.

### 8.6 Archive health

The archive component of platform health reads exact segment counts and
current pending statistics in one catalog snapshot. Pending age and the
ordinary pending count limit retain their existing meanings. For segments,
the platform counts committed, conflict and other readable states from the
same typed segment documents used for custody. A malformed segment row
makes the counts unavailable.

New and existing catalogs build the segment counts in the retention writer
lane. Each advancement seeks from the last completed key, handles at most
16 rows, and stops decoding after passing 1 MiB of segment values. The
checkpoint and counted changes commit with the affected segment rows.
Inserts, state changes, and removal after resource history expires affect
the counts. Rewriting a segment in the same state and admitting an offer
without a segment mutation leave the counts alone.

The checkpoint has a MAC over its format, catalog identity, owner
generations, cursor, readiness and counts. A restart resumes a checkpoint
only across adjacent Store opens, and PostgreSQL also checks its independent
catalog owner generation. Restore and untracked segment changes through the
Store invalidate the checkpoint. Absent, unverified and incomplete counts
degrade the archive component with no current totals while the background
worker rebuilds. A corrupt authoritative segment keeps the component
degraded until that row is repaired or removed. The MAC validates the
checkpoint bytes. Segment row validation occurs during backfill and
transactional mutations, with custody and payload verification still
performed by their existing readers. Direct catalog edits outside the Store
and supported restore procedures are outside this accounting contract.

## 9. Standing grants under changing custody

Grant constraints keep their E01/E02 meaning, and E03 adds optional
conditions. Absent fields mean the E01/E02 behavior, so no existing grant
silently gains a requirement.

| Constraint | Values | Meaning |
| --- | --- | --- |
| `min_evidence_durability` | `local_durable` (existing default), `remote_committed` | `local_durable` permits acting on locally durable evidence before archive commitment. `remote_committed` waits for commitment and is refused before it with `evidence_durability_insufficient` |
| `max_archive_pending_seconds` (new) | 1–604800, optional | Under `local_durable`, every cited record still `pending` or `overdue` must have waited no longer than this |
| `allow_archive_overdue` (new) | boolean, default true | `false` refuses citing `overdue` evidence |
| `require_complete_capture` (new) | boolean, default false | Cited records must have `completeness: complete` |
| `min_evidence_finality` | `final` (default), `open` | Unchanged (E02) |

- **Never qualifies.** `confirmed_lost` and `evidence_expired` records never
  satisfy any grant.
- **Where checks run.** Previews, creation and renewal check the conditions
  at the decision instant.
- **Active controls are reconciled** when one of their cited records
  changes custody state, when a pending age bound elapses (periodic
  revalidation), or when the grant is revised or revoked:
  - A control whose conditions no longer hold is withdrawn through the
    existing revocation path, with `actor: platform` and the reason
    recorded. An `action.reassessment_requested` event tells the external
    agent.
  - Recovery never reinstates a withdrawn, revoked or expired control, and
    never extends a TTL. New action needs a new request under current
    authority.
- **Replay and restore.** Archive replay or restore never extends expiry
  and never makes old verification current.

## 10. Retention, holds and preservation

### 10.1 Policy

- Deletion is off until a target has an explicit retention policy revision
  (`drost.sentry.retention-policy.v1`) that a custodian principal applies
  after a dry-run plan.
- Evaluation presets: routine raw 7 days, derived history 30 days,
  preserved data selected separately. They are configurable planning
  defaults, not legal or compliance promises.
- The policy names its ownership scope: the installation, the archive
  bucket and prefix, and the catalog ID. Objects, versions or files outside
  that scope, including predecessor installations' data, are never adopted
  or deleted.

| Data class | Location | Retention dependency |
| --- | --- | --- |
| Raw record envelope and bodies | Local blobs, catalog record row | Routine raw period; held or preserved records excluded; archive commitment required before local eviction when an archive exists |
| Archive segment versions | Object store | Deleted only when every contained record is expired and none is held. Exact versions only. Locked or denied deletions stay `blocked` |
| Projections, features, transaction rows | Catalog | Derived history period. Tombstones keep evidence ID, target, class, time and reason |
| Incidents, actions, assessments, audit | Catalog | Not deleted by routine retention in E03 |
| Gateway spool | Gateway | Already removed after durable receipt |
| Backups, PostgreSQL WAL, bbolt free pages, filesystem and storage snapshots, caches | Operator-managed | Not erased by deleting rows. No erasure claim |

### 10.2 Ordering of holds, reads and deletion

Deletion runs in three steps:

1. **Plan.** Eligibility is evaluated and a deletion intent row is
   committed in one transaction that checks holds, preservation claims and
   pending archive state.
2. **Dispatch.** The intent is marked `dispatched` before the irreversible
   operation starts. The dispatching transaction re-checks the protections
   and the target's current policy revision: deletion must still be
   enabled, and the record must still be old enough under that revision's
   period for the phase. Otherwise the intent is `cancelled` with the
   reason, and the record is planned again if a later revision makes it
   eligible. A dispatched intent records the revision that authorized it.
3. **Complete.** The object, version or file is removed and the intent is
   marked `done`, or `blocked` with the provider's reason (locked, denied,
   lifecycle conflict).

A hold, preservation claim or policy revision committed before dispatch
cancels the intent. A hold requested after dispatch is answered `too_late`
with the intent ID, or reports the true final result once the deletion
completes. A hold is never reported as protecting bytes that are already
gone. A policy revision, including one that disables deletion, does not
undo a dispatched deletion: its tombstone is committed, and its file or
version removal finishes. The policy's `status.dispatched` counts those
still finishing. A new archive segment deletion starts only while a policy
enables deletion; until then its check waits.

**Catalog-only deletion** (amended for KS-19 Q-01). A deletion with
nothing outside the catalog to remove (derived data always; raw bytes of a
record whose bodies the catalog holds, which includes every sensor record)
is not split into steps. The transaction that selects the record checks
the same protections as dispatch, and that the policy revision the pass
read is still current and enabled. It then commits the tombstone with a
`done` intent marked `catalog_only` under that revision, so the deletion
is never planned or dispatched. A hold or claim committed before that
transaction protects the record; one committed after it is answered
`too_late` with the done intent. A revision applied after the pass read
its policy leaves the pass planning under the old revision, and dispatch
checks the plan as above. When the record's derived period has passed
too, its derived data expires in the same transaction, unless it is held,
claimed or preserved (a preserved record keeps its derived history).
Records with blob files keep the three steps. Their derived data follows
in the transaction that marks them done, under the policy current then.
Intents planned before this amendment complete at dispatch, also
catalog-only where no file remains.

**Writer budget.** Retention shares the catalog's single writer with
capture, actions and detection. A retention transaction aims to hold it
under 50 ms. Past that, the next transactions take half as many records,
down to 16; well under it, they take more, up to 256. After a long
transaction retention pauses briefly, so waiting writes go first.
`/v1/health` reports retention's completed expiries, intent rows,
transactions, keys written and writer time.

Eligibility is by observation time, whatever the arrival order. A record
committed after planning passed its observation time (a delayed spool
replay or backfill) is queued for the next pass at ingestion, and expires
like any other record.

### 10.3 Preservation

- Preservation jobs (`drost.sentry.preservation-job.v1`) snapshot an exact
  selection when they are created: cited evidence, an incident revision's
  evidence, or an action's citations. Each job records the requester,
  reason and policy revision.
- For each record the job reads and verifies the source (local, archive or
  existing preservation), re-encrypts it under a fresh preservation payload
  key in class `preserved`, publishes a verified preserved manifest, and
  only then releases the routine-deletion dependency.
- A preserved copy never reuses or rewraps a routine payload key. Losing
  routine keys or copies does not affect preserved data, and keeping
  preserved data keeps no key that decrypts unrelated routine ciphertext.
- Missing sources produce an `incomplete` job naming them. Remaining
  sources stay protected until a final state.

## 11. Migration, backup and restore

- **bbolt → PostgreSQL migration.** A plan is bound to the source
  inventory:
  - the catalog file digest and schema version
  - the key ID and installation
  - the blob inventory digest and the counts per bucket

  Applying the plan:
  1. Requires the source platform stopped and refuses source drift.
  2. Copies every key and counter into an empty destination schema.
  3. Copies blob files into the destination's own owned blob directory.
  4. Validates primary rows and secondary indexes:
     - observations by time
     - target action indexes
     - idempotency owners
     - journal continuity and checkpoints ≤ head
     - transaction manifests against segment records
     - blob references and authentication
  5. Switches the profile to the destination.

  The source is never modified or erased. Unknown formats or corrupt
  relationships abort with the destination left empty, and repair options
  are reported rather than invented.
- **Backup.** `drostctl local backup` writes a backup manifest
  (`drost.sentry.backup-manifest.v1`) containing:
  - a consistent catalog snapshot (one read transaction)
  - the blob files it references
  - archive object references
  - key identifiers (never keys)
  - the list of records whose raw bytes were only pending archive at
    snapshot time

  Raw archive objects and key material are separate responsibilities,
  named in the manifest. The snapshot time is the recovery point.

  No blob file is removed while a backup establishes its snapshot and
  leases. The manifest is written only after every local payload the
  snapshot requires (each blob row in state `committed`, as a file or in
  the catalog) was copied and authenticated with its size and keyed
  digest; otherwise the backup fails, names the payloads and leaves no
  backup directory.
- **Restore.** Restore always creates new state:
  - It increments the installation's restore generation and records the
    restore's unique ID, the incarnation identity of the recovery history
    it begins. Event cursors and policy sets name it, so two restores of
    one backup never accept each other's cursors or acknowledgments
    ([recovery.md](recovery.md)).
  - Every executor instance must re-register.
  - Producer epochs continue.
  - Expired controls expire.
  - All stored verifications are retired to `superseded_verification` and
    re-verified.
  - Any emergency restoration that was active, or `closure_pending`, in the
    snapshot is fenced: it cannot be reissued, and its activation cannot be
    returned again.
  - If safe continuation cannot be established, the platform starts in
    `recovery_required` and serves no new actions until an operator
    confirms.

  Measured RPO is the age of the snapshot; measured RTO is reported per run.

## 12. Profiles, roles and permissions

| Profile | Catalog | Raw custody | Keys | Qualification level |
| --- | --- | --- | --- | --- |
| `local` (existing) | bbolt | Local sealed blobs; no archive (`local_only`) | Local key files | E01/E02 accepted behavior; E03 parity |
| `engineering` | PostgreSQL 17, real process or service | Local live custody plus `local` archive adapter, or `s3` adapter against the test-only protocol fixture | Local provider; `aws-kms` client against the test-only KMS fixture | E03 engineering evidence (SC-01–SC-16) |
| `aws` | PostgreSQL (customer-supplied) | Local live custody plus S3, exact versions | Customer KMS key | Adapter implemented. Unqualified until SC-17 runs in an authorized AWS environment |

A protocol fixture proves only that the adapter speaks the documented
protocol to an independent process. It is not AWS qualification and is
never advertised as such.

| Role | Component | Permissions |
| --- | --- | --- |
| Installer / schema owner | drostctl, migration | PostgreSQL DDL on the installation schema; creates runtime roles |
| Runtime catalog | sentry-platform | DML on catalog tables only |
| Archive writer | sentry-platform archive worker | `s3:PutObject` and multipart actions under `<prefix>/seg/*` and `<prefix>/manifests/*`; `s3:GetObject`, `s3:GetObjectVersion`, `s3:ListBucketVersions` (prefix condition), `s3:GetBucketVersioning`, `s3:GetLifecycleConfiguration`, `s3:GetBucketObjectLockConfiguration`, `s3:GetEncryptionConfiguration`; `kms:GenerateDataKey` and `kms:Decrypt` on the configured key with an encryption-context condition on installation |
| Archive reader | sentry-platform read path | `s3:GetObject`, `s3:GetObjectVersion` under the prefix; `s3:ListBucketVersions` with a prefix condition to authenticate absence after an ambiguous S3 denial; `kms:Decrypt` with the installation context condition |
| Retention deleter | sentry-platform retention worker (separate credentials) | `s3:DeleteObjectVersion` under the prefix only, plus `s3:ListBucketVersions` (prefix condition) |
| Key administrator | Customer | Key creation, policy and rotation. Sentry never holds these |

Multipart-upload listing needs the explicit named-bucket `s3:ListBucketMultipartUploads`
permission; AWS does not support a prefix condition on it. The adapter still
supplies its installation prefix, but strict upload-metadata isolation requires
a dedicated bucket. This exception does not grant object read, write, delete or
Object Lock bypass outside the scoped object permissions.

The exact IAM policy documents and the SC-17 environment manifest are in
[aws-environment-plan](aws-environment-plan.md).

## 13. Dependencies and reference artifacts

Pinned during SC-01 after license and provenance review. The full inventory
and review notes are in [dependencies](dependencies.md). Modules are added
to `go.mod` by the ticket that first links them.

| Artifact | Pin | License | Use |
| --- | --- | --- | --- |
| PostgreSQL server (reference image) | `postgres:17.11-bookworm` `sha256:858bb5e98eed02eb8cafbcdc007f9a65d1b613972028944a8ec2133ccaf80d27` (index digest) | PostgreSQL License | Engineering Compose profile and Linux qualification. Not linked |
| PostgreSQL server (developer host) | Whatever PostgreSQL ≥ 17 is installed (here Homebrew 17.4, behind the 17.11 minor release) | PostgreSQL License | Native test harness; the version is recorded in every run |
| `github.com/jackc/pgx/v5` | v5.11.0 (2026-09-07) | MIT | PostgreSQL driver (plus `pgpassfile` v1.0.0, `pgservicefile` v0.0.0-20240606120523, `puddle/v2` v2.2.2, all MIT; `x/sync`, `x/text`, BSD-3-Clause) |
| AWS SDK for Go v2 | core v1.47.3, `service/s3` v1.114.3, `service/kms` v1.61.4, `config` v1.33.9, `credentials` v1.20.9 (all 2026-10-09) and their SDK-internal modules; `smithy-go` v1.28.5 | Apache-2.0 (NOTICE carried); nested copies of Go code under BSD-3-Clause | S3 and KMS adapters |
| S3/KMS protocol fixture | This repository (`sentry-fixture s3kms`) | Drost-owned | Test-only independent process. No third-party object server is distributed |

No agent SDK, model client or proprietary agent dependency enters the
platform. The object-store fixture is written from the public S3 and KMS
API documentation; it is not a self-hosted storage product.

## 14. Defaults, reference load and compatibility

### 14.1 Defaults

| Setting | Default | Bound |
| --- | --- | --- |
| `delivery.max_in_flight_uploads` | 8 | 1–64 |
| `delivery.max_in_flight_bytes` | 32 MiB | 1 MiB–1 GiB |
| `delivery.max_batch_records` | 256 | 1–256 |
| `delivery.max_batch_wait_ms` | 0 | 0–1000 |
| `archive.segment_max_bytes` | 64 MiB | 1 MiB–1 GiB |
| `archive.segment_max_records` | 4096 | 1–65536 |
| `archive.segment_max_age_s` | 30 | 1–3600 |
| `archive.multipart_threshold` | 16 MiB | 5 MiB–5 GiB |
| `archive.overdue_after_s` | 600 | 60–604800 |
| `archive.evict_local_after_s` | absent (local copies kept) | 1–31536000 |
| `archive.lost_recheck_s` | 3600 | 1–604800 |
| `keys.cache_entries` | 256 | 0–65536 |
| `keys.cache_ttl_s` | 300 | 0–86400 |
| Catalog transaction retries (PostgreSQL) | 12 attempts, 2–200 ms jittered backoff | Fixed |

### 14.2 Reference load (SC-14)

| Profile | Requirement |
| --- | --- |
| Hardware | Declared ≥ 4 vCPU / 8 GiB local reference. The actual host, OS, storage and background load are reported with every run |
| Sustained | 100 requests/s with 4 KiB request and response bodies for ≥ 10 minutes. Targets: p95 observed → `local_durable` ≤ 500 ms; p95 observed → escalation ≤ 2 s for qualifying synthetic observations |
| Burst | 100 concurrent 64 KiB uploads. Targets: first usable evidence ≤ 2 s; every final record durable ≤ 5 s after the last response |

Development-machine figures are engineering measurements, not production
SLAs.

### 14.3 Baseline (E02 serial delivery, measured before any change)

`TestE03DeliveryEnvelope` on the two-gateway native foundation at the
published E02 merge with delivery tracing only. The results are in
[`baseline/delivery-e02-serial.json`](customer-evidence.md#early-compose-foundation)
(three runs per workload, development Mac).

| Workload | observed → `local_durable` p50 / p95 | Explanation from the stage trace |
| --- | --- | --- |
| Light: 60 at 5/s | 36–37 ms / 48–49 ms | Seal about 9 ms, queue about 8 ms, blob stage about 17 ms, record commit about 9 ms. A 64 KiB file sync costs p50 4.2 ms on this host (F_FULLFSYNC) |
| Burst: 500 over two gateways | 12.2–13.0 s / 22.2–23.1 s | Each record is delivered alone: one blob PUT and one record POST, each waiting for the platform's syncs, then a spool delete. That is about 86 ms per record, so each gateway delivers about 11.6 records/s and both together about 21/s through the platform's single catalog writer. Queue wait (sealed → picked) is p50 9.5–11.0 s. Gateway sealing also queues under the burst (completed → sealed p50 1.9–2.7 s) |
| 100 × 64 KiB uploads | first usable evidence 29–32 ms; first final record durable 7.8–9.1 s; all finals 18.3–19.9 s after the last response | Each upload becomes four records (open stage, two 64 KiB segments, final). The 400 records are delivered serially in sequence order, so the first final record waits behind the open and segment records sealed before it |

These numbers explain E02's open item 6: the first-record delay is queueing
behind serial per-record round trips and syncs, not slow storage of large
bodies.

### 14.4 Compatibility ledger

| Format or contract | Old | New | Readers and writers | Upgrade order | Migration | Rollback | Test |
| --- | --- | --- | --- | --- | --- | --- | --- |
| Producer delivery | Single record (`/v1/producer/records`) | Adds `/v1/producer/record-batches` (`producer-batch.v1`, `producer-batch-receipt.v1`) | The new platform accepts both. The new producer uses batches only when the capability is advertised | Platform before gateways (as for producer-record v2) | none | An old producer keeps working | `internal/ingest`, `internal/gateway/producer` batch tests |
| Producer record | v1, v2 | Unchanged | — | — | — | — | Existing |
| Catalog (bbolt) | `schema_version` 1 plus action and assessment markers | `schema_version` 2: new buckets (custody, outbox, leases, retention) and the blob ownership marker | E03 opens version 1 and converts it once to version 2 before serving (additive; no existing value rewritten). E01/E02 binaries refuse version 2 ("unsupported catalog schema version"), so they never run against custody state they would ignore | Stop; start the E03 binary | In place, one transaction, marker `schema-2` | Restore a copy taken before the upgrade (`drostctl local backup`, or a file copy while stopped) | Real E01/E02 binary upgrade scripts |
| Catalog (PostgreSQL) | — | Schema migrations 1… | E03 only | — | bbolt → PostgreSQL copy migration | Keep using the untouched bbolt source | Migration tests from real E01/E02 state |
| Catalog record layout (both backends) | `schema_version` 2: sealed envelope inside the record row | `schema_version` 3 (KS-19 Q-01): the envelope apart, in `record_envelopes`, unchanged bytes and context | Version 3 reads both layouts and writes new records split. Version-2 binaries refuse version 3 ("unsupported catalog schema version") | Stop; start the new binary | At first open the version marker only; then a background migration in bounded, resumable steps with a completion marker (`catalog_layout` health) | Restore a backup taken before the upgrade into separate state; no in-place downgrade | `internal/store` layout tests, backup and restore mid-migration |
| Blob directory | No marker | `blobs/OWNER.json` | E03 writes the marker when it first opens an E01/E02 catalog with its existing blobs | — | Marker written at first E03 open | Harmless to older binaries (ignored file) | Store ownership tests |
| Observation | `durability.archive` always `local_only` | Adds `pending`, `remote_committed`, `overdue`, `confirmed_lost` (pre-announced) and `durability.domain` | Profiles without an archive keep `local_only` | — | — | — | Schema tests |
| Custody status | — | `custody-status.v1` | New | — | — | — | API tests |
| Archive segment and manifest | — | `DSA1` / `archive-manifest.v1` | New | — | — | — | Format and fuzz tests |
| Grant constraints | E01/E02 fields | Optional `max_archive_pending_seconds`, `allow_archive_overdue`, `require_complete_capture` | Absent means E01/E02 meaning. E02 platforms refuse grants carrying unknown fields (strict decoding) | Platform first | none | Revise the grant without the new fields | Grant tests |
| Principal roles | admin, producer, executor, reader, defender | Adds `custodian` (retention and holds only) | Existing principals unchanged; clients that enumerate roles must accept the new value | Platform first | none | Revoke custodian principals | Retention API tests |
| Key references | Local key file per component | Adds archive key ring and KMS key references (catalog rows; segment headers) | New | — | — | — | Key tests |
| Policy cache (gateway) | Sealed v2 | Unchanged | — | — | — | — | Existing |
| Emergency restorations | Generation per restoration | Adds `restore_fenced` and the restore generation | Restored catalogs fence pre-snapshot activations | — | Applied at restore | — | Restore tests |
| Journal cursors | `seq` positions, `cursor_expired` below floor | Unchanged on both backends | — | — | Migration preserves sequences and floor | — | Cursor conformance |
| Producer settlement (E03 #1257) | — | `POST /v1/producer/settlements` and `/v1/sensor-producer/settlements` (`producer-settlement.v1` → `producer-settlement-receipt.v1`); capability `evidence.replay_settlement` | Producers opt in per epoch by settling. An epoch never settled keeps the original semantics | Platform first; a producer settles only when the capability is advertised | Schema 4: replay floors, absent intervals and immutable settlement key/results; earlier catalogs upgrade at open | Schema-3 writers refuse the upgraded catalog; rollback requires an earlier backup into separate state | `internal/store` settlement tests (both backends), `TestSettlementThroughTheProducerAPI` |
| Record commits at or below a settled floor | — | New error `replay_below_floor` (409) with the detail `history_format: drost.sentry.terminal-history.v1`; in a batch, that record's rejection | Only producers that settle meet it | — | none | — | `TestSettlementFencesOnlyItsVerifiedPrefix`, `TestSensorSettlementFences` |
| Producer state | `epochs` | Adds optional `restore_incarnation` (the state) and `replay_floor` (each epoch) | Readers decode leniently and older producers ignore them | — | none | — | Settlement tests |
| Journal pruning (`journal_retention_events`) | Raises the floor by count alone; a detector below the floor logged and resumed | The floor never passes a protected consumer (the detector). A consumer below the floor records the skipped range in the audit log (`journal.consumer_gap`) and in health (new `journal` component). [Metadata lifecycle](metadata-lifecycle.md) section 3 | No stored format changes. Clients that enumerate health components must accept `journal` | — | none | An older binary prunes by count alone | `TestJournalFloorNeverPassesAProtectedConsumer`, `TestDetectorRecordsTheRangeItSkipped`, `TestExpiredCursorWithRetention` |
| Journal event `observation.recorded` | `evidence_id`, `kind`, `observed_at`, `local_durable_at`, `verification_probe` | Adds optional `request_id` (an `http_transaction` or `stream_segment` record's gateway request ID), `stage` (an `http_transaction` record's stage; `final` for a record without one) and `completeness` (the record's completeness status) (KS-19 Q-01) | Readers decode event data leniently, so older readers ignore these fields. Events committed before the change lack them, and a reader treats their absence as unknown | — | none: earlier events are not rewritten | An older binary writes events without them | `internal/gateway` open-stream test, `internal/q01bench` accounting tests |
| Backups | — | `backup-manifest.v1` | New | — | — | — | Restore tests |

An old binary meeting a newer catalog refuses to start without changing it:
- a bbolt catalog whose `schema_version` it does not know
- a PostgreSQL schema version above the one it knows

A downgrade is a restore of an earlier backup into separate state, not an
in-place conversion.

## 15. Amendments

- 2026-10-26: initial contract (SC-01).
- 2026-10-26 (SC-05):
  - A batch may carry bodies of at most 64 KiB inline (`blobs`:
    `{record, part, data}`). They are staged with the same digest check
    and durability as an uploaded blob, before the records commit.
  - Sets of files are made durable together (`internal/durable`): on
    macOS `fsync` on each file and one `F_FULLFSYNC`, elsewhere concurrent
    per-file `fsync`.
  - Every client capture leaves an `open/` marker until it is sealed, so a
    gateway crash counts captures without body bytes too.
- 2026-10-26 (SC-08):
  - Retrieval codes: a missing raw-read capability and an integrity
    failure keep their E01 codes (`raw_read_not_granted` 403,
    `evidence_integrity_failed` 500) instead of the new names first
    written in section 8.5, so E01/E02 clients see no new code for an
    existing outcome.
  - `archive.evict_local_after_s` (optional) evicts the local copy of a
    committed record. Retention (section 10) still decides expiry.
    `archive.lost_recheck_s` (default 3600) re-checks lost records for a
    restored copy, which appends `recovered`.
  - The first custody revision (`queued`) is carried by
    `observation.recorded` (`archive: pending`). Every later revision
    appends `custody.changed`.
  - `GET /v1/custody?target=&state=overdue|confirmed_lost` lists
    exceptional records for clients reconciling missed events.
  - Incident `archive` is the weakest assurance of the incident's
    evidence references. A custody change is an envelope revision
    (`material: false`, no escalation).
  - Audit entries gain `source` (`local`, `archive`, `preserved`) and the
    outcome `failed` for an allowed read that could not be served.
  - A local blob file missing from a record that was not evicted reads as
    `evidence_missing` (previously an integrity failure).
- 2026-10-26 (SC-09):
  - `require_complete_capture` refusals use the new code
    `evidence_incomplete` (403). Custody refusals use
    `evidence_durability_insufficient`.
  - Pending age is measured from the record's latest queuing (custody
    `queued_at`). A requeue or recovery restarts it.
  - Revalidation is a control-lane work item per target
    (`revalidate`), queued by every custody transition except a commitment
    and by the earliest pending-age deadline of the target's kept controls.
  - `action.reassessment_requested` is emitted for every platform
    withdrawal during revalidation, whatever the reason (custody, grant
    tightening, budgets), so the external agent always learns that its
    control ended.
- 2026-10-26 (SC-10):
  - `custodian` principal role (token prefix `sst_cst_`). Its grants may
    carry only `retention.administer` and `evidence.hold`. Defenders may
    hold `evidence.hold` but never `retention.administer`. Principal and
    create-principal schemas gain the role value.
  - Routes:
    - `POST /v1/retention/plans` and `GET /v1/retention/plans/{plan_id}`
      (plans are valid for one hour);
    - `PUT` and `GET /v1/retention/policies/{target}`;
    - `POST /v1/holds`, `GET /v1/holds/{hold_id}` and
      `POST /v1/holds/{hold_id}/release`.
  - Durations are `raw_seconds` and `derived_seconds`, each 60 s to
    10 years, with derived at least raw. A policy revision resets the
    worker's cursors.
  - Raw expiry happens in the dispatch transaction, as a catalog
    tombstone. File removal follows, postponed while a reader holds the
    file.
  - Archive segment versions are deleted per segment once every record is
    raw-expired and none is protected. A version already absent counts as
    deleted (it was removed outside Sentry).
  - Hold outcomes are `held` or `too_late`, with the intent ID and state.
  - Raw expiry appends an `expired` custody revision and keeps the archive
    state. Availability reports `expired`. Derived expiry removes the
    custody row with the other projections.
  - `evidence_expired` (410) is also returned by `getObservation`,
    `getCustody` and `queryRequestFeatures` once a record's projections
    expired.
- 2026-10-26 (SC-11):
  - Preservation needs `archive.preservation_keys`, a key provider
    different from `archive.keys` (a different ring directory or KMS key).
    Without it, the preservation routes answer `capability_unavailable`.
  - Routes:
    - `POST /v1/preservation/jobs`, for principals with `evidence.hold`
      (custodians and defenders), naming exactly one of evidence IDs, an
      incident revision or an action;
    - `GET /v1/preservation/jobs/{job_id}`.

    A job preserves at most 4 GiB (one conditional create).
  - Record outcomes are `preserved`, `missing` or `unpreservable`. A job
    ends `complete` or `incomplete`.
  - A preserved record keeps its derived history while its routine raw
    copies may expire. Reads fall back to the preserved copy (`source:
    preserved`) after expiry or when routine copies are missing or their
    store or key is unavailable.
- 2026-10-26 (SC-12):
  - Migration commands: `sentry-platform migrate-plan -config SRC -to DST
    -out plan` and `migrate-apply -plan plan`. The plan also binds both
    configuration digests and a digest over every catalog entry and
    counter. Copies go through the catalog seam, so a schema-1 E01/E02
    source is converted only in the destination.
  - Online backup goes through the running platform:
    `POST /v1/admin/backups`, with `drostctl local backup` as the wrapper.
    The snapshot is a portable bbolt file. Restore uses
    `sentry-platform restore -config NEW -backup DIR`.
  - Restore fences:
    - Cursors carry the restore generation (generation 0 keeps the E01
      cursor form). An older-generation cursor past a restore point
      answers `cursor_expired`.
    - `platform.restored` is a journal event per target.
    - Set revisions jump by 2^20.
    - Executor instances and acknowledgments are cleared.
    - A target with active controls is `recovery_required` (new actions
      stopped until an operator resumes them).
  - Destinations must be empty. An aborted copy empties only what it
    wrote, and existing state is never overwritten.
  - The published event schema now lists `custody.changed`,
    `action.reassessment_requested` and `platform.restored`, and subject
    kind `platform`. `TestEventTypesArePublished` keeps the schema in step
    with the journal.
- 2026-10-27 (SC-18 review 0be05f2, corrections SL-01–SL-07):
  - Retention dispatch re-reads the target's current policy in the
    transaction that dispatches. A disabled policy, or a record no longer
    old enough under the current revision, cancels the planned intent
    (`superseded at dispatch: …`). A dispatched intent records its
    authorizing revision and finishes whatever later revisions say.
    While retention is disabled, a new segment deletion waits.
  - Late arrivals: ingestion defers a record whose time index key sorts
    at or before the furthest key any planning cursor reached
    (`retention_frontier`), so it expires like any other.
  - PostgreSQL commits wait for the WAL flush:
    - `synchronous_commit=off` from the DSN, role or database is replaced
      by `on` on every connection;
    - a transaction on an asynchronous session refuses to commit;
    - a server with `fsync=off` or `full_page_writes=off` is refused at
      open.

    `catalog.Description` gains `durability`.
  - Backup verifies every local payload its snapshot requires before
    writing the manifest; otherwise it fails and leaves no directory. No
    blob file is removed while a snapshot is established.
  - Restore incarnations. The restore ID identifies a recovery history:
    - Cursors issued after a restore take the form
      `c2_<installation tag>_<restore tag>_<sequence>`, and a cursor of
      another history is `cursor_expired`.
    - Policy sets carry `restore_incarnation`, which the executor sends
      back as `incarnation` and v2 acknowledgments name.
    - A restored platform accepts only executor-ack v2 naming its
      `restore_incarnation`; E03 executors send v2 for every set that
      carries one, with or without membership. Executor-ack v1, v2
      without the field, or another history is `stale_revision`
      (`reason` `restore_incarnation_required` or
      `other_recovery_history`), whether or not the executor has polled.
      Pre-E03 executors must be upgraded to be counted after a restore.
  - The AWS qualification runner is metered and bounded, and has pipeline,
    reconciliation, retention and preservation cases and a local
    rehearsal ([aws-environment-plan.md](aws-environment-plan.md)).
- 2026-10-27 (SC-18 review e7b849f, corrections SL2-01 and SL2-02):
  - SL2-01: acknowledgments to a restored platform must be executor-ack v2
    naming its `restore_incarnation`; the earlier "executor has polled"
    guard is removed. A v2 acknowledgment for a target without membership
    names membership generation 0.
  - SL2-02: the AWS runner's meter reserves an incoming write's storage,
    to the end of the window, before admitting it.
- 2026-10-31 (E05 KS-19 Q-01, the lead's retention decision of that date):
  - Catalog-only deletion (section 10.2). A deletion with nothing outside
    the catalog to remove is completed in the transaction that selects
    the record, under the pass's still-current policy revision. That
    transaction checks the same protections as dispatch. The record gets
    a `done` intent marked `catalog_only`, with no planned or dispatched
    step. Due derived data expires in the same transaction unless held,
    claimed or preserved.
  - Records with blob files keep plan, dispatch and complete. Their
    derived data expires in the completing transaction.
  - Retention transactions aim at a 50 ms writer budget (batches of 16 to
    256 records). `/v1/health` reports retention's writer cost.
- 2026-11-02 (E05 KS-19 Q-01, review of 9f24bed, QR1-03):
  - `observation.recorded` carries the record's gateway `request_id`
    (`http_transaction` and `stream_segment` records) and the stage of an
    `http_transaction` record (section 14.4). A consumer can follow a
    request to its evidence through the journal alone. That includes a
    request whose records and transaction retention has since expired.
  - Each field is optional and absent from earlier events. Together they
    add about 60 bytes to a transaction record's event and 45 to a
    segment's.
  - (QR2-02) It also carries the record's `completeness` (`complete` or
    `incomplete`), about 26 bytes more. A final record that is not complete
    is final evidence, not full capture.
- 2026-11-02 (E03 #1257, metadata lifecycle):
  - The bounded lifecycle of the catalog's metadata (tombstones, completed
    deletion outcomes, the journal) is fixed as a contract in
    [metadata lifecycle](metadata-lifecycle.md) before any lookup or replay
    semantics change.
  - First step: journal pruning never passes a protected consumer, and a
    skipped range is recorded durably (section 14.4).
- 2026-11-02 (E03 #1257, step 2):
  - Producer settlement and the replay fence (section 14.4;
    [metadata lifecycle](metadata-lifecycle.md) section 10).
  - A resend of a record whose raw and derived expiry both completed is an
    identity conflict: the tombstone keeps no digest. That was already so;
    it is now stated.


#### Schema 4 settlement compatibility amendment

The logical catalog version is now 4 on both backends. New binaries open
versions 1–3 and preserve the raw/envelope layout; older schema-3 binaries
refuse the upgraded store. This protects settlement replay floors before
any compaction. Accepted keys/results are retained across later
settlements and restarts in their source/epoch/restore namespace.
Rollback uses an earlier backup into separate state, not an in-place
version edit. Experimental schema-3 settlements with incomplete key
history retain their fence and last result; unknown keys require explicit
new-epoch or restored-history reconciliation.
