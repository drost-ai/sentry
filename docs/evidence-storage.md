# Encrypted local evidence and catalog

Implemented in `internal/seal` (format and keys) and `internal/store`
(catalog, staged blobs, journal, checkpoints, recovery). This is the explicit
local profile: one platform process on one host. It is not a production
custody design and makes no remote-archive, replication or erasure claim.

## Keys

- Each component that stores evidence has its own key file
  (`drost.sentry.local-key.v1`): the platform's evidence key and, separately,
  each gateway's spool key. Keys are 256 random bits from `crypto/rand`,
  written once with mode `0600` (never overwritten) by `drostctl` outside Git.
- Loading refuses a key file with any group/other permission bit, a malformed
  document, or a `key_id` that does not match the key. The state directory
  must be `0700`.
- The master key is never used directly. HKDF-SHA-256 derives independent
  subkeys per purpose: data-key wrapping, catalog MACs, match-handle HMACs and
  probe MACs.
- The store records the key ID at creation and refuses to open with another
  key or for another installation.
- Key rotation, KMS integration and selective erasure are not implemented.
  Losing the key file makes all evidence unreadable; there is no recovery.

## Sealed blob format (SSB1)

Every sensitive payload — request/response bodies, upgraded-stream bytes and
the record envelope (URI, headers, trailers, forwarded claims, peer details) —
is sealed at write time:

- A fresh random 256-bit **data key per blob**, wrapped with AES-256-GCM under
  the HKDF wrap subkey. The wrap AAD binds the key ID, a random per-blob salt
  and the blob's **context** string.
- The payload is split into 64 KiB frames, each sealed with AES-256-GCM under
  the data key. Nonce = 7-byte random prefix ‖ 32-bit frame counter ‖
  last-frame flag; AAD = SHA-256 of the header. This is the STREAM
  construction (Hoang–Reyhanitabar–Rogaway–Vizár 2015) also used by age and
  Tink; no new primitive is introduced.
- The context binds a blob to its evidence identity and part, for example
  `platform/ev1_…/request_body`, and is checked on open. A blob moved to
  another record, a reordered/duplicated/spliced frame, a flipped bit,
  truncation (including exactly at a frame boundary) and appended bytes all
  fail authentication.
- Memory is bounded to two frame buffers in each direction regardless of
  payload size. Measured: 256 MiB sealed and verified with 2.8 MiB peak heap
  growth (`internal/seal` `TestLargeStreamBoundedMemory`); a 192 MiB body
  staged, committed and read back through the store with 1.0 MiB peak heap
  growth, ~200 ms stage and ~120 ms verified read on the development Mac
  (`internal/store` `TestLargeBodyStreamsWithBoundedMemory`).
- The plaintext SHA-256 of every body is computed before encryption and kept
  only inside the sealed envelope. Verified reads recompute it and fail
  instead of returning unverified bytes as complete.

## Catalog and publication

`catalog.db` (bbolt v1.5.0, mode `0600`, exclusive file lock so a second
process cannot open it) plus `blobs/<shard>/<blob_id>.ssb`. Small bodies
delivered inside batches are stored sealed in the catalog instead (see
[Batched delivery](#batched-delivery-e03)).

1. **Stage** (`PUT /v1/producer/blobs/{epoch}/{sequence}/{part}`): the body is
   streamed into `blobs/staging/<id>.tmp` through the sealing writer, its
   digest checked against `Sentry-Content-SHA256`, the file fsync'd, renamed
   into its shard and the directory fsync'd. Only then does a catalog
   transaction record it as *staged*. Staged blobs are invisible to readers.
2. **Commit** (`POST /v1/producer/records`): one transaction checks the
   producer binding and registered epoch, binds every referenced staged blob
   (digest MAC and size must match; unreferenced staged parts are rejected),
   seals the envelope, stores the safe projection, appends the
   `observation.recorded` journal event and updates producer statistics. The
   record is **local_durable** when this transaction's fsync completes
   (bbolt: `fdatasync` on Linux, `F_FULLFSYNC` via `File.Sync` on macOS).
3. **Idempotency**: the same identity with byte-identical content returns the
   original receipt (`duplicate: true`) and appends nothing; different content
   is `identity_conflict`. Comparisons use keyed MACs, so no plaintext digest
   is written to the catalog even transiently.

   This holds while the record's row keeps its digest MAC: after raw expiry
   alone it does. A completed tombstone (raw and derived expiry done) keeps
   none, so any resend of it is `identity_conflict`.
4. **Replay fence** (E03 #1257, [metadata lifecycle](metadata-lifecycle.md)
   sections 2.4 and 2.5): a producer may settle an epoch through
   `POST /v1/producer/settlements` (or `/v1/sensor-producer/settlements`).
   It declares that every sequence up to `settled_through` is committed or,
   in its absent intervals, will never be sent. The platform checks every
   sequence of the newly settled span:
   - a committed sequence has its row (the ID its identity derives,
     tombstones included);
   - a declared-absent sequence has none;
   - anything else is refused, since it may still be pending.

   The settlement must name the platform's current restore incarnation and
   never moves backwards, and a retry is answered with the same receipt.
   The floor is kept in the epoch's row and absent intervals in
   `settled_absent`, and each settlement is audited. A later record at or
   below the floor that has no row is refused as `replay_below_floor`, with
   the versioned detail `history_format: drost.sentry.terminal-history.v1`,
   and never committed. Epochs never settled behave as before.

   Tests: `TestSettlementFencesOnlyItsVerifiedPrefix`,
   `TestSettlementScopeIncarnationAndHistory`, `TestSensorSettlementFences`,
   `TestReplayFloorRewindsWithItsRestore` (both backends) and
   `TestSettlementThroughTheProducerAPI`.

The catalog stores no URI, header, query or body content and no plaintext
body digest. `TestSeededSecretsStayOutOfStateFiles` seeds markers in the
URI, an `Authorization` header and bodies, then scans every file in the state
directory for the markers and their SHA-256 digests.

### Actions, policies and target configuration (PF-12 LEAD-05)

Values that enter through actions and configuration get the same custody as
evidence. Each is sealed with `Tx.SealValue` (a fresh data key under the
master key, AES-256-GCM) and bound to its record, so ciphertext moved to
another record fails authentication:

| Stored value | Sealing context | Why it is sensitive |
| --- | --- | --- |
| Action request (predicate literals, reason, citations) | `action-request/<action_id>` | Equality literals can be secrets |
| Compiled policy revision | `gateway-policy/<policy_id>/<revision>` | A path handle resolves to the private path; literal digests are salted but brute-forceable for low-entropy values |
| Target labeled samples | `target-samples/<target>/<revision>` | Operator samples can carry real header and query values |
| Assessment summary, agent name and version (PF-12 R3-01) | `assessment/<target>/<assessment_id>` | Agents quote evidence when they explain a conclusion |

Only safe metadata stays in plaintext: IDs, states, owners, timestamps, set
revisions, impact counts, keyed digests and, for assessments, the target,
principal, grant, incident reference, citations, verdict and confidence. The
`assessment.recorded` journal event carries metadata only. Assessment reads
and idempotent replays open the sealed content; content that does not
authenticate for its assessment and target is an error, never served as
another record's text (`TestAssessmentContentStaysEncryptedAtRest`,
`TestAssessmentContentIsBoundToItsRecord`). `request_digest` and
`predicate_digest` are HMACs under an installation subkey (64 hex
characters), not unkeyed hashes of the request. Verification probe errors are
stored without the request URL. Free-text revocation and recovery reasons are
audit metadata kept in plaintext; they must not carry evidence values.

On the gateway, the installed policy set is cached in `policy-cache.sealed`,
sealed under the spool key and bound to the target; the v1 MAC-only plaintext
`policy-cache.json` is never read and is removed at start-up.

### Upgrading a catalog from an earlier build (PF-12 R2-02)

Readers accept only the sealed, keyed forms above. A catalog written by an
earlier build is converted once, at platform start and before anything is
served, in a single transaction (`action.UpgradeCatalog`). Each step has its
own marker in `action_migrations` and runs once: `sealed-records` (target
configurations, policy revisions, actions and their idempotency entries) and
`sealed-assessments` (assessments and their idempotency entries, PF-12
R3-01):

| Earlier form | After the upgrade |
| --- | --- |
| Policy revision stored as JSON | Sealed in place under its policy ID and revision |
| Action request in plaintext in the action record | Sealed (`sealed_request`) |
| Unkeyed SHA-256 `request_digest`, and idempotency entries bound to it | Keyed HMAC of the same request; the same request under the same key replays to the same action |
| Authorized action without `impact_basis` | Classified (`measured`, `not_charged`, or `unknown_waived` for an enforce deny without a sufficient baseline, charged 0 and counted against the target's waiver) |
| Probe error carrying the request URL | URL prefix removed, cause kept |
| Labeled target samples in plaintext | Sealed under the target and its unchanged revision |
| Stored previews (unkeyed digests, five-minute validity) | Dropped; an action needs a new preview |
| Assessment summary, agent name and version in plaintext | Sealed under the assessment and its target |

Every record a step reads is validated before the step converts anything
(PF-12 R3-02): it is decoded strictly (unknown fields refused), checked
against the contract schema it is served under, and its identity is compared
with its storage key (action ID, target, policy ID and revision, assessment
ID). References must hold: an idempotency entry names an action or
assessment of the principal in its key (and, for actions, under that key);
an authorized action names an existing policy revision that names it back.
Records are classified by structure, not by error handling: a sealed value
starts with the seal header and must authenticate, a legacy one is JSON of
the expected shape. Nothing ever falls back to plaintext after an
authentication failure, and once a step's marker is set a planted plaintext
record is refused. If any record fails, the whole upgrade is discarded with
that record named: no marker is written, the catalog stays exactly as it was
and the platform does not start; the directory can then be kept for
inspection and the foundation started on a fresh state directory
(`TestUpgradeRefusesInvalidRecordsUnchanged`: thirteen invalid-record cases
across actions, idempotency entries, target configurations and
assessments). Request variants are validated too: a request carries exactly
its type's section, and incident references are complete. After converting, the upgrade revalidates every
active control under the current contract (it is not grandfathered); for
example, a control admitted with unknown impact before the waiver existed is
revoked unless the target now waives it. Denied attempts recorded by
earlier builds never bound their idempotency keys, so those keys are not
bound after the upgrade either.

The upgrade rewrites records in place; it is not secure erasure. bbolt
reuses freed pages but does not promise to overwrite them, so superseded
plaintext can remain in unused database pages until they are reused. A
catalog created in a fresh state directory never held it, but the old
directory, filesystem snapshots and backups keep whatever was written there.
(`TestLegacyAssessmentsAreSealedByTheUpgrade`,
`TestLegacyCatalogIsUpgradedBeforeServing`,
`TestUpgradeDoesNotGrandfatherUnknownImpact`,
`TestUnrecognizedCatalogRecordStopsTheUpgrade`.)

`TestActionAndPolicyValuesStayEncryptedAtRest` seeds a predicate literal, a
private path used only through its opaque handle, an operator sample value
and an action reason, drives authorization, compilation, gateway
installation, verification probes, release and a restart of both processes,
and scans every state file and log for the markers. Against the previous
build it finds all four in `catalog.db` and the path in the gateway cache.

## Journal and checkpoints

- The journal is an append-only bucket keyed by sequence. Every state change
  that is visible to clients appends its event in the same transaction, so the
  live stream never shows uncommitted state and never misses committed state.
- Waiters (long-poll readers, the detector) are woken after commit.
- Consumers store their checkpoint in the same transaction as their durable
  consequences (`Tx.SetCheckpoint`); a failed consumer transaction changes
  neither (`TestCheckpointCommitsWithConsequences`).
- Optional retention (`JournalRetention`) prunes the oldest events and raises
  the floor; reading below the floor is `cursor_expired`. The native profile
  keeps all events by default.
- The floor never passes a protected consumer's checkpoint: the platform
  registers the detector. Pruning stops at its checkpoint and resumes,
  64 events per append at most, as it moves on. A consumer that still finds
  itself below the floor resumes there and records the skipped range in the
  audit log (`journal.consumer_gap`) and in health, the `journal`
  component, which also reports the head, the floor and the pruning held
  back. The tests are `TestJournalFloorNeverPassesAProtectedConsumer` (both
  backends) and `TestDetectorRecordsTheRangeItSkipped`. The lifecycle of
  the journal and the rest of the catalog's metadata is in
  [metadata lifecycle](metadata-lifecycle.md).

## Catalog backends and blob ownership (E03)

The catalog is a transactional key-value contract (`internal/catalog`):
ordered byte keys in named buckets, per-bucket counters, read-only snapshot
transactions and serializable read-write transactions. `internal/store`
builds every platform operation on it, so each backend runs the same code
and passes the same conformance suite (`internal/catalog/catalogtest`). The
local profile's backend is bbolt (`internal/catalog/boltcat`), unchanged in
behavior. The engineering profile's backend is PostgreSQL
(`internal/catalog/pgcat`, below). See the
[custody contract](e03-custody-contract.md#5-catalog-backends).

- **Write overlay.** A transaction buffers its writes and applies them, in
  key order, when its function returns.
  - Reads see the transaction's own writes, and scans merge them in key
    order.
  - `Tx.Savepoint` and `Tx.RollbackTo` discard part of a transaction
    (writes, counters and OnCommit callbacks) on any backend.
  - A failed backend read fails the whole transaction, so it can never be
    taken for an absent key (`TestBackendReadErrorsFailTheTransaction`).
- **Counters.** Counters live in a `\x00counters` bucket. A catalog written
  by an E01/E02 build keeps its bbolt bucket sequences (journal head, audit
  sequence) as the starting values.
- **Schema version 2.** At first open, the E03 build converts a
  `schema_version` 1 catalog once, in one transaction. It records a random
  `catalog_id` and claims the catalog's own blob directory; no existing
  value is rewritten. E01/E02 builds refuse version 2 ("unsupported
  catalog schema version"), so they never run on custody state they would
  ignore (`TestSchemaOneCatalogIsConvertedOnce`).
- **Schema version 3: record rows apart from their envelopes (KS-19
  Q-01).** A record's catalog row holds its identity, times, keyed
  digest, blob references and custody state. Under version 2 it also held
  the sealed envelope (about 4 KB for a sensor record), so retention's
  selection, raw expiry, eviction and record counting read the envelope
  even when they needed only the row. On PostgreSQL that meant fetching
  it from out-of-line (TOAST) storage, cold for records past their
  retention period.
  - **Layout.** Version 3 keeps the sealed bytes, unchanged and bound to
    the same encryption context, in a `record_envelopes` bucket under the
    evidence ID. A new record's row (`"layout":1`, no `envelope` field)
    and its envelope are written in one transaction. A savepoint rollback
    takes both.
  - **Expiry and eviction.** These delete the envelope by key, without
    reading it (`TestExpiryNeverReadsTheEnvelope` asserts no read of the
    bucket). Index, projection, intent and metadata rows are still read
    and written as before: the change removes the envelope fetch, not
    every cold read.
  - **Upgrade.** A version-2 catalog opens as version 3 with its rows
    unchanged; reads accept both layouts. The platform moves the old
    rows' envelopes in the background:
    - each step moves at most 256 envelopes and 1 MiB in one write
      transaction. It adds an envelope only while it stays within the byte
      budget, so only a step's first envelope can exceed it: an envelope
      larger than the budget (at most `MaxEnvelopeBytes`, 4 MiB) moves
      alone;
    - before writing, each step checks every legacy row it passes. Key,
      stored evidence ID and the ID its identity derives must agree;
      target and format must match the identity; the row must hold an
      envelope exactly when its bytes are local; and the destination must
      be empty. A completed tombstone (raw and derived expiry done) keeps
      no identity by design, so it is checked for what it keeps instead:
      its key and evidence ID, target, kind, format and observed time, and
      no envelope or blobs. An inconsistent row stops the step
      (`ErrInconsistentRecord`) and rolls it back whole, and
      `ValidateIndexes` reports it. The step
      re-reads every row in its own transaction, so an expiry, eviction or
      restore in between is seen, never undone;
    - a step reports only committed progress: a failed step, its last one
      included, never reads as completion;
    - the worker waits at least 250 ms and at least four times a step's
      writer hold between steps, so on average it holds the single writer
      at most a fifth of the time. A step holding the writer past 50 ms
      halves the next one's records, bytes and rows scanned (a step over
      rows with nothing to move costs by the rows it passes), and the
      budget grows back when steps are quick.
      A failed step is retried after 5 s, doubling to 5 min, without a
      restart;
    - `meta` keeps the cursor, the counts and a completion time;
    - an unknown layout stops the migration with a named error and no
      completion;
    - the `catalog_layout` health component reports progress and the last
      step's writer hold, and reads `degraded` while steps keep failing.

    Tests: `TestSchemaTwoRecordsMigrateInBoundedSteps`,
    `TestFailedMigrationStepLeavesNoTrace`,
    `TestMigrationRefusesInconsistentRowsWhole`,
    `TestCompletedTombstonesMigrateAndValidate`,
    `TestLayoutWorkerRetriesAFailedFinalStep`, `TestLayoutBudgetRules`,
    `TestLayoutWorkerShrinksMetadataOnlySteps`,
    `TestLayoutMigrationThroughBackupAndRestore` (backups taken mid-way and
    after completion restore and finish, completed tombstones included).
  - **Space.** Moving B bytes of envelopes writes roughly two to three
    times B of WAL (the rewritten row, the new envelope row, full-page
    images after checkpoints). On PostgreSQL it also leaves up to B of
    dead row versions until vacuum reclaims them; the files do not
    shrink. At the pace above that is at most about 4 MiB/s of envelopes
    on average, a step that moves one oversized envelope alone aside.
  - **Downgrade.** Binaries of version 2 refuse a version-3 catalog
    ("unsupported catalog schema version 3"). There is no in-place
    downgrade: restore a backup taken before the upgrade into separate
    state.
- **Blob ownership.** `blobs/OWNER.json` (`drost.sentry.blob-owner.v1`,
  mode 0600) binds the blob directory to the installation and catalog ID.
  The store refuses to open if:
  - a new catalog finds a blob directory that already holds evidence;
  - the marker names another catalog;
  - a catalog that claimed its directory finds the marker missing.

  A new catalog therefore never adopts, collects or deletes another
  catalog's blobs (`TestBlobDirectoryOwnership`).
- **Leases and runtime collection.** A blob is in flight from its staging
  file's creation until its catalog row commits or the upload fails, and
  leased while a reader has it open (`OpenBody`, `BlobPrefix`). The platform
  collects old (≥ 1 h) staging files and unreferenced blob files every
  10 minutes, skipping any that are in flight or being read
  (`TestCollectOrphansSparesReferencedBusyAndYoungFiles`). Start-up recovery
  still runs before anything is served.

### PostgreSQL catalog (E03)

`catalog.backend: postgresql` in the platform configuration runs the same
platform on a PostgreSQL 17 database:

```json
"catalog": {"backend": "postgresql",
            "postgresql": {"dsn_file": "secrets/catalog.dsn", "schema": "sentry_demo"}}
```

- **Connection.** `dsn_file` is an owner-only file holding the runtime
  role's connection string; the configuration never holds it, and no log or
  error repeats it. Errors carry the operation, SQLSTATE and server message
  only (`TestConnectionErrorsAndTransportRule`). A server reached over TCP
  needs `sslmode=verify-full` with a CA file. Without it the platform refuses
  to connect, unless `allow_insecure_local` is set and the server is on a
  Unix socket or loopback address.
- **Migration roles.** The schema is created and upgraded by the schema
  owner, not by the platform:
  `sentry-platform migrate-catalog -config … -owner-dsn-file … -runtime-role …`.
  Each versioned step runs in its own transaction under an advisory-lock
  migration fence and records its checksum. A database at a newer version,
  or with a changed step, is refused unchanged. A failing step leaves the
  previous version.
- **Runtime role.** The runtime role gets `SELECT, INSERT, UPDATE, DELETE`
  on the catalog tables only. It cannot create, alter, drop or truncate
  anything, and the platform refuses to run as the schema owner or as a
  superuser (`TestMigrationsAndRoles`).
- **Transactions.**
  - Read-write transactions run `SERIALIZABLE` and are retried whole after
    a serialization failure or deadlock (up to 12 attempts).
  - Within the platform, they are also serialized, as with bbolt: nearly
    every write appends to the journal, so concurrent writers would mostly
    retry each other. Throughput comes from batching, not parallel writers.
  - Reads run `REPEATABLE READ READ ONLY` concurrently with the writer.
  - Writes are buffered by the transaction and sent in one statement per
    kind at commit. Reads go to the server, so a transaction caches what it
    read (up to 4,096 keys; never in place of its own writes) and the
    transactions that read many known rows read them in one statement
    each (`Tx.Prefetch`): a record batch's record, staged-blob, blob,
    transaction, custody and queue rows; a segment commit's custody,
    observation and queue rows; the detector's incident links for a batch
    of custody changes. Measured on the Linux reference (SC-14): at 100
    requests/s the single writer was otherwise held by about one round
    trip per row, and observed -> local_durable p95 fell from 462 ms to
    171 ms.
  - The journal stays gap-free in commit order
    (`TestJournalOrderUnderConcurrentCommitsAndFailures` runs on both
    backends).
- **Ownership.**
  - Opening the catalog takes the installation's advisory lock (a second
    platform gets "catalog is locked") and increments the owner generation.
  - Every write re-reads the generation `FOR SHARE`. A process whose
    ownership moved to another one can never commit again
    (`TestStaleOwnerIsFenced`).
  - If the lease connection drops (for example, on a database restart),
    writes pause until the lease is re-established with an unchanged
    generation (`TestDatabaseRestartPausesAndResumesTheOwner`).
- **Durability domain.** A commit returns only after the server flushed
  its WAL: `synchronous_commit=off` from the DSN, role or database is
  replaced by `on` on every connection, a transaction on a session that is
  still asynchronous refuses to commit (`ErrAsyncCommit`), and a server
  with `fsync=off` or `full_page_writes=off` is refused at open
  (`TestDurableCommitOverridesRoleAndDatabaseSettings`,
  `TestAsyncSessionRefusesToCommit`, `TestServerDurabilityPrerequisites`,
  `TestLeadE03DurableCatalogRejectsOrOverridesAsyncCommit`). The tests run
  with `fsync=on`, `synchronous_commit=on` and, on macOS,
  `wal_sync_method=fsync_writethrough`. Blob files stay on the platform
  host: a PostgreSQL catalog does not replicate them.
- **Test harness.** `internal/pgtest` starts a real server for tests:
  initdb, SCRAM passwords, separate owner, runtime and unrelated roles, and
  one database per test. A watchdog stops the server and removes its
  directory when the test process exits, however it ends.
  - `SENTRY_TEST_CATALOG=postgresql` runs the platform test suites (store,
    API, gateway, actions, drostctl scenarios) on it.
  - `SENTRY_POSTGRES_REQUIRED=1` makes a missing server a failure.
  - `TestSeededSecretsStayOutOfStateFiles` also scans the server's heap,
    WAL and log after a checkpoint.
  - The watchdog cannot run when the test binary is a container's first
    process: there the server's data directory under `TMPDIR` is left
    behind when the test ends.

### Catalog writer diagnostics (KS-19 Q-01)

Every write goes through the catalog's single writer. Two opt-in tools
measure where its time goes; both are off by default and open no
listener.

- **In tests,** `internal/catalog/writerdiag` records, by operation class
  (HTTP staging and commit, sensor commit, detector, retention, actions,
  work, API), the group queue waits, the writer mutex wait and hold, and
  each attempt's begin, ownership check, callback, flush, batch-write
  statements and commit. It also counts retries, rollbacks, backend
  reads, and keys and bytes written. Phases nest (the hold contains the
  callback, the callback the flush, the flush its statements) and must
  not be added together; `PhaseNesting` names the nesting.
  `internal/q01bench` drives the envelope mix through the public
  interfaces with it on, under explicit phases:
  - setup and warmup;
  - one measured interval bounded by journal watermarks;
  - a bounded drain;
  - heavy reads only afterwards.

  Every offered item is counted on time, late, missing, failed or
  duplicated.
- **In a running platform,** `sentry-platform serve` captures for one
  bounded window when `SENTRY_PROFILE_DIR` names an existing directory of
  mode 0700 owned by the platform's user. The settings are:
  - `SENTRY_PROFILE_SECONDS`: the window, default 600, at most 1800;
  - `SENTRY_PROFILE_DELAY_SECONDS`: a delay before it, at most 7200;
  - `SENTRY_PROFILE_CPU_SECONDS`: one CPU profile centred in the window,
    default 60, at most 120.

  Out-of-bounds settings refuse the start. Each minute it writes the
  writer's phases and counters, the store's commits, the writer's busy
  share, Go allocation and GC pauses, and scheduling latency. It then
  writes the CPU profile (samples inside the writer carry a `writer_class`
  label), the allocation profile, and a manifest with every file's
  SHA-256. Files are created mode 0600 and never overwritten; the
  diagnostics go off when the window ends. A wait (a round trip, a
  commit) is a phase, not CPU.

## Durable work and leases (E03)

`internal/work` is the platform's outbox and lease layer
([custody contract](e03-custody-contract.md#6-durable-work-leases-and-fences)).

- **Outbox.** A work item (`queue`, `key`, lane, due time, attempts, last
  error, payload) is a catalog row written in the transaction of the state
  change that causes it. A rolled-back change leaves no work. Enqueueing
  the same key again keeps one item and moves it earlier.
- **Discovery.** A worker (`work.Runner`) scans due items at start, after
  every wakeup and periodically, so a lost wakeup or a crashed process
  delays work but never loses it
  (`TestStaleWorkerCannotCommitAfterTakeover`, last part). A failing item
  is retried with backoff (1 s doubling to 5 min) and records its cause,
  without blocking other due items
  (`TestRunnerRetriesWithoutBlockingOtherItems`).
- **Lanes.** Control work (verification, revalidation, custody
  reconciliation) and bulk work (archival, retention) are separate lanes
  with separate workers. Queue depth, due count and oldest due age are
  reported per queue.
- **Leases and fences.** A lease names the current owner of a worker role
  and carries a generation that increases on every takeover. A worker runs
  `Lease.Check` in the same transaction as each consequence it commits.
  - A worker that stalled past its lease may still finish external I/O,
    but it cannot commit after a newer owner took over. The newer owner
    reconciles the effect; it does not assume the effect failed.
  - A lease also records the catalog's open generation, which increments
    every time a process opens the catalog. A new process takes over the
    leases of an earlier process at once: that process can no longer
    commit anything (bbolt's file lock, the PostgreSQL owner fence).
- **Detector.** The detector holds the `detector` lease. A second detector
  waits, and a detector replaced after stalling cannot commit incidents,
  escalations or its checkpoint (`TestStalledDetectorIsFencedAfterTakeover`).
- **Verification.** Verification results are fenced by the scope they
  observed (E02 EC-14: effective policy, executor instances, membership
  generation), not by a worker lease. A result recorded after its scope
  changed is kept as `superseded_verification` and promotes nothing.
  Verification due work is found from the catalog (`action.Service.Due`)
  at start and every 30 s.

## Batched delivery (E03)

The E02 producer delivered one record at a time: one blob upload and one
record commit, each waiting for the platform's syncs. That limited a
two-gateway foundation to about 21 records/s, and queueing behind those
round trips is what made 64 KiB uploads slow (the
[baseline](e03-custody-contract.md#143-baseline-e02-serial-delivery-measured-before-any-change)).
When the platform advertises `drost.sentry.producer-batch.v1` (capability
`evidence.batch_delivery`), the gateway delivers in batches:

- **Window.** The producer reads up to `delivery.max_window_records` (1024)
  sealed records ahead.
- **Bodies.**
  - Bodies of at most 64 KiB travel inside the batch.
  - Larger bodies are staged first with `PUT /v1/producer/blobs/…`,
    streamed from the sealed spool file, at most
    `delivery.max_in_flight_uploads` (8) and `delivery.max_in_flight_bytes`
    (32 MiB) at a time.
- **Commits.** One batch is committed at a time: up to 256 records and
  8 MiB, sent as soon as the previous commit returns. A record joins a
  batch only after the earlier records of its own transaction (open, then
  segments, then final), so a large upload delays only its own
  transaction.
- **Platform side.**
  - Inline bodies of at most 16 KiB (`store.CatalogBodyMax`) are sealed
    (SSB1, the same bytes a blob file would hold, bound to the record's
    identity and part) and stored in the catalog's `blob_bodies` bucket by
    the staging transaction itself: no file, and durable with that
    transaction (E03 SC-14).
  - Larger inline bodies are sealed into their own files (concurrently,
    at most 16 at a time), made durable together with their directory
    entries (below) and renamed; then all of the batch's bodies are
    recorded as staged in one group-committed transaction. No staging row
    refers to bytes that are not durable when it commits.
  - The records are then applied in order, each under its own savepoint
    of one group-committed transaction. Concurrent batches from several
    gateways share that transaction and its sync.
  - The answer, sent only after the commit is durable, lists `committed`
    (with the receipt), `duplicate` (with the original receipt) or
    `rejected` (with the reason) for each record, in order.
- **Retirement.** A record leaves the spool only after a `committed` or
  `duplicate` result for it.
  - A transport error or 5xx is an unknown outcome: the whole batch is
    sent again and deduplicated (`TestProducerOutageAndLostReceiptDoNot
    Duplicate`, batched and serial).
  - A rejection with reason `epoch_unregistered` (re-register) or
    `blob_not_staged` (upload again) is retried. Any other rejection is
    kept in the spool as rejected, as before.
- **Exact outcomes.** One batch can mix new, duplicate, conflicting,
  malformed, unstaged and out-of-binding records. Each gets exactly its
  own outcome, nothing of a rejected record commits, and replaying the
  batch adds no journal event (`TestMixedBatchHasExactPerRecordOutcomes`).
- **Receipts.** A receipt names its durability domain
  (`catalog=bbolt;blobs=platform-host` or `catalog=postgresql;…`).
- **Fallback.** A platform that does not advertise batches gets the E02
  single-record route; `delivery.serial: true` forces it for comparisons.

**Syncing sets of files (`internal/durable`).** The gateway's sealer and
the platform's inline staging make a set of files, and the directory
entries that name them after their renames, durable together. Each member
is still on stable storage before any result is reported.
- **macOS:** `fsync(2)` on each file, the renames, `fsync(2)` on each
  directory, then one `F_FULLFSYNC`. It asks the drive to flush its whole
  cache, which covers the files and the directory entries. Before E03,
  the sealer issued one full-cache flush per captured file, one after
  another; that is what delayed sealing by seconds under a burst.
- **Linux:** each file and directory gets its own `fsync`, issued
  concurrently.

Nothing refers to a file before that flush returns. A file renamed but not
yet flushed when the process stops has no committed catalog row (platform)
or spool record (gateway): the platform's orphan collection removes it,
and the gateway removes it at open and counts the capture in its
`abandoned_in_flight` gap.

**Why small bodies live in the catalog.** Under a sustained stream of
small requests, each body file costs a create, writes, a rename and a
directory entry. Measured on the development Mac (SC-14), those
file-system metadata operations dominated the platform's batch commit
(about 11 ms per body when processed one after another, and still
200–250 ms per batch when processed concurrently). Bodies of at most
16 KiB stored in the catalog take part in the staging transaction's sync
instead. Larger bodies stay files, so the catalog does not grow by large
values.

A catalog-stored body is read, verified, prefixed, backed up (inside the
catalog snapshot), migrated (with the catalog), evicted and expired
exactly like a file. Eviction and raw expiry delete it in their own
transaction. `ValidateIndexes` reports a committed catalog body that is
missing (`blob_body`). `TestCatalogStoredBodies` covers each of these.

**Capture accounting.** Every captured client request leaves a marker in
the spool's `open/` directory until its record is sealed. A gateway that
dies counts each unsealed capture, including one that captured no body
byte, in an `abandoned_in_flight` capture gap when it restarts. The
availability-preferred policy forwards a response before its capture is
durable, so a gateway crash can lose captures of answered requests; the
gap reports them.

`TestBatchedDeliverySurvivesProcessKills` exercises both crashes on a
two-gateway native foundation of real processes:
- Killing the platform mid-delivery: every one of the 300 answered
  requests has exactly one final record, found by its request ID.
- Killing a gateway mid-burst: every answered request either has its
  final record or is counted in that gateway's `abandoned_in_flight` gap,
  and no producer sequence is skipped or committed twice.

## Archive keys and segments (E03)

Archive custody uses its own key layer (`internal/keys`) and segment format
([archive format](archive-format.md)). The local evidence keys above are not
reused.

- **Payload keys.** Every archive segment (and later every preservation
  unit) gets a fresh 256-bit payload key from the selected provider. The
  wrapped form is stored with the unit, bound to the installation, target,
  class, unit ID and format. A wrapped key copied to another binding does
  not unwrap.
- **Local provider.**
  - A key-ring directory (mode 0700) of owner-only `archive-<n>.key`
    files, separate from the platform evidence key.
  - The newest file wraps new keys and every file unwraps its own, so
    rotation adds a file and old segments stay readable
    (`TestLocalKeyRotationAndCache`). A removed version makes its
    segments `key_unavailable`.
  - It is selected explicitly, never as a fallback for KMS.
- **AWS KMS provider** (`internal/keys/awskms`, *unqualified*):
  - Keys come from `GenerateDataKey` (AES_256) and `Decrypt` with the unit
    binding as encryption context; `DescribeKey` is the preflight.
  - Denied, disabled, missing or throttled keys and unreachable service
    are `key_unavailable` with the service's error code as the reason. A
    ciphertext or context that does not authenticate is a mismatch.
    Nothing falls back.
  - It is exercised through the AWS SDK for Go v2, with Signature Version
    4, against the test-only protocol fixture
    (`TestKMSEnvelopeAgainstProtocolFixture`):
    - role separation (a reader role cannot generate keys)
    - encryption-context conditions per credential
    - disable and re-enable of the key
    - injected outages

    Behavior against AWS KMS itself is unproven until the provider
    qualification (E03 SC-17) runs in an authorized AWS environment.
- **Key cache.** Unwrapped keys are cached in process memory: at most 256
  keys, each for at most 5 minutes. Entries are keyed by the exact wrapped
  key and binding, so a cached key is never served for another binding.
  `Purge` drops them all. Cached keys can reach swap or a core dump while
  held, and zeroization is not guaranteed.
- **Test-only S3/KMS protocol fixture** (`sentry-fixture s3kms`,
  `internal/fixture/objstore.go`):
  - A separate process that speaks the subset of the S3 REST and KMS JSON
    APIs the adapters use, written from the public API documentation with
    the standard library only.
  - It verifies every request's SigV4 signature, region, time and signed
    payload hash (`TestObjectStoreAuthenticatesRequests` uses an
    independent signer), and enforces per-credential actions, key
    prefixes, KMS keys and encryption-context conditions.
  - It keeps object versions in memory and injects faults through a
    token-protected control API.
  - It is not Amazon S3 or KMS, not a storage product, and its results are
    not AWS qualification.

## Archival (E03)

`archive` in the platform configuration enables archival (`internal/archive`).
The live path never waits for it: detection, escalation and actions read
records as soon as they are locally durable.

```json
"archive": {"adapter": "s3",
  "s3": {"bucket": "…", "prefix": "<installation>/", "region": "…",
         "writer": {"credentials": "static_file", "credentials_file": "…"},
         "reader": {…}, "deleter": {…}},
  "keys": {"provider": "aws-kms", "aws_kms": {"key_arn": "…", "region": "…", "credentials": {…}}}}
```

(`adapter: local` with `local.dir`, and `keys.provider: local` with
`local_ring_dir`, select the engineering adapters.)

1. **Queue.** The record's commit transaction marks it `pending`, appends
   custody revision 1 (`queued`) and adds an outbox item. The receipt says
   `archive: pending`.
2. **Seal.** The archiver holds the `archiver` lease. It groups due items
   by target and class into a segment, sealed when it holds 4096 records
   or 64 MiB, or when its oldest record has waited 30 s. Claiming the
   records and creating the segment row (`building`) is one transaction.
   - The segment file is written with a fresh payload key; envelopes and
     bodies are read verified from local custody.
   - It is synced, and the row becomes `sealed` with its size and SHA-256
     (or the composite checksum for multipart).
   - A record whose local bytes fail verification is never archived in
     part: it is recorded as skipped and queued again.
3. **Upload.** The segment is created conditionally (`If-None-Match: *`)
   under the opaque key `seg/<segment_id>.dsa`.
   - Above 16 MiB it is uploaded in multipart. The upload ID is recorded
     before parts are sent, so a restart lists the parts and resumes.
   - An existing object at the key (a lost response) is adopted only if
     its size and checksum are the sealed segment's. Anything else is a
     conflict: the object is left alone, the segment is marked
     `conflict`, and its records are archived again under a new segment.
4. **Proof.** Before any record is committed:
   - the exact version is checked for the sealed size and checksum;
   - its index is read and decrypted through the reader role, and must
     list every record;
   - the manifest (`manifests/<segment_id>.json`, keyed digests only) is
     published conditionally and read back byte for byte.
5. **Commit.** One lease-checked transaction marks the segment committed.
   Each record becomes `remote_committed` with the exact version, a
   custody revision and a `custody.changed` event. No observation is
   re-recorded and detection does not run again.

Every step is a recorded state, so a crash is reconciled from the catalog
and the store. `TestArchiveCrashWindowsReconcile` covers in-process
failures and `TestArchiveProcessKilledAtEachWindow` real SIGKILL of the
archiver process, each after seal, after upload, after the manifest and
before the catalog commit. In every case each record commits once, with one
object version and one manifest.

Further tests, mostly on both the local adapter and the S3 adapter against
the test-only fixture:
- `TestArchiveLostResponsesAndConflicts`: lost upload responses and
  planted conflicting objects.
- `TestArchiveMultipartResumeAndOrphanCleanup`: multipart resume after
  part failures, and orphan uploads aborted only under the installation's
  prefix.
- `TestStaleArchiverCannotCommit`: a stale archiver cannot commit.
- `TestArchiveKeepsSeededValuesEncrypted`: seeded values never reach
  object keys, manifests, the fixture log or the catalog.

Bounds, roles and preflight:
- **Roles.** The writer creates objects and uploads; it cannot delete.
  The reader reads and decrypts; the deleter (retention) is separate.
- **Local copies.** The local copy of every record is kept until its
  commitment is durable. `archive.evict_local_after_s` (optional) then
  evicts it ([custody](#custody-assurance-and-retrieval-e03)); retention
  (E03 SC-10) decides expiry.
- **Preflight.** At start the platform refuses an incompatible bucket
  before writing anything: versioning not Enabled, or a lifecycle rule
  that expires objects under the archive prefix. It also refuses a KMS key
  that is not an enabled encrypt/decrypt key.
- **Cleanup.** Orphan multipart uploads under the installation's `seg/`
  prefix are aborted every 10 minutes.
- **Health.** The archive component reports pending records and their
  oldest age, and active, committed and conflicting segments. Pending
  records are read from an index ordered by queue time
  (`custody_pending`, kept with each custody write; built once at start
  for state from an earlier E03 build), so health costs the same whether
  the catalog holds a thousand records or millions. `ValidateIndexes`
  checks the index both ways (E03 SC-14).
- **Trace (diagnostics).** `archive.trace: true` appends one line per
  committed segment to `archive-trace.jsonl` in the state directory:
  record count, plaintext, object and manifest bytes, multipart parts,
  first and last queue times, build/seal/upload/commit times, and the
  cumulative object-store requests and bytes and key-provider calls
  counted at the adapters. It holds no evidence content, keys or object
  names. The SC-14 envelope harness derives requests and bytes per 1,000
  requests from it.
- **Segment writes.** A segment is built through a 1 MiB buffer and the
  local adapter copies versions in 1 MiB writes: a segment of thousands
  of small records is a few large writes, not one write per frame.
- **Qualification.** The local adapter is a directory on the platform
  host and is not off-host durability. The S3 adapter's behavior against
  Amazon S3 is unqualified until E03 SC-17.

## Custody assurance and retrieval (E03)

Each record has four separate custody facts, and
`GET /v1/evidence/{evidence_id}/custody` (`drost.sentry.custody-status.v1`)
reports them to any principal that can read the observation:

| Fact | Field |
| --- | --- |
| Capture completeness | `capture` (the observation's completeness) |
| Local durability | `durability`, `durability_domain` |
| Archive assurance | `archive` (state, class, queued/committed times, pending seconds, segment and exact object version) and `history` |
| Availability | `availability` (`available`, `missing` or `expired`; sources `local`, `archive`; `local_copy`, `local_evicted_at`) |

### Assurance history

The custody history only appends. Each revision records its time, reason
and segment, and every revision after the first appends a `custody.changed`
event. The first (`queued`) revision is carried by `observation.recorded`
with `archive: pending`.

Custody reconciliation is control-lane work under its own lease
(`custody-reconciler`), separate from bulk archival:

| Transition | When |
| --- | --- |
| `overdue` | Pending longer than `archive.overdue_after_s` (default 600). It is a timeout, never a loss claim |
| `lost` (`confirmed_lost`) | Only with evidence. Either no committed copy exists and the local copy is missing or fails verification (reported by the segment build), or the store reports the exact archived version not found (seen on a read, then confirmed by HEAD) and no verified local copy remains. An unreachable store or key proves nothing |
| `recovered` | A later commitment after `overdue` or `lost`, or a restored local copy that verifies (re-checked every `archive.lost_recheck_s`, default 3600; the record is archived again) |
| `queued` again | The archived version is gone but the local copy still verifies |

Recovery never re-records the observation or re-runs detection. An
incident's `archive` is the weakest assurance among its evidence
references. A custody change revises it as an envelope update
(`incident.revised` with `material: false`, no escalation); immutable
material revisions keep the value they had.

`GET /v1/custody?target=&state=overdue|confirmed_lost` lists exceptional
records from an index, so a client that missed `custody.changed` events
(for example past journal retention) reconciles from catalog state.

### Local eviction and retrieval

With `archive.evict_local_after_s`, the archive evictor removes a committed
record's local bytes after that delay: its sealed envelope leaves the
catalog row and its blob files are deleted. The row keeps identity, sizes
and keyed digests. A blob being read postpones its eviction. A reader that
looked a record up just before eviction falls back to the archive.

The raw-read routes are unchanged:
- `POST /v1/evidence/{id}/access`
- `GET /v1/evidence/{id}/body/{part}`
- `GET /v1/transactions/{request_id}/body/{part}`

They return the same bytes under the same evidence ID from local custody,
or from the exact archived version after eviction. An archived read works
like this:
1. It opens the committed segment version and authenticates its header,
   trailer and index. The payload key is unwrapped through the key cache.
2. It streams the entry with one ranged read, authenticated frame by frame
   and checked against the entry digest.
3. The store checks the result again: the envelope against the catalog's
   keyed digest, each body against the record's SHA-256 and size.

Unverified bytes are never served as complete: a failure mid-stream aborts
the transfer. Opened segment indexes are cached in memory for at most a
minute (32 entries). They hold the unwrapped payload key and entry digests.
An impact preview cannot read the archive inside its transaction, so it
counts an evicted record as matched and indeterminate.

| Outcome | HTTP | Code |
| --- | --- | --- |
| Not in the caller's scope | 404 | `not_found` |
| No raw-read capability | 403 | `raw_read_not_granted` |
| Expired by retention | 410 | `evidence_expired` |
| Required copy missing or lost | 410 | `evidence_missing` |
| Integrity failure | 500 | `evidence_integrity_failed` |
| Key provider unavailable or denied | 503 | `key_unavailable` |
| Archive unreachable or denying reads, no local copy | 503 | `archive_unavailable` |

Every allowed raw read is audited with its source (`local`, `archive`).
Every allowed read that then fails is audited again with outcome `failed`
and its code.

Tests:
- `TestRetrievalBeforeAndAfterLocalEviction`, local and S3: identical
  records and bytes before upload, after commitment and after eviction.
- `TestColdReadFailuresAreDistinct`: outage, denial, key unavailability,
  corruption and a missing version are distinct. Only the reconciled
  missing version becomes `confirmed_lost`.
- `TestCustodyOverdueLostAndRecovered`: history
  `queued,overdue,lost,recovered,committed`, no second observation.
- `TestPublicRetrievalAcrossCustody`,
  `TestPublicReadAfterRecoveredLoss` and
  `TestIncidentAssuranceFollowsCustody`: the same through the public API,
  with audit sources, cross-scope and wrong-role denials.

## Retention and holds (E03)

Deletion is off until a **custodian** applies a retention policy for a
target (`internal/retention`). `custodian` is a principal role whose grants
carry only `retention.administer` and `evidence.hold`, so retention
administration stays apart from raw reads and agent actions. Defenders may
hold `evidence.hold`; nobody else may administer retention.

1. **Plan.** `POST /v1/retention/plans` (`drost.sentry.retention-plan.v1`)
   is a dry run. The policy (`drost.sentry.retention-policy.v1`) has:
   - `raw_seconds` and `derived_seconds`, each 60 s to 10 years (evaluation
     presets 7 and 30 days), with derived at least raw;
   - `enabled`;
   - `scope`: installation, catalog ID, archive bucket and prefix, as
     `GET /v1/retention/scope?target=…` returns them to a custodian of
     the target.

   The plan reports what would expire now (bounded scan) and declares each
   data class's retention dependency. It is `refused` when:
   - the scope is not this installation's (a predecessor's or foreign
     data is never adopted);
   - the bucket is incompatible: versioning not Enabled, or a lifecycle
     rule that expires archive versions earlier than the raw period.

   Object Lock and missing deleter credentials are warnings.
2. **Apply.** `PUT /v1/retention/policies/{target}` with a current
   applicable `plan_id` makes the next policy revision. It is audited.
   `GET` returns the policy with its intents by state and the blocked
   reasons.
3. **Expire.** The retention worker (bulk lane, lease `retention`) walks
   the target's observation time index with a cursor per phase and policy
   revision. Each deletion is a durable intent: `planned`, then
   `dispatched`, then `done`, or `blocked` with the reason. Every phase
   checks the record's protection: holds, preservation claims (E03 SC-11)
   and `pending`/`overdue` archive state defer it, and deferred records are
   revisited with a rotating cursor.
   - **Policy changes.** Each dispatch transaction re-reads the target's
     current policy. A disabled policy, or a record no longer old enough
     under the current revision, cancels the planned intent
     (`superseded at dispatch: …`); a later revision plans the record
     again. A dispatched intent records the authorizing revision and is
     past the boundary: disabling retention does not undo it, and its file
     removal still finishes. While retention is disabled no new segment
     deletion starts; the segment check waits.
   - **Late arrivals.** The ingest extender (`retention.Extend`) compares a
     new record's time index key with the furthest key any cursor reached
     for its target (`retention_frontier`). A record behind it (a delayed
     spool replay, a backfill) joins the deferred set, so the next pass
     plans it once it is eligible and unprotected. Observation times are
     kept as the producer recorded them.

   | Phase | Dispatch transaction | Then |
   | --- | --- | --- |
   | Raw (after `raw_seconds`) | Re-checks protection, deletes the record's sealed envelope (by key, without reading it, for a schema-3 row; from the row for an unmigrated one), marks the blob rows expired and appends an `expired` custody revision | Blob files are removed. A reader holding one postpones its removal; it finishes reading verified bytes first. Reads answer `410 evidence_expired`; custody availability says `expired` |
   | Archive segment | Runs when every record of a committed segment is raw-expired and none is protected | Deletes the segment's exact object and manifest versions with the deleter role. Locked or denied versions leave the intent `blocked`, retried, never `done`. A version already absent counts as deleted |
   | Derived (after `derived_seconds`) | Removes the observation and its time index entry, request features, the transaction row, blob and custody rows | A minimal tombstone stays (evidence ID, target, kind, time, reason); the observation answers `410 evidence_expired` |

**Holds.** `POST /v1/holds` (`drost.sentry.hold.v1`, idempotent per key)
reports an outcome per record:
- `held`: any planned deletion of the record was cancelled in the same
  transaction.
- `too_late`: an irreversible step had already been dispatched. The
  response names the intent and its state. A hold never reports absent
  bytes as protected.

`POST /v1/holds/{id}/release` ends a hold, and its records become eligible
again.

**Only owned data is deleted.** Retention deletes only records, blob files
and exact object versions recorded in this catalog, through the archive's
prefix-scoped deleter role. Writers cannot delete. Retention never lists
and deletes, so another installation's prefix and unknown objects under
this one (a predecessor's) stay.

**Data classes and their dependencies** (also in every plan):

| Class | Retention |
| --- | --- |
| Raw: record envelope, local blobs | Routine raw period; protected records wait |
| Archive: segment and manifest versions | When every record is raw-expired and none is protected |
| Derived: observations, features, transaction and custody rows | Derived-history period, after raw expiry |
| Incidents, actions, assessments, audit, journal | Not deleted by routine retention (the journal has its own floor) |
| Gateway spool | Removed by the gateway after a durable receipt |
| Key cache, opened segment indexes | In memory with a bounded time to live |
| Backups, PostgreSQL WAL and free pages, bbolt free pages, snapshots | Operator-managed. Deleting rows makes no erasure claim |

Tests:
- `TestScopedExpiry`: off by default; foreign-scope plans refused; dry
  run; raw, segment-version and derived expiry; foreign and predecessor
  objects kept; restart.
- `TestHoldsReadersAndPendingArchive`: a hold before dispatch cancels; a
  hold after dispatch is `too_late`; a reader postpones file removal
  across a restart; archive-pending records wait for commitment.
- `TestConcurrentHoldsNeverClaimAbsentBytes`: holds racing passes; no
  record is both held and expired.
- `TestLockedDeniedAndDrift`: locked and denied versions stay blocked and
  visible; lifecycle and versioning drift refuse plans.
- `TestPublicRetentionAndHolds`: the public flow with role separation,
  audited `evidence_expired` reads and a derived-expiry 410.
- `TestLeadE03RetentionHonorsPolicyChangeBeforeDispatch`,
  `TestPolicyChangeBeforeDerivedDispatch`,
  `TestResumedPlannedWorkFollowsTheCurrentPolicy`: disabling or extending
  a policy after planning cancels raw and derived intents, including ones
  resumed after a restart; a later revision plans them again.
- `TestDispatchedDeletionFinishesAfterPolicyChange`,
  `TestSegmentDeletionWaitsWhileRetentionIsDisabled`: the dispatched
  boundary, and segment deletion waiting for an enabled policy.
- `TestLeadE03RetentionIncludesLateObservations`, `TestLateSpoolReplayExpires`:
  records delivered after planning passed their observation time expire,
  on a forward-only clock, through the single and batch commit paths.

All run on bbolt and PostgreSQL.

## Preservation (E03)

A preservation job (`POST /v1/preservation/jobs`,
`drost.sentry.preservation-job.v1`; principals with `evidence.hold`)
keeps selected evidence useful after routine retention (`internal/preserve`).

**Selection.** A job names exactly one of:
- evidence IDs;
- an exact incident revision (its evidence references);
- an action (its request's citations).

The job snapshots the selection when it is created, with the requester,
reason and the target's retention policy revision. Records of
transactions still open are counted (`open_transactions`): only their
committed records are preserved.

**Claims.** In the creation transaction every record gets a preservation
claim through retention. Any planned deletion is cancelled. A record whose
routine deletion was already dispatched or done is reported `missing`
with the reason, unless an earlier preserved copy exists. Claims keep the
records from routine expiry until the job reaches a final state.

**Copy.** The job runs under lease `preserver`:
1. Each record's exact envelope and bodies are read verified from wherever
   they remain: local custody, the archive, or an earlier preserved copy.
2. They are written into a DSA1 segment of class `preserved` under a fresh
   payload key. The key is wrapped by the **separate preservation key
   provider** (`archive.preservation_keys`), never the routine one.
3. The segment is created conditionally (`preserved/<segment>.dsa`) and
   proven: exact version size and checksum, a decryptable index listing
   every record, and a manifest (`preserved-manifests/`, keyed digests)
   read back.
4. One transaction records the preserved copies, marks the records
   preserved and releases the claims.

A crash or failure at any step leaves the claims in place and resumes from
the recorded segment state. A different object at the key abandons the
segment and seals a new one; nothing is overwritten.

**Outcomes.** A record whose bytes are gone is `missing`, and one whose
retained copy fails verification is `unpreservable`. Either makes the job
`incomplete`, and nothing unverified is copied. A store or key outage is
retried.

**After routine expiry.** A preserved record keeps its derived history
(observation, features) while its routine raw copies expire under policy.
Raw reads then answer from the preserved copy, verified against the
record's digest MAC kept with it, through the same public routes and audit
(`source: preserved`). Custody availability lists `preserved` as a source.
Preserved copies are not deleted by routine retention in E03.

**Independence.** The preservation key ring (or KMS key) must differ from
the routine one. Keeping preserved data therefore keeps no key that
unwraps routine payload keys, and losing the routine key or routine
copies does not affect preserved data. Without
`archive.preservation_keys`, the preservation routes answer
`capability_unavailable`.

Tests:
- `TestPreservedCopiesAreIndependent`: equal bytes after routine expiry
  and without the routine key ring; the preservation key cannot unwrap a
  routine payload key.
- `TestPreservationResumesAndReportsMissingSources`: interruptions after
  seal, upload and before commit while retention runs; one preserved copy;
  an expired source reported `missing`.
- `TestCorruptSourceIsUnpreservable`.

## Producer epochs

A producer registers a random 128-bit epoch whenever its spool sequence space
is created (for example a wiped spool). Records for unregistered epochs are
rejected. Sequences start at 1 within an epoch; the platform tracks the
highest committed sequence and the committed count per epoch so a gap (count
lower than the highest sequence) is visible in `GET /v1/producer/state`.

## Crash recovery

On open the store deletes `blobs/staging/*.tmp` (incomplete writes) and blob
files no catalog row references (a crash between rename and the staging
transaction; the producer never received a receipt for them). Staged blobs
whose record was never committed remain pending for the producer's retry.

`TestProcessCrashAtDurabilityBoundaries` SIGKILLs a real process after the
blob fsync, after the rename, inside the commit transaction and after the
commit, then reopens and retries: in every case exactly one record and one
journal event exist, and the record verifies. Commit-only-after-crash is
reported as a duplicate, not a second observation.

## Limits

- Local disk only: survives process crash and restart; does not survive host
  or disk loss. No backup is taken automatically.
- No remote archive: every record reports `archive: local_only`.
- No retention/expiry of evidence and no erasure guarantee.
- Open long-lived transactions are published when they end; incremental live
  segments are not implemented.
- A compromised producer can still submit fabricated records within its
  binding; integrity protects stored evidence, not the truth of what a
  producer reports.

## Live transactions (E02)

On gateway-config v2 (unless `live.disabled`), a transaction still open
250 ms after it began, or whose part grows past the first segment size,
is published while it is open:

1. An **open-stage** `http_transaction` record (`stage: open`) with the
   request head, identity, decision and counters so far; no bytes.
2. **Stream segments** (`stream_segment`), each its own record with one
   sealed blob: an immutable byte range of one part. The first segment is
   64 KiB (`segment_bytes`); each following one doubles up to 1 MiB
   (`max_segment_bytes`), and a segment is also cut once it has waited
   500 ms (`segment_interval_ms`), so sparse streams publish promptly and
   large ones are not thousands of records.
3. A **final** record (`stage: final`) with full accounting and, per part,
   a manifest of every segment (`segments[]`) and the SHA-256 of the
   retained bytes. A live final record has no blobs.

One publisher per transaction seals these in order. The live state (open
record sequence, sealed segments, running digest) commits in each record's
own spool transaction, so after a gateway restart the transaction is closed
by an **abandoned** record (`stage: abandoned`, termination
`gateway_restart`) listing exactly the sealed segments; bytes after the
last sealed segment were not retained and are not claimed.

A transaction has exactly one terminal record (EC-14 EL-04). The final or
abandoned record and the removal of the live state commit in the same spool
transaction, so a restart finds either live state and no terminal record
(and seals the abandoned record) or the terminal record and no live state.
Before sealing an abandoned record, restart reconciliation also checks the
retained spool records for a committed final or abandoned record of that
request (live state left beside one by a spool written before the two
committed together) and then only removes the live state. Retries of a
terminal record keep its sequence, so a lost delivery acknowledgment is a
platform duplicate, never a second outcome
(`TestLiveFinalAndCheckpointCommitTogether`,
`TestLiveAbandonedOnceAcrossRestarts`). One residual case of such an older
spool is not detectable by the gateway: if its final record had already been
delivered and removed from the spool before the interruption, the restart
seals an abandoned record, which the platform refuses as an incompatible
closure (`transaction_closed`); the refusal is kept visible in the spool.

The platform keeps a transaction entry per request ID and enforces:
segments in index order; a segment beginning beyond the expected offset is
accepted and its missing range recorded as a gap; a segment overlapping
committed bytes is refused (`range_conflict`); the final manifest must equal
the committed segments, gaps and the platform's own running digest
(`manifest_mismatch`, `manifest_digest_mismatch`); nothing commits after the
end (`transaction_closed`); no segment without its open-stage record
(`segment_without_open_record`). Identical retries are duplicates.

Each committed record is local_durable and immediately visible to the
journal, detection and the API; the archive stays `local_only`. Detection
evaluates the open-stage record (request head) and each segment within the
first 64 KiB (head plus committed body prefix), counting a rule once per
transaction; the final record adds what needed the end (status, response).

`GET /v1/transactions/{request_id}?target=` returns the manifest (state,
segments, gaps, contiguous bytes) to any principal with a grant on the
target; `GET /v1/transactions/{request_id}/body/{part}?target=&offset=&length=`
streams verified committed bytes with `evidence.raw_read` (audited),
including while the transaction is open. A range beyond the contiguous
committed prefix is `range_not_committed` (416).

Open evidence is semantically partial, independent of archival assurance:
citing an open-stage record or a segment of an unfinished transaction in an
action needs a grant with `constraints.min_evidence_finality: open`
(otherwise `evidence_not_final`).

Measured on the development Mac (in-process gateway and platform): an
SSE request with a suspicious query escalated while open about 0.3 s after
the source observation (live publication after 250 ms); a 64 MiB live upload
completed in 4.5 s as 68 request-body segments with 8.6 MiB of peak heap
growth. Delivery to the platform is still one record at a time (E03 owns
batched delivery).



### Schema 4: settlement history and minimum writer version

The current logical catalog version is 4 on bbolt and PostgreSQL. This
changes no sealed envelope bytes. Versions 1–3 upgrade at open; a
version-3 writer refuses version 4 before it can bypass the replay floor.
A normal binary rollback therefore needs a compatible earlier backup
restored into separate state.

Settlement idempotency is retained per source/epoch/restore history,
including no-op requests. Retrying an older accepted key returns its
original receipt, not the current floor; reusing it with different
content conflicts. These key bindings currently have no expiry.

For experimental schema-3 settlement state that kept only its latest key,
only that result can be recovered. Further unknown-key settlements in the
same history fail closed; the existing fence and evidence are preserved.
See metadata-lifecycle.md for explicit epoch/restore reconciliation.
