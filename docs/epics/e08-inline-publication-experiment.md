# Small inline bodies and publication in one transaction

Status: isolated default-off Store and HTTP prototype, not qualified for
throughput. Standalone staging and all file-backed/shared-payload paths
keep their existing protocol. No default is changed.

The public batch route currently stages inline bodies in one write transaction,
prepares pure feature analysis, then publishes records in another transaction.
The proposed composition seals small catalog-stored bodies before admission
and stages them inside the same transaction that publishes their records.
That removes a separate writer admission and lets the overlay eliminate
intermediate staging writes later consumed by a successful record. It does not
omit body bytes, identity/digest checks, projections, journal entries or receipts.

Every attempt checks the producer's current epoch and existing staged or
committed identity. Missing or conflicting state is not cached across attempts.
Record publication retains its ordinary source/identity/replay/transaction,
current-target, projection and same-commit journal checks. A duplicate envelope
still returns its original receipt. Already staged/committed bytes win over
unneeded resent bytes, as in the current staging path.

Valid staged parts survive a per-record API rejection; another record can
succeed in that transaction. The record's savepoint starts after staging,
preserving the existing partial-error behavior. A fatal whole-transaction
failure rolls back staging and publication and returns no success. There is
no separately acknowledged blob receipt on the inline batch route. A caller
must retry an unknown outcome with the same record and bodies. Standalone blob
receipts retain their current durability boundary.

Preparation owns sealed bytes and identity/digest/size values, and keeps no
caller plaintext buffer. A serialization retry reuses those immutable bytes
but reruns mutable checks. The small-body path is bounded by the existing
catalog-body, batch count and request byte limits. Larger bodies and shared
payloads do not enter this composition. No file/remote operation occurs in a
retryable transaction callback, and no new persistent format is introduced.

The HTTP experiment prepares pure feature analysis from supplied inline
prefixes outside the writer. Its existing transactional authenticated-prefix
comparison remains authoritative, with fallback if speculative bytes differ.
Preparation grants no access to another producer's stored data. The service's
preparation admission limit covers analysis and sealing through publication.
Per-body errors carry their exact record index, including a stage-only marker
for a record excluded during validation; conflicting identities never share
an error outcome merely because their evidence IDs match.

Required next gates: public-client equivalence for mixed valid/invalid bodies,
identity and current-epoch/replay failures, lost replies and duplicates, actual
serialization retry, current-target changes, large/shared-path fallback,
rollback, no plaintext at rest, guard-removal controls and both-backend races.
Then run the unchanged full workload, original limits/guards, exact accounting
and a same-source composition-off control. Safety and fewer writes are not
throughput evidence. Long fresh and aged qualification remains separate.

The initial6914322candidate also needed a compatibility correction: all
existing-body checks must sample the batch's starting state before sibling
staging writes. Otherwise malformed bytes in a fresh duplicate can be treated
as an unneeded resend after an earlier sibling stages valid bytes. The actual
PostgreSQL regression fails on6914322and passes with the snapshot correction.
The ongoing valid-traffic6914322throughput run is diagnostic only; it cannot
qualify the corrected candidate. The finite reference above and real tests
state their separate scopes.
