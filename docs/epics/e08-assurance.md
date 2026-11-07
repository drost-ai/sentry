# E08 assurance map

This is an implementation review map, not a claim that Go, SQL, storage engines or the full product have been proved correct. Capacity remains unqualified. The [epic contract](e08-group-retirement.md) and [ledger](e08-implementation-ledger.md) retain the acceptance conditions and open work.

| Property | Implementation conflict point | Evidence and limit |
| --- | --- | --- |
| Immutable membership and retention after publication | `beginSensorGroup`, durable sealing queue, `SealEvidenceGroup` in a later transaction | Admission/late-arrival/clock tests. The TLA Seal action represents completed two-stage sealing, not merely closing membership. Source occurrence time never changes. |
| Every protection owner survives another owner's release | Group exception owner set and descriptor update in the same transaction | Two-owner, citation-after-raw-retirement, rollback and budget tests; bounded group model and selected independent-owner obligations. |
| Logical expiry respects current authority | `retireEvidenceGroup` checks current lease, policy periods, custody, protected checkpoint and settlement | Guard-removal controls; public archive/hold/expiry journey on both backends. Discovery and due indexes are hints. |
| Physical collection uses exact current resources | `PhysicalGroupDrop` drains readers/backups before entering the writer; native group identity/generation and authorization rechecked in that transaction | Native backend conformance, stale slot reuse, privilege restrictions and physical collection tests. No external unlink in a retryable callback. Physical engine page work is measured, not proved constant. |
| Journal publication and consumer retirement are coherent | Global sequence and state/event publication remain in one transaction; journal groups have separate lifecycle | Exact bounded custody-frame and consumer checkpoint tests. Group membership bounds are not an exact historical member list. |
| Snapshot and restore preserve native placement | Virtual native group exports, consistent registry, reader pin and restore incarnation | Actual grouped public backup/restore and owned-destination wipe on both backends. Host-loss/provider durability is separate. |
| Sensitive matching literals have exact active dependencies | Retained feature/active request owners and shared counts, schema18 fence | Shared-owner, aborted release, bounded legacy backfill, operator restoration and behavioral negative controls. Historical compiled predicates are self-contained. |
| Diagnostic state does not authorize deletion | Bounded native registry and earliest64scheduled summaries in one read snapshot | Health tests distinguish custody debt from a paused policy. Sampled counts never claim a whole-history census. |

## Related-value lookup invariants

For a valid published catalog, a positive legacy record identity implies that its retained custody, projection and envelope values are legacy too. A native sensor record has metadata/projection/custody in its authoritative derived group and its envelope in the corresponding raw group. These are placement invariants, not inferences from an opaque evidence hash.

The case argument is:

1. Pre-group catalogs contain legacy records. Existing layout migrations preserve their placement.
2. HTTP admission remains legacy. Grouped sensor admission routes its metadata and related values together in the publishing transaction.
3. Exception extraction copies the record and every retained related value in one transaction before the ordinary physical unit can disappear. No intermediate partial copy is visible to another transaction.
4. Expiry, exact export/restore and physical collection retain the same placement relationship or remove the supported lookup. Aborted/savepoint work cannot publish a different state.

The optimization records only positive backend-snapshot placement in the transaction. It never trusts a caller's hint, a guessed group or an uncommitted partial exception copy. Legacy values have precedence; unknown identities retain global duplicate-detecting lookup. A legacy lifecycle reference that does not carry a matching positive identity gets no shortcut. A future migration must not move a record separately from its related values without changing this protocol.

This is a manual refinement argument under the valid-catalog and trusted-component assumptions. It is not a machine-checked Go/SQL theorem or protection against arbitrary privileged SQL mutation. Tests cover exact scoped native batches, plain/prefetched legacy metadata, missing and empty values, savepoint/overlay behavior, public exception reads and restart. The cost regression checks zero native reads for known legacy relationships and fails with the shortcut removed.

## Formal scope and remaining gaps

The repeated pinned group run explores 49,858 bounded states and checks nine guard-removal controls, three witnesses and 19 selected parameterized obligations. It is not a complete inductive invariant theorem, implementation refinement, deadline proof or fairness guarantee. Existing restore/physical-effect models supply additional assumptions; their current implementation correspondence still belongs in final qualification.

The syntactic catalog-write inventory explicitly distinguishes startup owner backfill and group configuration, physical group dispatch and ordinary maintenance. It is a review aid, not whole-program effect analysis or evidence of partitioned writer independence.

Remote raw-protected exception replacement is implemented in `internal/archive/group_exception.go`. Original commitment remains published until the replacement passes exact object-version, index and manifest-readback checks. Publication rechecks the reservation, original segment/version/revision, group, raw protection and worker lease, and changes segment and version together. Conflict, interrupted publication, stale worker and cancelled protection tests pass; the public journey removes the shared original and reads the protected replacement after local eviction and restart. The offline operator recovery commands grant eight more attempts against a reviewed source/history/budget generation, audit atomically and cap lifetime attempts at64. Stale/current-owner/replay/restart/foreign-object tests and an owner-guard negative control pass. The public incomplete-transition backup/restore cases now pass on both catalogs, including missing disposable staging and uploaded-but-unpublished replacement recovery; see [transition evidence](../qualification/e08-runs/transition-restore/README.md).

Mixed-resource collection uses an authenticated physical membership classification. A native group summary authorizes the ordinary native subset; only legacy members and extracted protected exceptions require individual checks. The signature binds the segment identity, full membership, native count and exact legacy subset. Older unindexed resources retain conservative validation. This removes ordinary per-member backend lookups, but bounded member serialization and authentication still cost CPU and bytes. The complete mixed-resource gate now passes at 100 and 1,000 native members with fixed resources and one raw hold on both backends, including replacement proof, actual native/remote disposal, history retirement and a protected cold read. Serialized operation counts are flat; admission, archive, metadata bytes and physical time are reported separately. Removing the fast path makes reads grow tenfold and fails the gate. Count/byte/owner pressure and partial-transition backup tests now pass. Sustained capacity, aged behavior and performance at other exception densities remain open.

Completed resource history uses the explicitly configured group history horizon. Metadata cannot retire before legacy-reference backfill completes or while current legacy custody, native derived metadata or active work still needs it. A bounded executable resource-history model exercises these guards and five guard-removal controls. It assumes the exact physical deletion fact supplied by the resource protocol; it does not prove that external effect or the Go implementation.

## Publication placement

A split-envelope publication first selects the record metadata's actual physical placement in the transaction overlay. If that placement is legacy and there is no explicit raw-group route, its new envelope is also written to the legacy overlay. This changes no caller scope, digest, duplicate, replay, source, authority or publication check. It does not assert that an unknown identifier never existed. Explicit native raw routes continue to govern sensor admission. The overlay writes roll back together; no negative location hint escapes a savepoint. Tests verify both zero native envelope searches for that publication and authenticated native reads after rollback. The argument assumes the same valid-catalog and trusted-component conditions as related-value lookup above.

## Remote reader lifetime and exact deletion

Routine archive resolution acquires its pin before opening the catalog
snapshot, checks current raw availability and exact committed custody, then
keeps the remote pin through index/body I/O. EOF, terminal error and Close
release it; error classification releases before opening reconciliation work.
The resolving catalog snapshot has its own ordinary pin. Once that snapshot
closes, the remote stream does not delay native DDL, allowing a caller to open
another metadata transaction without a circular wait.

Only irreversible dispatched routine archive deletion uses the epoch barrier.
It drains all readers admitted at or before its boundary, including generations
left by a cancelled collector; later ordinary traffic may enter but cannot
resolve the retired routine resource. Existing backups defer collection and
new backups wait until the effect ends. The current worker and exact intent
are rechecked before version-specific I/O outside the retry callback. Native
DDL and general file collection retain their conservative snapshot gate.
The [bounded model and backend evidence](../qualification/e08-runs/archive-reader-safety/README.md)
state the assumptions and limits; they do not prove throughput.

## Combined reads preserve both locations

Once a native scope is actually resolved in a transaction, PostgreSQL can
read its value and any ordinary override in one statement. It retains the
ordinary value's precedence, including an empty value, and rechecks the current
group registry before using the slot. Missing/retired scopes still report the
same group error when an ordinary override cannot answer the requested key.
Store overlays and savepoints precede this snapshot read. Unknown identities
retain the global duplicate-detecting path; shared-lock authority reads are
unchanged. Backends without the optional operation retain the earlier path.

This replaces two round trips with one statement rather than removing a lookup
or assuming the ordinary value is absent. Current tests cover precedence,
empty values, rollback, several groups mixed with legacy/unknown keys and
retired/reused slots. The query's equivalence is a manual implementation
argument under the backend transaction contract, not a Go/SQL theorem. Its
complete-source checks and controlled performance results remain separate
qualification gates.
