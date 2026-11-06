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

Remote raw-protected exception re-archival/rebinding is still open: local extraction alone cannot prove that a hold releases unrelated bytes in a shared archive object. The copy must be proved readable before publication, publish only against current ownership/source binding, and handle cancellation/stale work/orphan cleanup without resurrection. Mixed archive-resource GC and its whole-lifecycle cost remain open as well. No scoped native cost or model result discharges those obligations.
