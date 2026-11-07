# Native group allocation accounting

Admission reads a native occupied-slot counter. It does not load the group
registry to count free slots. Retired groups occupy capacity until their
physical drop commits. This changes admission discovery; allocation itself
remains authoritative and retains the existing control reserve.

PostgreSQL schema 5 adds one native allocation row. A schema-owner trigger
increments or decrements it in the same transaction that inserts or deletes
the native group header. The migration initializes it from the existing group
headers, including retired groups. The runtime role can read this row and
cannot update it directly. The trigger has a fixed search path and no public
execute permission. Counter updates add one native metadata write per group
creation/drop; they do not add per-member writes.

bbolt keeps the count in native metadata beside the native registry. Slot
provisioning converts an older registry once, validating its header identities
and data buckets. Subsequent allocation/drop updates the count atomically with
the native changes. Aborted conversion, allocation or drop publishes no count
change. Unprovisioned snapshot destinations retain the existing capacity-refusal
protocol so generic import can provision their slots.

Store schema 23 fences older writers that would not maintain this metadata.
Generic backups exclude the backend count and reconstruct it through native
group import. A direct bbolt file snapshot includes it in the same snapshot as
its groups. PostgreSQL ownership, serialization, commit durability and slot
generation checks are unchanged.

The Store caches the occupied count only within its transaction. It accounts
for pending group allocations from current overlay descriptors and checks only
those allocation identities against native storage. Savepoint rollback removes
discarded descriptor reservations. Native physical allocation still rejects a
race or exhausted capacity.

Verification includes transaction rollback, idempotent allocation/drop,
retired occupancy, reuse, generic backup round-trip, actual v4 PostgreSQL and
older bbolt conversion, runtime permission refusal, savepoint reservation and
8-to-128-group admission without any registry enumeration. The registry gate
fails when the former Store admission implementation is restored. Actual
schema-22 executables refuse upgraded bbolt and PostgreSQL catalogs, after which
the current binary reads the original evidence and exact native count.

This is a bounded discovery improvement. It does not establish a sustained
throughput, archive, physical-collection or whole-system capacity result.
