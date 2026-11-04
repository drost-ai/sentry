# Experimental PostgreSQL writer lanes

This opt-in development mode tests whether overlapping ingest, control and
retention transactions improves sustained capacity. It is not a qualified
capacity tier. Default PostgreSQL and all bbolt installations still serialize
writes. No existing installation is changed automatically.

Set `catalog.postgresql.experimental_writer_lanes` to `3` in a development
platform configuration. `0`, omission and `1` select the existing scheduler;
other values are refused. The pool defaults to eight connections and requires
at least four in this mode. The platform logs and catalog health identify the
experimental mode. This setting changes scheduling, not the stored format.

| Lane | Explicitly routed work |
| --- | --- |
| ingest | HTTP and sensor record batches, body staging, producer epoch registration and settlement |
| control | Detection, grants, actions, holds and preservation decisions; all updates not explicitly routed elsewhere |
| retention | Retention pass bookkeeping/deletion transactions, metadata collection, local eviction, record-layout migration |

Archive and preservation workers retain their existing control-lane routing.
The scheduler setting uses the existing catalog layout. The separate physical
layout experiment below keeps the same installation and database owner.
Routing is explicit in source, independent of profiling or caller-name
classification. A lane is a queue, never a grant or an authorization scope.

Each lane admits one backend update at a time. All use the same owner row and
SERIALIZABLE isolation. Existing worker-lease reads pin the lease row through
the transaction. Shared journal counters and protection records remain inside
transactions; PostgreSQL rejects incompatible snapshots. A concurrent attempt
that receives a serialization failure or deadlock retries the entire callback
under an exclusive retry gate. Waiting exclusive retries prevent newer
concurrent attempts from starving them. This can temporarily reduce concurrency
to one, intentionally. Up to twelve attempts remain permitted; waiting for a
lane, database work and retries in this mode share a one-minute context. Go
callback code must still terminate; a context cannot interrupt arbitrary CPU
work. Failed transactions return errors and publish no receipt.

Grouped commits have separate queues in this mode. Their total buffered call
budget stays at most 1,024 (341 per lane), with at most 64 calls per active
group. Existing producer byte/record admission limits remain in force. The
maximum simultaneously active groups increases from one to three. Queue
pressure remains backpressure; full capture is not truncated to meet a target.

Backend diagnostics report per-lane transactions, attempts, retries, commits,
failures and cumulative queue/hold time, plus current and peak overlapping
attempts. Cumulative writer time can exceed wall time with overlapping lanes;
it must not be interpreted as the utilization of a single writer. Counters
are observational and sampled independently, not a transactional snapshot.

The formal lane model establishes safety/refinement between two abstract
models. It does not prove the Go implementation or performance. The source
mapping, forced conflicts, whole-suite checks and measured capacity determine
whether this prototype is acceptable. Provider-specific restore versus an
already-in-flight object deletion remains a separate assurance obligation.

## Physical bucket layout experiment

`catalog.postgresql.experimental_bucket_partitions: true` selects an
additional development experiment. Create a fresh schema for it. The migration
accepts an already matching experimental schema on a repeat invocation and
refuses existing flat schemas. Existing-data conversion is not implemented.

The catalog entry table is hash-partitioned on `bucket` into 64 physical tables.
Bucket groups can share a partition. Records, journals and related updates
still use one PostgreSQL transaction and the same global counters, protection
checks, owner fence and SERIALIZABLE isolation. The primary key remains
`(bucket, key)` and includes the partition key. This is physical storage within
one database; it introduces no independently owned catalog shards.

Experimental schema version 2 and its checksum fence older/default adapters.
Creation holds the catalog-owner lock across setup and the migration fence
across DDL. Only the empty table created during that fresh setup is replaced.
A failed partition DDL step rolls back to the empty version-1 base. Runtime
access goes through the parent table; runtime roles receive no direct child
access or DDL rights. Physical size includes all child tables and indexes.

The hypothesis is that narrower physical relations reduce conflicts caused by
predicate-lock promotion between unrelated catalog buckets. PostgreSQL
[supports execution-time partition pruning](https://www.postgresql.org/docs/17/ddl-partitioning.html#DDL-PARTITION-PRUNING),
but the actual plans, lock behavior and end-to-end capacity must be measured.
Primitive, cross-partition rollback, true concurrent conflict, size, privilege
and real-predecessor refusal tests pass. Full default checks and affected
partitioned PostgreSQL/race suites pass; the observed replay trace matches the
unchanged model. Capacity measurements are pending. This is not a customer
capacity tier.
