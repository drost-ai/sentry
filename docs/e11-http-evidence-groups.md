# E11 HTTP evidence groups: design under review

Status: proposal. Nothing here is implemented or qualified. The current
runtime, schema and every earlier qualification record are unchanged.

## Why

The aged reference run `e10-aged-reserve-0588e65-a` held the single catalog
writer about 1,492 of 1,512 measured seconds. Sealed-group custody (E10) made
sensor evidence cheap: 765 records/s cost roughly 23% of the writer and are
retired by dropping whole groups. HTTP evidence is still stored and retired
row by row and costs roughly 46% of the writer at 100 exchanges/s:

| HTTP work in that window | Writer time |
| --- | --- |
| Ingest callbacks (`http_commit`) | 198 s |
| Legacy `INSERT ... ON CONFLICT` for its rows (about 32 rows an exchange) | about 147 s |
| Retention selection (`retention_select`) | 240 s |
| Its share of intent dispatch (`retention_other`) | about 160 s |
| Metadata lifecycle for its outcomes and tombstones | 128 s |

A replay on the preserved aged catalog (cold caches, selection only) showed
the selection cost is not storage latency: it is 0.38 to 0.43 ms of writer
time per record and phase whether or not the pages were warmed first, and
smaller batches only bound the stalls. Each retired exchange takes about
twelve row deletes, two deletion intents, a journal event, an outcome
reference and a tombstone rewrite, then later compaction.

Retiring an exchange therefore costs about 1.3 ms of writer time, and the
reserve gate asks for 120% of arrivals plus the seeded stock. No batching or
tuning inside the current layout removes work that is proportional to
records. The target (writer at or below 80% with retention at reserve rate)
needs about 290 s back; the retirement rows above are 450 to 500 s.

## Intended change

Admit ordinary HTTP exchanges into native evidence groups, exactly as sensor
records are, so that raw and derived retirement, custody and physical
collection are per group. Per-record rows exist outside a group only as
exceptions, which reuse today's code.

Scope of the fast path: single-record exchanges (`http.exchange`, capture
gaps) whose bodies are committed inline in the record's transaction. Everything
else keeps the ordinary per-record path, unchanged:

- multi-stage transactions (open, stream segments, final) and upgrades;
- bodies staged before the commit or held as files;
- shared payload files;
- records admitted before the new mode, and catalogs without group retention.

## Representation

One open group per target for HTTP (`Kind: "http"`), opened and closed by the
same rules as a sensor group (bucket seconds, record and byte bounds).

| Row | Today | In a group |
| --- | --- | --- |
| `records`, `custody*` | legacy | derived slot (as sensor) |
| `record_envelopes` | legacy | raw slot (as sensor) |
| `observations`, `obs_by_time`, `request_features` | legacy | derived slot |
| `blobs` (metadata), blob digest (`meta` `blobsha/`) | legacy | derived slot; the digest moves to its own grouped namespace |
| `blob_bodies` | legacy | raw slot |
| `transactions` (single-record exchange) | legacy | derived slot |
| `match_handle_owners` | legacy | derived slot |
| `match_handles` | legacy, shared and reference-counted per record | see below |
| journal | grouped already | unchanged |

Placement of rows not keyed by the evidence ID (blob ID, request ID, time
key, digest) comes only from the transaction's actual native lookup of the
record that names them, as `Tx.placedRaw` does for sensor index rows. No
caller hint or persisted directory is trusted, and ordinary rows keep
precedence at every read.

### Match handles

Today a handle row is shared across records and reference-counted, so every
retired record decrements counts. In the reference load nearly every exchange
registers new handles (about two an exchange), so the dictionary is per-record
work in both directions.

Proposal: a grouped exchange stores its handle rows in its own group. Equality
matching is unaffected, because it compares handle strings. `Resolve` (reveal
the value behind a handle, an operator action) first reads the ordinary
dictionary and then searches live groups for the target. A handle repeated in
several groups is stored once per group. This removes reference counting for
grouped records entirely; ordinary records keep the counted dictionary.

Open question for review: whether `Resolve` should require the evidence ID,
which would make the read exact instead of a bounded search.

## Lifecycle

- **Admission.** In the commit transaction: uniqueness on `records` across
  groups (existing key filters), then rows routed by `Tx.RouteGroup`. Journal
  admission, epoch state, staging refusal and replay fences are unchanged.
- **Retention.** A grouped exchange is never visited by the per-record
  planner (as `ExtendSensor` already skips grouped sensor records). The group
  is retired for the target's current policy by `RetireEvidenceGroupForPolicy`:
  raw period, then derived period, each gated as today on custody, the
  consumer floor and source settlement.
- **Custody.** Sealed-group custody claims closed coverage for HTTP groups
  with the same seal, membership pages and publication proofs. The archive
  builder already writes envelopes and bodies for HTTP members.
- **Protection.** Holds, preservation, incident, action and assessment owners
  become group exceptions. Copying an exception out of a retiring group must
  carry the HTTP rows (observation, features, blob metadata, and bodies and
  envelope when an owner requires raw) within its reservation.
- **Deletion evidence.** Receipts and outcomes are recorded per group range,
  as for sensor groups; per-record intents remain for exceptions.
- **Physical collection.** Unchanged: truncate the slot.

## What must not change

One writer and serializable transactions; current-owner and lease checks;
global evidence identity; exact public responses for observations, bodies,
features, transactions, custody and incidents; journal events and their
order; raw versus derived distinction; hold and preservation semantics;
restore fencing of group identities; no sampling, deferral or weaker sync.

## Risks to settle before enablement

1. Readers by time (`QueryObservations`) need the grouped merge scan that
   `sensor_by_time` uses; its cost with many live groups must be measured.
2. A hold placed on many exchanges of one group turns into that many
   exception copies at retirement, bounded by the protection budget.
3. Mixed catalogs: a store schema fence must stop older binaries before any
   grouped HTTP row exists; restore, backup, offline migration and the bbolt
   development profile need explicit decisions.
4. Slot use rises by two per target per bucket.

## Cost oracle, part one (measured)

Same machine, same method, PostgreSQL, writer time from the store's own
counter so stages do not overlap. A development Mac with full-flush commits:
the absolute times are not the reference host's, the ratios and key counts
are what matters. `TestOrdinaryHTTPLifecycleCostOracle` (one retained
4096-byte body an exchange, so it understates the reference exchange) against
`TestNativeArchiveResourceLifecycleCostGate`.

| Stage | Ordinary HTTP, 1,024 exchanges | Grouped sensor, 1,000 members |
| --- | --- | --- |
| Archive custody | 0.153 ms and 9.0 keys an exchange | 0.226 ms and 7.1 keys a member |
| Retirement | 0.536 ms and 18.9 keys **an exchange** | 6.3 ms and 18 keys **for the group** |
| Physical collection | part of retirement (row deletes) | 13.2 ms for the group (two drops) |
| Deletion metadata afterwards | 0.58 ms an exchange at this size, with a large fixed part | about 102 ms and 27 keys for the group |
| Everything after archive, total | about 1.1 ms an exchange | about 227 ms for the group, whatever its size |

At the reference rate one five-minute group would hold about 30,000
exchanges. Retiring them one by one is about 16 s of writer time per group on
this machine before metadata; retiring the group is a fraction of a second.
This confirms the retirement half of the proposal: the work removed is
proportional to records and is replaced by a fixed cost per group.

Not yet measured, and required before a go decision: admission cost with HTTP
rows routed into a group (the ordinary fixture commits one exchange per
transaction, which is not comparable with batched sensor admission), read
cost by ID and by time over many live groups, handle resolution, exception
copy of HTTP rows, and the differential behaviour suite. These need a
prototype of the routing.

## Cost oracle, part two (measured)

**Admission write path** (`TestHTTPShapedAdmissionWritePathOracle`, PostgreSQL,
development Mac, empty catalog). The same HTTP-shaped row set (fourteen
derived rows, an envelope, two 4096-byte bodies; random values) written to
the ordinary relation and to a native group, two runs each:

| Exchanges a commit | Ordinary, writer µs an exchange | Grouped | Difference |
| --- | --- | --- | --- |
| 2 | 2,601 / 2,641 | 2,821 / 2,896 | +220 to +255 |
| 16 | 480 / 474 | 524 / 542 | +44 to +68 |
| 64 | 223 / 221 | 306 / 273 | +52 to +83 |

Grouped admission is not cheaper: it adds two statements a commit. The
reference runs commit about 1.6 exchanges a group commit, together with
sensor records that already pay for their group statements. Taking the worst
row for all 180,000 exchanges of a 30-minute window gives about 45 s of added
writer time. An empty catalog also flatters the ordinary relation, which in
the aged runs is tens of gigabytes; this was not measured.

**The reference host, aged, 1,800 s windows** (runs
`e10-aged-replication-4135e80-a` and `e10-aged-pgconfig-4135e80v2-a`, writer
held 1,774 and 1,773 s):

| Writer time held | Run D | Run E (tuned PostgreSQL) |
| --- | --- | --- |
| Retention selection (per-record, HTTP) | 263 s | 292 s |
| Deletion metadata lifecycle | 162 s | 148 s |
| Intent dispatch (HTTP and grouped together) | 242 s | 238 s |
| Archive custody | 134 s | 135 s |
| Group commits (all admission) | 904 s | 892 s |

PostgreSQL tuning (2 GB shared buffers, 16 GB WAL, lz4 full-page images)
removed a fifth of the WAL and two thirds of index reads and left writer time
unchanged. Sealed-custody debt still grew (+50 members/s against +81).

**Net.** Selection and deletion metadata alone are 425 to 440 s, 24% of the
writer, before any share of intent dispatch. Group retirement replaces them
with a fixed cost per group (about a quarter of a second, six groups a
window). Against at most about 45 s of added admission cost the net is at
least 380 s, 21% of the writer, above the 15% gate.

Still unmeasured, and able to reduce that figure: reads by time and by ID
over many live HTTP groups, uniqueness checks at admission, exception copies
when many exchanges of one group are held, and handle resolution. They are
bounded by design (key filters, scoped reads) but only the prototype can
measure them. The gate is re-evaluated on the prototype before enablement.

## Gates

- A differential suite: every public read and event for the same input must
  be byte-identical between the ordinary and grouped paths, including
  expiry, holds, preservation, incidents and restart.
- Cost oracle on PostgreSQL: writer time and rows per exchange for admit,
  retire and collect, ordinary versus grouped. Reject the design if the
  grouped path does not remove at least 15% of whole-writer time on the
  reference mix, or if a time-range read regresses beyond its budget.
- The finite models for sealed custody extended to HTTP members.
- Then the unchanged fresh and aged reference qualification.
