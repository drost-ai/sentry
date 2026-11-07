# Single-writer admission model

Run the pinned bounded model and four guard-removal controls:

```sh
python3 scripts/formal/admission.py --tools .formal-tools --out NEW_DIRECTORY
```

The two correct cases contain three ingestion requests and one or two ordinary
requests. Requests can enqueue, cancel while queued, receive a grant, cancel
after a grant but before entering the callback, execute and finish. Each class
is FIFO. While ordinary work waits, at most two ingestion grants precede the
next ordinary grant. Removing preference bounds, cancellation release, FIFO
selection or single-holder exclusion must fail an invariant.

The queue models scheduling only. A grant covers the entire database attempt,
retries and commit; it does not publish data. Existing serializable transaction,
owner, authority, evidence and journal rules remain required. Grouped ingestion
retains its requested admission hint even with one physical writer, while a
later ordinary group has its own hint. Per-class FIFO does not promise a total
arrival order across independent API operations.

The abstract release and next grant are separate steps, conservatively allowing
new arrivals between them; the Go queue hands off atomically under its mutex.
Cancellation after callback entry and database commit/abort are abstracted by
completion. The progress bound is in grants, assuming callbacks and retries
return and the scheduler runs. It is not a wall-clock guarantee, a full
inductive theorem, a Go/SQL refinement proof or capacity qualification.

The Go tests exercise actual cancellation races, repeat release, FIFO/preference,
requested-lane propagation and a real PostgreSQL backend whose peak concurrent
writer count must remain one. The opt-in path remains disabled by default.
