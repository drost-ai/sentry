# Archive reader boundary

This bounded reference model checks a routine archive resource with two readers,
two collection boundaries, cancellation, one backup and irreversible logical
retirement. Later ordinary readers may enter, but current-state resolution must
refuse the retired resource. Earlier readers retain their pin through the entire
external stream, including index and body reads. Cancelled boundaries do not
forget their older readers. Backups cannot start across collection, and existing
backups defer it.

The implementation retains exclusive admission for native database DDL and
general filesystem collection. The resolving catalog snapshot participates in
that gate; its remote stream has a separate archive-only pin after the snapshot
ends, so a caller may open another metadata transaction without a circular wait.
Only a dispatched exact-version archive intent
uses this boundary; its worker and intent are rechecked after draining. The
retention transaction already serializes protection, custody, policy and
retirement. Routine cold resolution checks current raw expiry in its pinned
catalog snapshot. Error classification releases its pin before reconciliation
opens another transaction. Preserved-copy retrieval has separate ownership and
is outside routine archive collection.

Run `python3 scripts/formal/archive_readers.py --tools PATH --out NEW_PATH`.
The correct model must pass; removing stream pins, earlier-generation coverage,
backup exclusion or current logical retirement must each produce a counterexample.
This is a finite safety check, not an inductive theorem, a Go/SQL refinement
proof, provider or power-loss proof, starvation proof, or latency guarantee.
Immutability of a dispatched intent, exact-version deletion, and single-process
catalog ownership are assumptions connected to the other protocol and backend
tests. Reader release, eventual scheduling and provider completion are needed
for progress and are not proved here.
