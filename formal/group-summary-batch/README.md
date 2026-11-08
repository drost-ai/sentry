# Archive group-summary batching assurance

This experiment defers descriptor encoding inside the existing catalog writer
transaction. It retains revision increments, current ownership and policy checks,
custody facts, archive references, journal bytes and public event semantics.
Typed reads return detached current values. Raw reads and alternate write helpers
materialize the ordinary overlay; clean typed entries compare immutable raw
snapshots. Buffered mutations replace the overlay entry, detaching older borrowed
slices. Savepoints, rollback, scans and accounting have explicit boundaries.
A scope error or abnormal exit fails the containing transaction, because native
backend effects cannot be undone by an overlay-only rollback. Final flush rejects
unmaterialized placeholders. No new state format or additional writer is used.

Independent review exposed alternate-write, retained-slice, native-rollback and
recovered-panic holes in the first prototype. The corresponding reproductions
are retained as runtime regressions; repairs must pass before activation. An
initial full default race run predates the final panic repair and is labelled so.

`check.py` is an independent finite refinement reference. Run it from a new
output directory with Python; it writes `results.json` there. Within one group,
two raw handles, one user savepoint plus entrance mark, canonical scalar values
and depth 6, it checks 333,831 states and 699,350 transitions against immediate
serialization. Omitting a placeholder, raw fingerprint or sticky failure yields
a concrete counterexample. It assumes backend isolation and atomic abort; it does
not verify Go, SQL, cryptography, arbitrary callbacks or throughput.

The independent non-race real archiver test alternates modes over five pairs,
using verified segment objects, current custody, exact changed identities,
pending summaries and journal accounting. Local PostgreSQL 256-record medians:
verified-publication writer time 24.165→20.736 ms; complete-step writer time
50.383→45.857 ms; allocation reductions 8.6%/5.1%. All read/write counts match.
Outliers and slower bbolt wall-time results remain in the report. Encode-count
reductions are not themselves a capacity result. Original source fingerprints
identify measurements made before later safety-only repairs.

The experiment remains off by default. Final independent safety review has no remaining concrete finding. The repaired
summary-enabled PostgreSQL race suites pass Store, archive, retention and q01;
focused bbolt boundary/race checks and vet also pass. The repeated bounded model
passes with all broken controls detected. Combined-code and unchanged host
load/operator/protection/reserve/aged qualification are still required before
capacity acceptance.
