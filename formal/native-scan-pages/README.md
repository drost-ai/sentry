# Native scan page alignment

Align the Store merge collector with backend pages, honoring smaller caller hints.
Detect duplicate grouped keys before their first copy reaches an early-stopping
callback. Preserve conservative candidate discovery, legacy override precedence,
key bounds, transaction isolation and existing byte thresholds. These thresholds
include crossing/lookahead rows and are not heap caps.

The initial duplicate setup used one overlay entry twice and was invalid. Its
claim is withdrawn. The corrected negative commits physical duplicates in separate
native transactions: original 9867122 misses the duplicate at frontier 127, while
the candidate refuses it. Actual PostgreSQL 1024-row pending scans retain every
key/value and reduce SQL pages 9 to 5; five-repetition local median writer savings
are 19–26%. One-row seek native reads fall from 129 to 2. No native writes occur.

Bounded pending-selection attempt metrics distinguish readers and writers, include
aborted work, and contain no keys or payloads. Selection counts are not hit rates.
Combined runtime, operator, mature-load, reserve and aged qualification remain open.

The final independent byte-frontier oracle exposed an inherited PostgreSQL bug:
when the SQL lookahead crossed the byte threshold, delivery size could grow to
include that row without another lookahead. This affected one-row hints and the
default 256-row cap. A byte cap now only shrinks delivery via min; both real
negative controls and all three adopted independent boundary tests are retained.
Final independent review and affected both-backend race checks pass. This fixes
an integrity defect; it does not establish host throughput.
