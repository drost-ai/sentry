# Authenticated pending-key scan bounds

This isolated prototype accelerates scans of native `custody_pending` rows.
It does not infer membership or absence from source ranges or admission time.
The existing key-only preparation snapshot additionally reads ACTUAL pending
keys and stores their minimum, maximum and count in a version-3 authenticated
head. Hex encoding preserves arbitrary binary key order without lossy JSON
text conversion. An empty certified set is explicit. Bounds are limited in size.

The head binds catalog/history, native ID, slot/generation and membership
revision. Pending insertion or key movement invalidates it atomically on both
backends, including direct PostgreSQL leaf writes. Value updates retain it.
Deletion may retain the old superset: this can cause extra work, never exclude
remaining members. Store schema 26 / PostgreSQL migration 8 fence prior writers;
an actual schema-25 executable is refused without changing evidence or counts.

The Store prepares one plan per native scan snapshot, authenticates current
heads, conservatively retains unknown/open/stale/unsupported groups and selects
partitions whose bounds intersect each page's prefix/start/direction. Every
legacy page still participates in the original merge and override precedence.
Overlay writes retain their existing merge semantics. Native DML inside a scan
callback is forbidden; callbacks are not silently retried or replayed.

Run `python3 formal/pending-scan-ranges/check.py --out NEW_DIRECTORY` for the
finite range reference. It checks 708,588 subset/superset/options combinations
and 64 binary/hex order comparisons, including empty keys, NUL, 0xff, prefix
ends, exclusive starts and reverse order. A missing-invalidation witness hides
an actual late insertion. It assumes authenticated current snapshot/mutation
fences; it is not a proof of Go, SQL, cryptography, deadlines or capacity.

Real runtime tests compare routed and exhaustive scans, test independent native
and legacy copies, reject stale preparation, retain deletion supersets and
discover late keys. Removing only pending insertion/move invalidation makes the
same tests fail on BOTH backends: late keys disappear and stale bounds publish.
Actual PostgreSQL leaf insertion/movement, value update and deletion are covered.
`EXPLAIN ANALYZE` uses the production scan SQL builder and executes exactly one
selected leaf with eight and 128 populated live groups.

The growing-group cost gate retains two Store scan reads, two PostgreSQL native
reads or three bbolt native reads, no scan writes and ONE selected group at both
sizes. Record/custody point misses retain five Store/two native reads; admitting
32 actual records retains eight reads/454 writes. CPU, metadata bytes, preparation
and physical costs are reported separately and do not become constant-time by
virtue of these counts. The first test observer dropped native work reporting;
it was fixed before accepting native operation counts.

Full race suites passed at runtime `40fd428`:

| Suite | Default / bbolt | Required PostgreSQL |
| --- | --- | --- |
| Store | 177.269 s | 516.668 s |
| Native catalog | 10.395 s | 236.984 s |
| Archive | 153.491 s | 336.817 s |
| Retention | 410.440 s | 564.106 s |
| Benchmark fixtures | 94.136 s | 173.169 s |

The header fuzzer passed 1,546,739 inputs in 60 s. Changed-package vet and
all-package compilation passed. The local public-client smoke ran with the
full offered mix, complete accounting and automatic certification. Mixed mode
raises its requested 15 s warmup to the 60 s retention period; CPU profiling
was off. Every measured record was accounted for and producer prefixes settled.
Its coarse five-second accounting observer and concurrent local verification
do not qualify latency: observed HTTP/sensor/escalation p95 were
859.035/554.652/4,020.874 ms. This is functional evidence only.

There is no sustained or aged capacity result for this prototype yet. Product
routing remains disabled; all existing custody/protection/replay/consumer and
same-commit journal/state/receipt guards remain in force. Scope-reader changes
are a separate inactive branch and are not part of this candidate.
