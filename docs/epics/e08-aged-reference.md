# Long fresh and aged qualification fixtures

These are test-only workload profiles, not customer retention presets. Product
runtime code is unchanged from bddfab7. Full traffic, complete accounting,
archival, operational reads and protected examples remain enabled. CPU and
memory stay at4CPU/8GiB including PostgreSQL; no sampling or hidden off-container
work is introduced.

The existing profile keeps60s raw/derived,10s buckets,256slots,600s journal and
180s resource history. Its30-minute `mixed` measurement uses streaming
accounting. Seeded-debt short screens separately prove spare retirement
capacity; once debt clears, steady retirement is arrival-limited.

The explicit `SENTRY_Q01_AGED_PROFILE=one-hour-v1` sets3600s raw/derived,
300s maximum buckets and512native slots. Existing64MiB envelope/member limits
can close groups sooner. It requires the original100HTTP/s4KiB each direction
and765nominal sensor/s, local/test archive with indexed work, metadata and
streaming accounting, `mixed` only, at least3960s real warmup and1800s measurement.
No synthetic clock jump or dummy padding creates the dataset. Dataset cap is
explicitly48GiB by default (maximum64GiB); ordinary diagnostic defaults and
bounds remain unchanged. The applied retention policy uses the selected period,
including legacy HTTP, rather than misreporting a60s policy.

Before T0, a metadata-only size query requires allocated current live-group and
ordinary data/index relations to exceed8GiB. Retired/orphan native units and
unused preallocated slots do not count. It does not rescan all payloads or the
journal to cool the cache. After measurement, the existing complete footprint
scan must also show more than8GiB of live logical key/value data, excluding
retired/orphan/native-control rows. Missing/incomplete sizes fail qualification.
These are retained-catalog footprint measurements; they do not claim that every
payload page was read or that a day/week retention tier is supported.

The aged run requires its own declared96-minute setup/measurement window,
launcher build timeout6600s, overall deadline7200s and run-directory budget64GiB.
Those accommodate the larger/longer test; CPU/memory,50GiB host free-space floor,
no-extra-swap, OOM/service/load/pressure guards, network isolation and no-pull
rules stay unchanged. It runs alone on the dedicated Sentry VPS. Every guard,
window and artifact is fixed in a new manifest before launch. No aged run is
claimed until its actual counts, latency, growth, size gates and seal verify.

Group eligibility follows seal time, while the diagnostic retained-history
account uses source observation time. Its eligibility/debt estimate therefore
includes the configured bucket extension. The exact raw/derived retirement
counters, group-state census and retained footprint must be reported alongside
that estimate; it is not an authorization decision. Long-run bounded growth and
actual latency remain required even when a short reserve screen passes.
