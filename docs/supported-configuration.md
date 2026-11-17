# Supported configuration

Status, 2026-11-16: **G-11 independently accepted for product candidate
`1f831ec` (Go 1.27.4).** Codex verified the original seals, independently
rebuilt all three run binaries byte-for-byte, recomputed the complete
eight-run matrix with assessor version `0616909`, and checked the crash
offer ledger. The [acceptance decision and evidence](customer-evidence.md#reference-capacity)
states the exact scope and limitations.

`capacity-4c8g-r1` is the configuration accepted for this reference capacity
matrix. This is not whole-product release acceptance or deployed-topology,
S3-at-load, disk-sizing or G-10 acceptance. The known deployment differences
below remain open. The original implementation-owner packet is
`qualification/capacity-4c8g-r1/ACCEPTANCE.md`; diagnostic history remains in
`docs/e11-http-evidence-groups.md`.

## What is fixed, and where

One definition, `internal/refprofile`, holds the settings. Everything that
runs or deploys the configuration reads it or is checked against it:

| Consumer | How it is bound |
| --- | --- |
| Qualification harness (`internal/q01bench`) | `SENTRY_Q01_REFERENCE_PROFILE=capacity-4c8g-r1` builds the run's group retention and metadata from `internal/refprofile`, sets the archive values, and refuses a run whose runtime, protection horizon, PostgreSQL profile, load or linker switches differ. The summary records `reference_profile` with the settings. |
| Deployment (`drostctl`) | `deploy/reference/capacity-4c8g-r1.json` holds the settings in deployment-profile form; a profile that copies them and declares `"reference_profile": "capacity-4c8g-r1"` is refused if any value differs, and its reviewed plan names the configuration. |
| PostgreSQL | `internal/pgprofile` defines `capacity-4c8g-v2`; the harness's PostgreSQL and the compose-managed PostgreSQL service are started with the same settings from it. |

Tests that hold the binding: `internal/refprofile` (the shipped fragment is
the reference), `internal/localctl` `TestReferenceProfile*` (a profile with
the fragment renders the reference platform configuration and PostgreSQL
command; any difference is refused), `internal/q01bench`
`TestReferenceRun*` (a reference run, fresh or aged, runs the reference
settings; anything else is refused) and
`TestAgedReserveProfileRanTheReferenceRetention` (the earlier aged
diagnostic runs, among them the ordinary run on `d3bdf91`, ran the same
group retention).

## The configuration

**Build.** Go toolchain go1.27.4 (the candidate's runs from `b56c050` on are
built with it; earlier runs used go1.27.3, affected by GO-2026-6859).

**Tier.** One host with 4 vCPU and 8 GiB of memory runs the platform, the
gateway and PostgreSQL 17. Disk sizing is not yet stated (G-10). A larger
tier (8 vCPU / 16 GiB) is authorised but is not this configuration; it would
be named and qualified separately, with an aged dataset larger than its
memory.

**Load envelope.** 765 sensor records/s and 100 HTTP exchanges/s with
4,096-byte request and response bodies, sustained. 500 HTTP exchanges/s is
not part of it.

**Layout.** HTTP exchanges use the ordinary layout: they are not admitted to
evidence groups (the grouped HTTP layout failed its cost gate twice and is
disabled). Sensor evidence uses evidence groups with sealed custody.

**Settings.**

| Setting | Value | Deployment profile key |
| --- | --- | --- |
| Custody runtime | `sealed-v1` (with it, the platform turns on group key routing, journal ranges, inline commit, archive placement hints, group summaries and native frame publication; one catalog writer) | `custody_runtime` |
| Group bucket | 300 s | `group_retention.bucket_seconds` |
| Raw and derived retention | 3,600 s each | `group_retention.raw_seconds`, `derived_seconds` |
| Group journal / history | 600 s / 180 s | `group_retention.journal_seconds`, `history_seconds` |
| Group slots | 512 | `group_retention.slots` |
| Group members / sources | 100,000 / 32 | `group_retention.max_records`, `max_sources` |
| Protection budget | 2,048 records, 128 MiB | `group_retention.max_protected_records`, `max_protected_bytes` |
| Sealed custody | mode `sealed-v1`, class `routine`, overdue after 600 s | `group_retention.custody_mode`, `archive_class`; `archive.overdue_after_s` |
| Incident protection horizon | 3,600 s | `incident_protection_seconds` |
| Metadata journal | retain 600 s, cap 1 GiB, control reserve 8 MiB, consumer lag degraded at 2 s, gap alert 86,400 s | `metadata.journal.*` |
| Outcomes / tombstones | lookup 60 s, receipts kept 180 s / lookup 60 s | `metadata.outcomes.*`, `metadata.tombstones.*` |
| Archive packaging | segment closes at 1 s, 256 records (fixed by the runtime) or 64 MiB (default); indexed archive work | `archive.segment_max_age_s`; the rest follows from the runtime and group retention |
| PostgreSQL | 17, `capacity-4c8g-v2`: `shared_buffers=2GB`, `max_wal_size=16GB`, `checkpoint_timeout=15min`, `wal_compression=lz4`; `fsync`, `synchronous_commit` and `full_page_writes` stay on | `catalog.postgresql.compose: true`, `catalog.postgresql.resource_profile` |

The archive segment age is 1 s, not the platform's 30 s default, because 1 s
is what the qualification runs. At the reference load segments close on the
256-record bound well before either age; the age matters at low rates, where
1 s means more, smaller archive objects.

**Protection envelope.** The one-hour horizon with this budget covers about
one new citation every three seconds (about 1,200 protected records at
steady state, against 2,048). A deployment that cites faster needs a larger
budget or a shorter horizon, and that is a different configuration. The byte
budget limits new admissions. Already protected custody history continues
to accrue and can push reservations above 128 MiB during repeated archive
faults. Health exposes the limit, total reservation, and its
post-admission growth in the detector component's `protection_budget`.
The profile has no independent physical byte ceiling for that growth.
Plan disk headroom around failure duration, existing claims and recovery.

**Not part of it.** Grouped HTTP layout, the scoped native reads experiment,
more than one writer lane, shared payload files, and any other linker switch
the harness offers.

## Known differences between qualification and a deployment

These are open, and are listed so nothing is assumed:

1. **Archive adapter.** Qualification archives to a local directory. Amazon
   S3 with AWS KMS has not been qualified at this load.
2. **Process topology.** The harness runs the platform and the gateway in
   one process inside a 4-CPU / 8-GiB cgroup with PostgreSQL and the load
   generator (the generator competes for the same CPU, which is
   conservative). A deployment runs them as separate containers and adds
   the front door (edge proxy) in front of the gateway, whose CPU is not in
   the qualified budget. A deployed-topology test is milestone 4.
3. **Instrumentation.** Qualification runs with delivery tracing, writer
   diagnostics and the SQL statement profile on. A deployment runs without
   them; they add cost, so this difference is conservative.
4. **Fresh runs.** The harness's fresh mode used 60 s retention before the
   reference profile existed. Under `SENTRY_Q01_REFERENCE_PROFILE` every mode
   runs the reference settings; the fresh, fault and overload packages must
   be prepared for that (a one-hour retention keeps everything a fresh run
   admits, so its dataset cap must be set for it).
