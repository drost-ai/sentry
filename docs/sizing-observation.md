# Observation-only sizing (release gate G-10): design

**G-10 qualification is open.** The gateway and
sensor have independently testable observation modes and the platform
can collect and report their aggregate data. New customer Compose plans
start observing through the normal installer. The installer implements
an explicit transition into capture. It requires a signed calibration
for the exact release and a matching installation report. Fresh-customer calibration remains open for this release.
See [gateway observation](#gateway-observation-mode) and
[sensor count-only observation](#sensor-count-only-observation), then use
the [platform sizing commands](#platform-sizing-collector-and-report).
The [storage inventory](#storage-inventory) is a separate sizing input.

## Purpose

Before an installation captures evidence and grants agents authority,
Sentry observes the customer's real workload without retaining it, and
states which supported configuration (today only `capacity-4c8g-r1`,
[supported configuration](supported-configuration.md)) can carry it, or
that none can. Production activation requires that statement. Sizing
supplements and never replaces the product's own fresh, aged, fault and
recovery qualification.

## The sizing state

An installation starts in `observing`. Its gateway forwards traffic exactly
as in production (same listeners, TLS, routes, capture-failure posture
`availability_preferred`), but captures nothing: no request or response
body, header, URL, query, cookie, token, client address or per-request
record is written anywhere. Sensors run with their outboxes disabled and
report only counts. The platform accepts only aggregate reports and keeps
no evidence catalog content.

The state is explicit in the profile (`activation: observing`), the reviewed
plan and every health answer, and is never presented as evidence
protection. Leaving it is an operator command (`drostctl activate`) that
reads a sizing report, re-plans with the chosen configuration and refuses
unless the conditions below hold.

## What is measured

All quantities are aggregates over fixed dimensions with bounded
cardinality: target, the profile's route identifiers (never paths), method
class, protocol (HTTP/1.1, HTTP/2, upgraded), and sensor source and kind.

| Quantity | Form |
| --- | --- |
| HTTP exchanges per second | per-second counts kept as a rolling day of one-minute maxima and sums; daily peak second, peak minute, p99 second |
| Request and response body bytes | log-2 histograms (64 buckets) per dimension; totals |
| Concurrency | open exchanges and connections, per-second maxima |
| Streaming and large bodies | counts of exchanges over the capture bound and of streamed bodies |
| Sensor events and log bytes | per-second counts and byte sums per source and kind, as above |
| Population | targets, nodes, producers, sensor sources seen per day |
| Coverage | per-minute presence of every expected source; observer restarts, gaps, dropped samples |
| Observer cost | the gateway's and sensors' own CPU, memory and added latency (p50/p99 of forward time with and without the observer) |

The observer keeps these in bounded memory and persists one aggregate
record per minute per dimension tuple; the dimension tuples are capped
(for example 32 targets x 64 routes x 3 protocols) and an overflow is
counted, never expanded.

## Nothing else is persisted: the no-content rule and its tests

Every Sentry-controlled place that can hold bytes is covered: gateway spool,
sensor outboxes, platform catalog and journal, archive, logs at every level,
crash diagnostics (panics, goroutine dumps), support bundles, metrics
endpoints and the sizing report itself.

Acceptance test (canary sweep): drive traffic whose bodies, headers, URL
paths, query values, cookies, bearer tokens and client identifiers each
carry distinct random canaries, and sensor events carrying canaries in
their payloads; force a crash of each component mid-run and take a support
bundle; then scan every byte under every state, log and bundle directory
(and the archive) for every canary, in raw, base64, URL- and
JSON-escaped forms. One hit fails. The test also proves the scan finds a
canary planted on purpose in each location (no blind spots).

`TestObservationStackNoContent` runs in the Linux test suite. It drives
shipped front door and observing gateway processes over the normal
PROXY v2 path with TLS HTTP/1.1 and HTTP/2, supplies synthetic audit
events to the shipped sensor, and reads their emitted files through
the shipped sizing collector and report. The four processes receive
SIGQUIT while an exchange is open. The test scans captured tracebacks,
the support bundle, front door metrics and audit output, private
observer files, and decoded sizing-store rows. It also checks that
staged prior catalog, archive, gateway spool and sensor outbox
directories stay byte-identical. Planted controls exercise the
encoding, archive and compression checks. Isolated tests also plant
markers inside longer padded and unpadded base64 fields and in
directory-only paths, including tar directories.

The support bundler runs through its shipped CLI with an isolated
Docker-log fixture that supplies the captured process logs. An observing
front door also exercises signed restoration and retirement. Restored
traffic uses the real TLS path and contributes only connection counts to
the signed audit, together with the restoration lifecycle. Active mode
continues to audit sampled client endpoints. The observing front door
uses `activation: observing` and its own observation state directory
in the installer flow. Actual Docker log acquisition, effective
OS core dump policy, and provider qualification require separate
verification before installation-wide acceptance.

## The report

A versioned report (`drost.sentry.sizing-report.v1`) states:

- the observation period, its complete representative days and its gaps;
- the measured envelope: sustained and peak HTTP exchange rate, body size
  distribution, sensor record rate, concurrency, population;
- the observer's own cost;
- the verdict per supported configuration: **fits** (every measured peak
  inside the qualified envelope with the stated headroom), **does not fit**
  (which quantity exceeds it, by how much), or **unsupported workload**
  (a property no configuration was qualified for, such as bodies above the
  capture bound at a rate never measured);
- the calibration used, with its version and the qualification runs it
  came from;
- the provisioning it implies: CPU, memory, PostgreSQL profile, disk for
  the catalog, WAL and archive over the chosen retention, archive
  throughput.

Calibration comes from the qualification runs of each supported
configuration (per-kind writer time per record, disk growth per record and
per hour of retention, archive bytes per record), never from extrapolating
beyond the qualified envelope. More CPU is never offered as the answer to a
single-writer ceiling. A workload above every qualified envelope is
reported as unsupported.

## Activation

`drostctl activate` refuses unless:

1. at least seven complete representative days were observed (elapsed time
   alone never counts: a day with an outage, a missing expected source or a
   declared atypical event is not complete; planned growth and known
   seasonal peaks are declared and applied to the envelope);
2. the report's verdict for the chosen configuration is *fits*;
3. the placement, available storage and measured device performance
   meet the accepted configuration;
4. the operator confirms the transition into full capture and agent
   authority, which the plan and the journal record.

After activation the same aggregates keep running and report drift: a
sustained excursion beyond the fitted envelope is a health finding.

## Customer Compose installation

Use the ordinary `drostctl install plan`, `prepare`, `verify`, and
`cutover` commands. The reviewed plan and status show `observing`.
The installed gateway, front door and restoration path forward traffic.
A network-isolated collector reads the gateway minute ring every five
minutes and writes its own private store. The installed Compose preview
has one gateway source. Legacy installs retain their existing capture
posture and state when prepared with a newer release. An observing plan
records any desired active capture failure policy separately. Observation
forwards without capture regardless of whether the intended active
policy requires evidence.

Use `drostctl install sizing-report -profile profile.json -sizing-review review.json -out report.json`
to read the user's stored sizing inputs. The observation window starts
at a UTC midnight identified in the installation plan and persists across
restarts. To renew an expired window, set the customer profile's
`observation_start` to a later UTC date, increment the profile revision,
and review and prepare the new plan. The collector switches to a distinct
private state directory and keeps the prior window's store. Resume an
interrupted renewal with the same reviewed profile and plan.

When a signed calibration is available for this release, generate the
activation report with the reviewed observing plan, workload evidence,
signed host decision, capture plan and placement receipt. In the
following Bash example, supply your installation's actual files and
replace `NAME` with its exact name. If your report uses a separate
storage inventory, include `-storage-inventory inventory.json` among the
shared arguments.

```bash
fit_args=(
  -profile profile.json -plan observing.json -sizing-review review.json
  -accepted-fit accepted-fit.json -workload-evidence workload-evidence.json
  -host-support host-support.json -capture-plan capture.json -recheck placement.json
)
drostctl install sizing-report "${fit_args[@]}" -out report.json
```

Review the report's verdict, release identity and storage requirements.
To confirm a report with verdict `fits` in the same shell, run
`drostctl install activate "${fit_args[@]}" -report report.json -confirm NAME`.
The command recomputes the report against the bound installation store.
A report older than 24 hours, a changed report or its inputs, or
incomplete representative coverage is refused. The latest stored minute and
the last complete reviewed day must also remain recent. Generating a new
report does not refresh old observations. A report produced without the
signed calibration can describe traffic, flag an exceeded limit and
illustrate reference provisioning. It cannot authorize capture. To
return a confirmed installation to observation, run
`drostctl install capture-rollback -profile profile.json -confirm NAME`.

On Linux each shipped observing process turns off and verifies kernel
dumpability before accepting traffic or collecting aggregates. This is
a per-process setting. Operator tracebacks stay available through
the container logs. [Linux dumpability documentation](https://man7.org/linux/man-pages/man2/PR_SET_DUMPABLE.2const.html)

## Slices

1. Gateway observe mode: forward without capture; aggregates in bounded
   memory; per-minute aggregate reports; the observer-cost measurement.
2. Sensor count-only mode.
3. Platform aggregate store and report generation, with the calibration
   tables from the `capacity-4c8g-r1` qualification.
4. The canary sweep, run in CI on every component.
5. `drostctl` states, `activate` and its refusals; plan and health.
6. Qualification: low impact (forward-latency budget), no content
   persisted, restart and resume of aggregates, an incomplete week and a
   low-traffic week, bursty and large-body workloads, an insufficient host,
   a configuration or retention change mid-observation, an unsupported
   load, and drift after activation.

## Gateway observation mode

For a synthetic gateway exercise, add these fields to a gateway configuration
with its normal installation, target, listener, TLS and upstream settings.

```json
{
  "activation": "observing",
  "capture_failure_policy": "availability_preferred",
  "observation": {
    "report_dir": "observation-minutes",
    "route_id": "application"
  }
}
```

The gateway opens the ordinary forwarding path and the local observer. Its
startup log and reports identify the `observing` mode. Producer, executor,
probe and spool credentials are unnecessary in this mode. HTTP/2 debug
logging and producer delivery tracing are incompatible with observation.
The original capture configuration remains the default when `activation`
is omitted.

The report directory is private and exclusive to one configured scope.
The configured route ID defaults to `upstream`. Reports carry the
installation, target, route and a digest of the gateway configuration.
The fixed bucket axes are `h1`, `h2`, `upgrade` and `read`, `write`, `other`.
`read` covers GET, HEAD and OPTIONS. `write` covers POST, PUT, PATCH and
DELETE. Other methods occupy one shared bucket.

The gateway writes `drost.sentry.gateway-observation-minute.v2` files
using a bounded ring of 1,440 UTC minute slots. `minute_start_unix` is
the minute's UTC boundary in Unix seconds. Request starts increment
the corresponding second. Completed exchanges increment their completion
minute's totals and semantic byte histograms. Bucket 0 represents
zero bytes. Bucket \(n\) for 1–62 covers \(2^{n-1}\) through \(2^n-1\)
bytes. Bucket 63 includes all larger sizes. The gateway reports peak
open exchanges and peak HTTP connections before hijack, incomplete
request measurements, failed responses, streaming indications, and
exchanges with more than 1 MiB in either semantic body. This size is a
reporting boundary. Upgraded connections contribute an exchange, and
their subsequent wire bytes require separate calibration. An open
exchange can carry bytes before it completes. Those bytes appear in
the completion minute, which can fall outside the observation window.

Startup and shutdown minutes have partial coverage. A clean same-minute
restart merges its partial aggregates and increments the session count.
Previously written files remain readable across a crash. In-memory
partial counts can be lost to an abrupt process exit. The writer records
clock regressions, missing minutes and dropped reports. An interval longer
than two seconds between recorder observations marks every touched minute
as partial. The recorder observes once per second even during quiet traffic.
`heartbeat_gap_ns` records the overlap of the gap with each emitted minute.
`prior_missing_minutes` counts whole skipped minutes. Traffic measured on
either side of a gap stays in the report. While the wall clock is behind
its last observed value, real traffic is counted in the last known bucket
and the report stays partial. Sizing must treat partial and skipped minutes
as indeterminate coverage. Version 1 files lack the heartbeat check. Their
counts can be merged into a partial version 2 minute after a restart.
Copy the completed minute reports to a later sizing collector before their
daily rollover.

This gateway slice is ready for synthetic verification. A representative
week, sensor counts, installation activation, supported calibration and
the full persistence-path privacy sweep remain part of the complete
onboarding work.

## Sensor count-only observation

To exercise the shipped sensor with synthetic sources, add the observing
mode to a sensor agent configuration with the existing target bindings,
Kubernetes access, and configured collectors.

```json
{
  "activation": "observing",
  "observation": {
    "report_dir": "/private/sentry-sensor-observation"
  }
}
```

The observer reads the normal Tetragon, CRI, audit and inventory inputs.
It uses the existing source and record-kind mappings in memory. The
platform URL, producer token, enrollment and spool key are unnecessary.
Omitting `activation` selects ordinary evidence delivery. The report
directory is private and bound to this configured installation and
node or cluster. A report directory inside the existing outbox is
rejected, including through a symlink. Observation leaves pending
evidence and its cursors available for ordinary delivery when restored.

The sensor writes `drost.sentry.sensor-observation-minute.v2` reports.
The 1,440 UTC minute slots rotate daily. For each of up to 32 configured
targets, a fixed set of source, plane and kind buckets records event
and log-byte totals plus 60 `events_by_second` and `log_bytes_by_second`
bins. Index zero is `minute_start_unix`, the UTC minute boundary in Unix
seconds. Add corresponding seconds across concurrent sources before
computing a combined peak. `time_basis` is `counted_at_utc`. Each batch
uses the local recorder clock when counted. Polling and delayed delivery
can batch activity, so these peaks describe observed ingestion. The
reader and writer use the same 1 MiB file bound. Log-byte totals count
CRI fragment content once, without the
runtime prefix or a second byte charge for joined `log_record` events.
Audit stage counts use the ordinary deduplication rules. Inventory watch
revisions contribute counts, and list snapshots maintain attribution.

Each source states `observed`, `missing` or `unavailable`. A source
can be quiet when its coverage is observed and its event count is zero.
`indeterminate` preserves any uncertainty within the minute, including
source failure, parser loss, or missing attribution. A successful file
read establishes reader coverage. Kernel collector health and losses
are checked when its metrics endpoint is configured. CRI checks the
readable logs of known, bound containers and marks incomplete coverage
when the 256-file observation bound is reached. CloudWatch audit counts
represent observed stages, with indeterminate coverage because the
provider does not attest complete delivery.

Sessions start local file readers at the live end, skipping retained
history and any old line already in progress. No cursor or raw event is
written to disk. Newly discovered container logs can miss writes before
discovery, and unattributed inputs are reported as a coverage gap. A
clean restart can merge partial aggregate counts for the same minute.
Minute-only version 1 files retain their exact totals and have unknown
per-second peaks. When they merge into a version 2 report, their totals
stay outside the second bins and `timing_unknown` marks the merged report.
Per-second peaks of those reports remain indeterminate after restart.
Downtime and an abrupt crash can leave unobserved data, including the
active in-memory minute. Neither partial nor indeterminate coverage is
evidence of a representative quiet sizing period.

## Platform sizing collector and report

Run collection on a trusted host with access to the private gateway and
sensor aggregate directories. Use a dedicated owner-only state directory
for the sizing store. Start collection while the observers are running
and repeat it before the 24-hour producer rings overwrite their slots.

```sh
sentry-platform sizing-collect -plan collection.json -state-dir sizing-state -interval 5m
sentry-platform sizing-report -plan collection.json -state-dir sizing-state -review sizing-review.json
```

Omit `-interval` to collect once. A directory that cannot supply a
minute before rollover leaves a coverage gap unless a private copy of
that minute is available for import. Neither command opens the evidence
catalog. The collector accepts bounded owner-only files whose names,
formats, installation, logical scope and configuration digests match
the plan. Keep filesystem permissions and the reviewed scope bindings
under operator control.

The `drost.sentry.sizing-collection-plan.v1` document names the
installation, `start_unix` at midnight UTC, `days` from 7 through 14,
and 1–32 `sources`, including at least one gateway. Give each input a
unique `id`, its local
`directory`, and the observer's `config_sha256` from `scope.json`. A
`gateway` binding names `target` and `route_id`. A `sensor` binding
names `cluster`, `node_uid` for a node agent, and its expected `sources`
as `target`, `plane`, and `source` rows. Include every deployed gateway
and every expected sensor scope. A gateway-only deployment can list
just its gateways. The report records `sensor_deployment: not_deployed`
for this plan and omits observed sensor totals. Representative sensor
rates are null. A listed sensor with no reports remains `expected` and its
minutes count as missing. Observed quiet sensor minutes count as covered
and supply observed zero totals. Use each logical binding once.
The plan identity binds the observation window and source scopes.
Input directories can move between collections while those scopes
stay the same.

The sizing store keys an accepted snapshot by input and UTC minute.
An exact replay is idempotent. A later producer session for the same
minute supplies a cumulative snapshot, so the collector replaces the
old value when its counters advance consistently. An older consistent
snapshot is stale. Conflicting values preserve the last coherent counts
and leave that minute unqualified. The store retains the plan's minutes
after producer rollover.

The `drost.sentry.sizing-review.v1` document lists the selected
`representative_days` as UTC dates, `growth_percent`, `unmeasured_peaks`,
and `retention` with `raw_seconds`, `derived_seconds`, `archive_seconds`,
and `incident_protection_seconds`. Use `null` for an unknown retention
input. Select days that represent the workload, including its peaks.
Set `unmeasured_peaks` explicitly to `false` to attest that no peak is
unmeasured. Omission or `null` leaves the attestation unknown. The report
emits a representative envelope only when at least seven selected days
have complete coverage and known timing and the attestation supports that
claim. An explicit `growth_percent` enables projected rate checks. Zero
declares no growth. Omission or `null` leaves observed rates descriptive. It reports quiet, missing, unavailable,
provider-uncertain, legacy, partial, and conflicting coverage separately.
The observed-window totals remain visible for incomplete windows.

The report sums corresponding UTC seconds across gateway streams and
across sensor streams. HTTP arrivals use the gateway's request-start
clock. Body histograms use completion minutes. Sensor rates and log-byte
sums use the sensor's counted-batch clock. Reported concurrency is an
upper bound from per-minute source maxima and remains available in
observed-window totals when coverage is incomplete. A minute with an open exchange
and no starts or completions is reported as in-flight activity. An idle
keep-alive connection can still count as quiet. The report flags minutes
where starts, completions, concurrency or exchange outcomes show unresolved
HTTP body coverage. The histograms describe bytes measured at completion.
They cannot establish byte rates or account for exchanges that stay open
past the window, and aggregate counts can hide boundary crossings.
The reference screen uses
the G-11 acceptance for `capacity-4c8g-r1` and compares growth-adjusted
observed second peaks against its reviewed sustained rates. It binds
the profile, candidate, review digest and retention assumptions. An
excess fails that conservative screen. Rate results within the reference
limits still need deployment and workload-cost review. A gateway-only
report screens HTTP rates and leaves full-stack fit unassessed. Disk, WAL and
archive sizing and observer cost stay unknown where the evidence lacks
coefficients. Unreviewed protocol, body and sensor workload classes are
reported explicitly. The installer evaluates a signed accepted fit
separately from this reference screen.

### Exact release and backup source evidence

The signed accepted fit names the exact manifest used by both measured arms
in `qualification_release_sha256`. This digest must also identify the
installed release and the reviewed capture plan. Identical capture image
manifests are required as well. An idempotent reissue that preserves the
entire manifest has the same digest. A changed manifest needs its own
accepted evidence before a calibration can authorize capture.

In addition to the legacy synthetic HTTP/1.1 fixed-body calibration, an
accepted fit may declare `tls_http2` and a `workload_envelope` covering
ordinary browsing and mixed HTTP traffic (`protocols` from `h1`/`h2`,
`methods` from `read`/`write`/`other`, `max_request_body_bucket` and
`max_response_body_bucket` below the 1 MiB large-body boundary,
`max_body_bytes_per_minute` plus optional request/response minute byte
caps, `allow_incomplete_or_failed`, `allow_chunked_or_streaming`,
`max_boundary_unresolved_delta`, and optional multi-hour
`max_archive_retention_seconds` paired with `archive_bytes_per_second`).
Both fit and holdout arms must witness at least the declared body-size
buckets and minute body-byte rate (`observed_peak_body_bytes_per_minute`,
`observed_max_request_body_bucket`, `observed_max_response_body_bucket`),
and multi-hour local archive horizons proportionally scale the required
`archive` physical reserve.

An absent `backup_source_scan` in a v1 fit denotes ordinary keyset backup.
The producer can also encode that posture as `ordinary-keyset`. A fit with
`materialized-flat-v1` must bind the same selected runtime configuration
on both arms. Record the following in each independently reviewed arm
receipt, preserving the exact post-arm backup and restore proof:

- The exact release, rendered active platform config digest and selected
  `catalog.postgresql.backup_source_scan`. Confirm the setup and the actual
  backup reader used the same posture on both the sealed arm and its
  custody-verified backup source.
- The effective `temp_file_limit` in bytes from a fresh ordinary runtime
  login in the owned PostgreSQL database, the absence of authority to set
  it, the actual default and temporary tablespaces and their storage
  backing, and the server and operation worker settings.
- The retained backup operation and restore verification, including the
  actual source reader for the relevant large namespace, temporary file
  allocation and device, portable backup destination allocation, and
  their separate high-water measurements. Preserve the timed capture
  catalog allocation independently of the backup copy.

Export the two distinct backup source evidence digests as
`fit.backup_source_evidence_sha256` and
`holdout.backup_source_evidence_sha256`. Refuse to export if either arm is
missing the signed posture, both arms did not exercise it, the effective
cap or backing differs, or the holdout exceeded its frozen scope.
The first materialized fit requires
`postgresql_backup_temp_file_limit_bytes: 3221225472` (3 GiB per process)
on the default PGDATA temp backing. Add a 9 GiB temporary reserve
for the leader and at most two workers to the catalog-side
`postgresql_data` role once. Keep the measured portable backup output in
the separate `backup` role and keep the per-device free-space floor.
The catalog allocation domain and storage estimate still describe the
timed catalog. The exported `required-bytes.json` and accepted role reserve
include the extra PGDATA space. An existing stricter role cap is preserved
by installer preparation. It cannot satisfy this fit, which saw a
different cap. Activation checks the effective role cap and backing on
the staged PostgreSQL before it starts the capture platform and rechecks
them before verifying the switch. Placement and activation also verify that
`base` and an existing `base/pgsql_tmp` share the PostgreSQL data mount and
project quota domain, and that any later creation inherits that domain.
Separate nested project limits cannot use the PGDATA reserve. On a
project-quota mount PGDATA and its scratch ancestry must expose the
project limit and its inheritance.

## Inactive capture placement review

The experimental gateway-only placement tools bind the current reviewed
observing plan to proposed capture manifests and physical target roles.
They require the exact local-archive PostgreSQL reference settings and
an operator-reviewed allocation for each role. The outputs are planning
evidence. Activation also requires the accepted fit and a current
report for the actual installation. Set `MINIMUM_DEVICE_FREE_BYTES` to
the per-device free-space floor from the reviewed calibration.

```sh
drostctl install capture-plan -profile profile.json -plan observing.json \
  -required-bytes roles.json -containerd-root /verified/containerd/root \
  -minimum-device-free "${MINIMUM_DEVICE_FREE_BYTES:?}" -out capture.json
drostctl install capture-preflight -profile profile.json -plan observing.json \
  -capture-plan capture.json -host-support host-support.json -out placement.json
```

Supply the independently reviewed containerd root and pre-provisioned
plain local Compose volumes. The command checks the qualified local
engine, effective systemd slice, pinned image identities, intended
writable paths, mount identities and available bytes per backing device.
The receipt binds the Docker daemon, storage driver and image store.
The containerd `overlayfs` backend requires Docker's snapshotter marker
and exact customer-qualified host support. Supply the effective root
of the containerd service used by that Docker daemon. Regenerate earlier
plans and receipts before using `-recheck placement.json` with v3. Starting with an absent `pg_wal` is permitted.
When it first appears as a directory on the reviewed PGDATA mount, the
new receipt binds its mount and inode. Later rechecks using that receipt
reject disappearance or replacement.

Preflight scans for live users of the reviewed PostgreSQL volumes before
its access tests and immediately before returning a receipt. A staged
PostgreSQL process must match the exact container ID in the installer-owned
checkpoint, the prior receipt, the reviewed image and service configuration,
and PID 1's effective PostgreSQL UID and GID in its own user namespace.
A disposable container
with a fixed probe entrypoint uses the daemon's default user namespace
configuration to check directory access as PostgreSQL and
as the post-switch Sentry UID and GID. The root filesystem is read-only.
The target mounts retain their intended writable mode for the permission
checks, and the probe makes no changes to target data.

The capture transition checkpoints the staged database container ID and
rechecks its placement before starting PostgreSQL. The capture plan
and preflight can be reviewed independently while the installation
continues observing.

## Conditional reference provisioning

The report includes `drost.sentry.reference-provisioning.v1` with the
accepted calibration manifest digest, measured reference inputs, a 25%
engineering allowance, and rounding to 4 GiB for PostgreSQL reserves and
1 MiB/s for modeled archive rates. Its figures describe the reference
planning scenario for `capacity-4c8g-r1`, with ordinary 4 KiB HTTP in
each direction at 100 exchanges/s, 765 base sensor records/s in the
reference mix, local archive, and one-hour raw, derived and protection
retention. The scenario uses fixed amounts. It supplies no coefficients
for other mixes, hardware tiers or retention periods.

To assess that scenario, add a `reference_provisioning` object to the
sizing review. Set `profile` to `capacity-4c8g-r1`, `archive_adapter` to
`local`, and `reference_mix_sha256` to the digest of the reviewer’s
evidence establishing that the workload matches the modeled mix.
The report also requires complete representative coverage, explicit zero
growth, and consistency with the reference generator's batch shapes.
Each 95- or 96-record base batch contains ten sockets. Its other kinds
are drawn from the generator's fixed per-mille cut points. Independent
sealed ledgers reconcile the 765 base records/s with separately offered
probes and heartbeats. An aggregate that contradicts the base shapes
withholds the illustration. Additional process execs cannot be identified
as probes from aggregate counters and also withhold a reserve.

Count time can cluster arrivals within seconds. The separate rate screen
continues to compare observed peaks with the accepted reference rates.
A consistent aggregate can show an illustrative fixed scenario.
It cannot establish capture identity, batch timing, compressibility or
eligibility for the modeled workload. Use `wal_unpinned_single_primary: true`
to attest the single-primary
WAL assumption. Uncertain or pinned WAL leaves its reserve unknown.

The fitted PostgreSQL data reserve is 52 GiB. The independent 36 GiB WAL
scenario models one extra 900-second interval of generated WAL. Generated
bytes, stopped crash occupancy, and unknown peak occupied bytes appear
as separate measurements. The archive scenario uses 5 MiB/s to model
retained allocation and 8 MiB/s to screen short allocation rates.
Sustainable archive service throughput remains unknown.

At `retention.archive_seconds: 86400`, use `archive_expiry: assumed` and
`archive_holds: assumed_within_horizon` for a conditional 421.875 GiB
example. For a role reserve, attest `archive_expiry: operator_reported_enforced`
and `archive_holds: operator_reported_within_horizon` and include the
`archive_policy_sha256` for that evidence. The calibration itself does
not establish expiry or bound held objects. Unknown, disabled, or
contradictory expiry and holds can leave archive space unknown.

Pass `-storage-inventory storage.json` to map the named reserve roles onto
the installation's measured devices. A shared device incurs each modeled
role once. A split device incurs its own roles. The snapshot's path and
filesystem assignments must agree in both directions and each role can
appear on only one device. The comparison uses an
incremental allocation of all listed reserves against the supplied free
space snapshot. Existing product usage, staging, backup, and other
unmodeled roles still require assessment. Archive examples based on
assumptions stay outside the mapped role reserves. The report provides a
planning scenario and leaves full-stack fit and activation unassessed.

## Storage inventory

On the Linux host of a prepared customer installation, run:

```sh
drostctl install storage -profile customer-profile.json \
  -containerd-root /path/to/the/running/containerd/root > storage.json
```

Supply the containerd root from the running daemon's configuration. The
inventory marks it unknown when the effective root is unavailable. It
reads Docker's data root, resolves PostgreSQL data and WAL through the
running container's mount map, and inventories the mounted gateway spool,
platform state, evidence blobs and their staging directory, archive and
preservation staging when enabled, local archive, and backup destination. Use `-backup-dir` for the
backup destination you provision separately. Create and mount intended
storage before measurement. An unavailable path yields an unknown entry.

The JSON reports each backing device once and lists its storage roles,
total bytes, and bytes available to the invoking user. A future sizing
report can pass its incremental requirements as a JSON object with
`-required-bytes`. Valid keys are `docker`, `containerd`,
`postgresql_data`, `postgresql_wal`, `spool`, `platform_state`,
`evidence_blobs`, `evidence_staging`, `archive_staging`,
`preservation_staging`, `archive`, and `backup`. Estimate each role's
increment separately. The platform state estimate excludes bytes assigned
to a named blob, staging, or backup role.

The inventory resolves the most specific running Compose mount for each
path and sums the required increments on shared devices. A separate
platform state or blob filesystem can fall short even when the Docker
or backup device has space. Evidence staging and final blob shards must
share a filesystem and the same container mount for atomic rename. The
report marks a device split or a separate Docker staging mount as
`unsupported_layout`, including a separate bind on the same device.
Mount storage before starting the containers. The inventory uses the
running Compose mount map and host path measurements. It preserves
unknowns for unavailable measurements and external providers. Qualification applies to the layout in the supported profile.
