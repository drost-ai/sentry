# Recovery under load in the deployed topology (milestone 4): design

Status, 2026-11-17: **installation rehearsal and resource verifier complete; load and recovery qualification pending.** G-11 accepted the capacity of
`capacity-4c8g-r1` as qualified by the harness, which runs the platform and
the gateway in one process with PostgreSQL and the load generator in one
4 CPU / 8 GiB cgroup. A deployment runs them as separate containers behind
the front door. The G-11 acceptance
(`qualification/capacity-4c8g-r1/independent-review-20261116/README.md`)
excludes that topology, a platform-process crash and a host crash. This
note turns the open difference 2 of `supported-configuration.md` into a
qualification run (planning item #778).

## What is proved

On one host, a customer installation of `capacity-4c8g-r1` runs under the
reference load. It is installed by `drostctl install` from a reviewed plan,
with the `deploy/reference` settings and the Compose-managed PostgreSQL
`capacity-4c8g-v2`. During the run, containers are killed with SIGKILL and
Compose's restart policy (`unless-stopped`) brings them back. The run
proves:

- every offered sensor record and every HTTP exchange that received a final
  response is committed exactly once;
- every delivery settles, and no producer history breaks;
- commits resume within a declared bound after each kill;
- receipt and escalation latency, judged from scheduled times as in the
  catalog crash, return to the reference SLOs (receipt p95 at most 500 ms;
  every escalation within 2 s) over a steady tail;
- protection and retention keep working: no refusal, and the retirement
  reserve holds over the window.

Faults, one per run, each run a fresh installation:

1. `platform-kill-v1`: SIGKILL the platform container.
2. `catalog-kill-v1`: SIGKILL the PostgreSQL container. This is the
   deployed counterpart of `catalog-crash-v1`.
3. `gateway-kill-v1`: SIGKILL the gateway container. Exchanges in flight
   at the kill may fail; each must be recorded as answered and captured,
   or as a declared capture gap, never silently lost.

## Workload

The runs carry the full qualified reference load (owner decision,
2026-11-16): 100 HTTP exchanges/s of 4 KiB each way through the front door
and gateway, and 765 sensor records/s. The customer Compose product has no
node sensors yet; that is a later epic. The sensor records are delivered
straight to the installation's platform API by external producers enrolled
there, as a future Kubernetes sensor would deliver them. This proves
recovery at the capacity G-11 accepted rather than at a lighter
HTTP-only load. The enrollment steps a Compose installation needs for this
are documented with the runs.

## Topology and budget

| Part | Where | Budget |
| --- | --- | --- |
| Front door, gateway, platform, PostgreSQL | Containers of the customer installation, under one systemd slice with `CPUQuota=400%`, `MemoryMax=8G` and `MemorySwapMax=0`, through each service's Compose `cgroup_parent` | The qualified 4 CPU / 8 GiB |
| Upstream application (fixture) | Container outside the slice | Outside, as a customer's own application is |
| Load generator (`TestQ01Generator` from the qualification binary) | Container outside the slice, pinned to other CPUs | Outside, as real producers are |
| Observer and assessor | Host process outside the slice; reads only through the platform's public API and its own ledgers | Outside |

Placing the generator outside the budget removes the shared-CPU limitation
disclosed for the harness's crash runs.

## Evidence and its assessor

- **The generator's offer ledger** is unchanged from qualification: due
  and actual times, request IDs, sensor sequences.
- **An observer** reads the platform's journal through the API
  (`GET /v1/events` with its cursor) as a reader principal. It records each committed record's sequence and
  observed time, and the time of the first commit after each kill. It
  reconnects through the outage and keeps reading.
- **A new assessor**, `tests/e05/e12_deployed_assess.py`, recomputes from
  the ledger and the observer's export, applying the crash assessor's
  rules: scheduled-time accounting, outage-only lateness and
  steady-tail SLOs. It adds the kind of kill and the restart counts and
  times that Docker reports.

## The driver

The qualification harness starts its platform in-process. A deployed run
instead needs a driver that works against an existing installation. It is
a new mode of `internal/q01bench`, so that it reuses the generator, its
ledgers and their assessor rules.

- **Sensor producers.** The driver provisions them exactly as the harness
  does, through the public admin API, with the installation's admin
  credential from its state directory:
  - `POST /v1/admin/sensor-sources` for each source;
  - `POST /v1/admin/principals` with the sensor role for each producer;
  - then each producer's `POST /v1/sensor-producer/epochs`.

  No product change is needed.
- **HTTP.** The generator gains two optional settings, a CA file and a
  server name, so it can reach the installation through the front door
  with TLS from the installation's CA. Today it speaks plain HTTP to an
  in-process gateway.
- **Upstream application.** A test application built from
  `internal/fixture` answers `POST /api/exchange` with a body of the size
  it received, as the harness's upstream does. It runs as the customer's
  Compose project. It is not part of the release.
- **Observer.** It follows `GET /v1/events` and writes the acknowledgment
  population and commit times in the harness's formats.
- **Faults.** It sends `kill -9` from the host to the named container's
  main process at the scheduled time. `docker kill` is treated as a manual
  stop and does not restart the container; see
  `qualification/m4-deployed/canary-20261116/`. The driver never stops,
  starts or restarts a container through Docker during a run. It records
  Docker's events (only `die` and `start` for the killed container), the
  restart count, and every process's cgroup after each restart.
- **Budget.** The installation's services get a per-service
  `cgroup_parent`, set by the customer profile and shown in the reviewed
  plan. Docker's global default is not changed. The slice gives no swap;
  see the canary.

## Resource verification

The scripted installation writes `resources.post-install.json` alongside its
reviewed plan. On the Docker host, run the same verifier again after each
automatic restart once the five roles are running. Pass the original run ID,
a unique event name for that recovery sample, and the live fixture-driver and
observer process IDs for their exclusion checks.

```sh
python3 -I tests/deployed/verify_resources.py "$work/install/plan.json" \
  "$release/release-manifest.json" --run-id "$run_id" --event post-restart \
  --generator-pid "$generator_pid" --observer-pid "$observer_pid"
```

Retain the JSON and exit status with the run record. The report records the
reviewed plan and release digests, verifier hash, daemon and boot IDs, container
and process identities, and the slice and ancestor limits. Check the report
for each restart before accepting recovery. The post-install check requires
one live application fixture. A check can fail while a process is changing,
so retain failed samples and take a new sample once the topology is stable.

## Slices

1. **Images.** Build the release images on linux/amd64 (aurora), with
   `-trimpath`, from the accepted candidate. Record their digests, ship
   them to the dedicated host and load them there.
2. **Installation.** A scripted `drostctl install` of the reference
   profile on the dedicated host under the slice, with the fixture as the
   upstream application. Check that the rendered configuration is the
   reference one.
3. **Generator and observer.** Package them outside the budget. Do a
   steady run with no fault first: the deployed topology must meet the
   reference SLOs before any fault is judged.
4. **Faults.** `platform-kill-v1`, `catalog-kill-v1`, `gateway-kill-v1`.
5. **Assessor and records.** The assessor and the per-run records, then an
   independent review, as for G-11.

## Not in scope here

Host crash or power loss (needs a VM or a second host), storage loss,
S3/KMS (planning item #565), and other hardware tiers.
