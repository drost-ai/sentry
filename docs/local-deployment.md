# Local deployment (native and Linux Compose)

`drostctl local` manages a local foundation from a profile. It is a local
developer/evaluation profile: loopback listeners, local-only evidence, no
cloud, Kubernetes, DNS, certificate, firewall or systemd changes.

## Native quickstart

```sh
make build
drostctl() { ./bin/drostctl "$@"; }
drostctl local validate -profile deploy/native/profile.json
drostctl local plan     -profile deploy/native/profile.json -out /tmp/sentry-plan.json   # review it
drostctl local apply    -profile deploy/native/profile.json -plan /tmp/sentry-plan.json
drostctl local start    -profile deploy/native/profile.json
drostctl local verify   -profile deploy/native/profile.json
drostctl local status   -profile deploy/native/profile.json
drostctl local stop     -profile deploy/native/profile.json
```

Measured on the development Mac (2026-10-24): `start` from a fresh apply
took 0.55 s (platform start, admin-API reconciliation of 5 principals, the
target configuration and 3 standing grants, fixture and gateway start); a
repeat `start` while running took 43 ms; `restart` 0.53 s. Manual inputs: none
beyond the commands above (no secrets typed, no source edits).

`scripts/demo-native.sh` runs the same build/validate/plan/apply/start/verify
sequence; with `--scenario` it then runs the independent deterministic
contract client (`clients/python/conformance/e01_scenario.py`, see
[qualification](qualification/e01-platform-foundation.md)).

## Compose quickstart (Linux containers)

```sh
make build   # drostctl itself runs on the host
./bin/drostctl local apply -profile deploy/compose/profile.json -auto-approve
./bin/drostctl local start -profile deploy/compose/profile.json
./bin/drostctl local verify -profile deploy/compose/profile.json
./bin/drostctl local stop  -profile deploy/compose/profile.json
```

Executed on 2026-10-24 with Docker 20.10.14 (linux/aarch64 VM on Docker
Desktop) and `docker compose` v2.5.0: `start` took 13.6 s including the image
build; `verify` passed; health showed producer and executor connected. `stop`
runs `docker compose down` for the `drost-sentry-dev` project only (its
containers and its own network); bind-mounted state is kept.

Compose layout:

- One image, `drost-sentry-dev:local`: a pinned `golang:1.27.3-bookworm`
  build stage (not shipped) and a `scratch` runtime containing only the three
  static Sentry binaries (single 23 MB layer, no OS packages).
- Services run as the invoking host user, with read-only root filesystems,
  all capabilities dropped and `no-new-privileges`.
- Each service mounts only its own configuration and secrets (read-only) and
  its own state: the gateway never sees the platform key or catalog; the
  fixture mounts nothing.
- Ports are published on `127.0.0.1` only (platform 28080, gateway 28443,
  fixture introspection 28082). Inside the project network the platform
  allows admin requests from the network gateway address, because host
  requests arrive through the port mapping.

## Commands

| Command | Effect |
| --- | --- |
| `validate` | Strict profile check (unknown fields, loopback binds, ports ≥ 1024 and distinct, state directory inside the profile directory, target configuration, grant specs). Nothing is created. |
| `plan [-out f]` | Reviewable plan: every directory, key, credential and config to create/keep/update, processes, server-side reconciliation, and what is never performed. Binds every executable input in the plan digest: native binary digests, or for Compose the manifest (services, privileges, mounts, ports), the Dockerfile and a digest of the build context (the `.dockerignore` allowlist and every allowed file's path, mode and content). Inputs the plan cannot bind are refused at plan and again at start rather than left unbound: a manifest without a declared `build.context`/`build.dockerfile`; a context without an allowlist `.dockerignore`; a Dockerfile-specific `<Dockerfile>.dockerignore` (BuildKit prefers it to the context's file, the legacy builder ignores it); and manifest keys that read other inputs (`dockerfile_inline`, `additional_contexts`, `include`, `extends`, `env_file`, `secrets`, `configs`, `ssh`). The manifest check is a line scanner for the shipped manifest's shape, not a Compose interpreter; the manifest's bytes are bound whole. `start` runs Compose without inherited `SENTRY_*` and `COMPOSE_*` variables, so the applied `compose.env` alone supplies interpolation. |
| `apply -plan f` / `-auto-approve` | Recomputes the plan and refuses if its digest differs from the reviewed one (drift). Generated configs are checked by the real binaries' `check-config` first. Creates missing directories (0700), keys and credentials (0600, never overwritten) and configs; records everything in `owned.json`. |
| `start` | Refuses to start anything if a binary or Compose input differs from the one recorded when the reviewed plan was applied (`artifact drift`; generate, review and apply a new plan). Then starts owned processes (or the Compose project), reconciles principals/tokens, target configuration and standing grants through the admin API, then starts fixture and gateway. Refuses to start if a profile port is held by a process drostctl does not own. |
| `stop` | Stops owned processes (verified by PID and command line before any signal), or `docker compose down` for this project. Evidence, keys, credentials and logs are kept. |
| `restart` | `stop` then `start`. |
| `status` | JSON: processes, profile drift, binary drift and Compose artifact drift (digest at apply vs now), platform health. |
| `verify` | Sends a uniquely marked synthetic request through the gateway and checks the upstream received it and the platform committed `local_durable` evidence, using only HTTP. |
| `recover -op …` | `stop-new-actions`, `resume-actions`, `revoke-controls`, `restore-policy-set -set-revision N` through the admin API. |

## State layout (`<profile dir>/.state`, ignored by Git)

```
secrets/platform/  platform.key, probe.key, admin.token.sha256   (platform only)
secrets/gateway/   spool.key, probe.key, producer.token, executor.token (gateway only)
secrets/clients/   admin.token, <client>.token, <client>.grant.json (operator and clients)
config/            platform.json, gateway.json
platform-state/    catalog.db, blobs/          (encrypted evidence)
gateway-state/     spool.db, open/, sealed/, policy-cache.sealed
logs/, run/        process logs (no secrets), pid records
owned.json         ownership manifest; plan.json  last applied plan
```

Deleting evidence is deliberately not a drostctl command. To discard a local
installation, stop it and remove its state directory yourself, for example
`rm -rf deploy/native/.state` after `drostctl local stop`.

## Credentials and roles

`apply` generates the admin token out of band; the platform only receives its
digest. `start` creates (or rotates, if a token file is missing or stale) the
producer, executor and client principals and writes each token to its own
owner-only file. The gateway receives only producer and executor tokens; the
defender and reader receive only their own. See
[identity-and-grants](identity-and-grants.md).

## Limits of this profile

- Local disk durability only; no remote archive (`local_only`).
- Plain HTTP on loopback (and on the private Compose network) unless TLS
  files are configured; no ACME.
- HTTP/1.1 only at the gateway; no HTTP/2/3, PROXY protocol or trusted
  proxies.
- No kernel, process, flow or audit sensors; no workload containment.
- Evidence delivery is one record at a time from the gateway spool to the
  platform, each step fsynced. Measured against the native profile on the
  development Mac (2026-10-24): an isolated request reached `local_durable`
  35–42 ms after it was observed; 100 back-to-back requests (sent in 0.83 s,
  forwarding not delayed) drained at about 20 records/s, median 2.5 s and
  max 4.3 s to `local_durable`. Detection and escalation lag by the same
  amount under bursts; batched delivery is not implemented.
- Not a production deployment or a release.
