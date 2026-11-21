# Customer profile reference

A customer installation is described by one JSON document,
`drost.sentry.customer-profile.v1`, which you own and keep under your own
version control. `drostctl profile draft` writes one from discovery and
your choices; `drostctl profile validate` checks it; `drostctl install
plan` shows its effect. Unknown fields are refused. Relative paths are
resolved against the profile's directory. Every generated configuration
(Compose projects, gateway, platform, front door, restoration path) is
derived from this document and the release; editing generated files is
drift that `install status` reports and the next `prepare` overwrites.

Ownership: **you** own every value here; drostctl owns what it generates
from it. An adapter supplies presets that the profile may replace field by
field ([adapters](adapters.md)).

## Top level

| Field | Required | Meaning |
| --- | --- | --- |
| `format` | yes | `drost.sentry.customer-profile.v1` |
| `revision` | yes, ≥ 1 | Your revision of this customization; raise it with every change |
| `owner` | yes | The person or team that owns this customization |
| `installation` | yes | Lowercase name (letters, digits, dashes, at most 40): names the Compose projects, networks and labels |
| `state_dir` | yes | Directory for state, keys, credentials, evidence and generated files (owner-only; keep it on an encrypted volume) |
| `adapter` | yes | `id@version` from `drostctl profile adapters` |

## `release`

| Field | Meaning |
| --- | --- |
| `dir` | The release directory (verified before anything from it runs) |
| `trust_policy` | Your trust policy file, obtained separately from the download |

## `application`

From `drostctl discover`; identifies your application by stable Compose
identity, never a container address.

| Field | Meaning |
| --- | --- |
| `compose_project`, `service` | The project and the HTTP service Sentry fronts |
| `port` | The service's plaintext HTTP port inside its network (the adapter's port, if it names one) |
| `network` | The Compose network the gateway and restoration path join (they do not change it) |
| `compose_files`, `working_dir` | How you run the project; the reviewed application change edits only these files |
| `hostname` | The DNS name clients use; the certificate must cover it |
| `client_port` | The port in client URLs (443 for `https://hostname/`) |

## `front_door`

| Field | Meaning |
| --- | --- |
| `listen` | Host address and port clients connect to after cutover (for example `0.0.0.0:443`) |
| `staging_listen` | Host loopback address and port for verification before cutover |
| `control_listen` | Host loopback address and port of the front door's control API (status, activations, audit) |
| `subnet` | Private IPv4 prefix (/16 to /28) of the Sentry-owned edge network; no other Docker network may use it |
| `trust_revision` | Revision of the gateway's trust rule for the front door's PROXY v2 headers; raise it when the front door's address changes |
| `operator_keys` | One or more operator restoration public key files (`drostctl emergency keygen`); at least one is required |
| `client_networks` | Optional existing networks whose members reach the front door directly (qualification clients) |

## `tls`

| Field | Meaning |
| --- | --- |
| `source` | `files` (your certificate) or `local_ca` (a labeled test CA drostctl creates; evaluation only) |
| `cert_file`, `key_file`, `ca_file` | With `files`: certificate (covering `hostname`), key (mode 600) and the CA that issued it |
| `client_auth` | What your application requires of clients today: `none`, `request` or `require`. Both the gateway and the restoration path enforce it |
| `client_ca_file` | With `request` or `require` and `files`: the CA client certificates must chain to |
| `probe_client_cert_file`, `probe_client_key_file` | With `require` and `files`: a client certificate that CA accepts; Sentry's independent verification probes present it. `local_ca` issues one |
| `min_version` | `1.2` or `1.3` |
| `http2` | Offer HTTP/2 to clients |

## `platform`

| Field | Meaning |
| --- | --- |
| `listen` | Host loopback address and port of the platform API (admin and agents). It stays on loopback in the preview; remote agents use a tunnel you operate |

## `gateway`

| Field | Meaning |
| --- | --- |
| `producer` | The gateway's producer name (lowercase name) |
| `capture_failure_policy` | `availability_preferred` or `evidence_required`, chosen explicitly. Neither opens the restoration path |
| `limits` | Optional gateway limits (defaults are the release's) |

## `catalog`

Omit for bbolt. For PostgreSQL:

| Field | Meaning |
| --- | --- |
| `backend` | `postgresql` |
| `postgresql.compose` | `true`: PostgreSQL 17.11 run by the installation from the pinned image (owned; its volume is installation data). `false`: your PostgreSQL 17, adopted by reference |
| `postgresql.schema`, `postgresql.runtime_role` | Sentry's schema and runtime role |
| `postgresql.runtime_dsn_file`, `postgresql.owner_dsn_file` | Adopted PostgreSQL only: owner-only files with the runtime and owner connection strings (`sslmode=verify-full` unless local) |
| `postgresql.allow_insecure_local` | Adopted PostgreSQL only: allow an unverified Unix socket or loopback connection |
| `postgresql.resource_profile` | Compose-managed PostgreSQL only: run the server with one of the declared resource profiles Sentry is qualified on (`capacity-4c8g-v1`, `capacity-4c8g-v2`; `internal/pgprofile`). Omitted, the image's own settings apply. Durability settings are never changed by a profile. An adopted database is sized by its operator; the field is refused there |
| `postgresql.backup_source_scan` | Optional managed Compose PostgreSQL policy `materialized-flat-v1`. Omitted, backup uses ordinary keyset reads. Enable the policy through a reviewed plan and a release that advertises it. Budget PostgreSQL temporary storage before using it. |

The optional backup policy reads large flat namespaces from the same PostgreSQL
snapshot as the rest of the backup. Smaller namespaces, groups and their
registry retain ordinary paged reads. PostgreSQL chooses the access plan
without changes to planner flags. The normal installer provisions and verifies
an effective temporary-file ceiling of 3 GiB or less on the dedicated runtime
role in its database. It keeps a tighter effective ceiling and grants the
runtime no authority to change it. This database-local role default persists
across service restarts. An operator who changes it must reevaluate the backup
policy. Existing PostgreSQL resource profile parameters are unchanged.

Allow up to 9 GiB of additional temporary space on PostgreSQL's actual temp
backing for one materialized sort using its leader and at most two workers.
This is separate from the portable backup destination, PostgreSQL catalog and
WAL space, and the space used by any unrelated transactions or concurrent
backups. The default managed PostgreSQL tablespace uses the PGDATA filesystem.
Verify the actual database tablespace, temporary tablespaces, physical
headroom and applicable quota before counting that reserve. The scan also caps
the per-sort `work_mem` setting at 64 MiB while preserving a lower setting.
Large individual values and executor overhead can require additional memory.
The per-scan settings are restored before the next catalog operation. An
enabled large scan refuses a missing or over-limit scratch setting. If the
effective limit is hit or the read fails, backup fails without publishing a
manifest.

## `dependencies`

| Field | Meaning |
| --- | --- |
| `acquisition` | `upstream` (default): a missing pinned component is pulled by digest from its origin. `offline`: no registry is contacted |
| `cache_dir` | With `offline`: a cache made with `drostctl deps fetch` on a connected host; each archive is verified before it is loaded |

See [dependencies](dependencies.md#runtime-components-of-customer-installations-e04-cp-03).

## `resources`

Optional.

| Field | Meaning |
| --- | --- |
| `cgroup_parent` | A systemd slice you created, for example `drost-sentry.slice`. Every Sentry container of the installation, in both Compose projects, is started in it (Compose `cgroup_parent`), so they share its limits. Set the limits in the slice yourself: `CPUQuota`, `MemoryMax`, and `MemorySwapMax=0` for no swap. drostctl does not create, change or remove the slice, and the reviewed plan names it. Your application's containers are not placed in it. A path, another unit type or a malformed name is refused. Name an existing slice: with Docker's systemd cgroup driver, a name that does not exist is created by systemd without limits. |

## `target`

| Field | Meaning |
| --- | --- |
| `id` | The target name (lowercase); evidence, grants and controls are scoped to it |
| `routes`, `protected_routes`, `protected_methods`, `safe_value_headers`, `limits`, `samples` | Optional replacements for the adapter's presets, each replacing the preset field entirely: route definitions, routes no control may affect (health, for example), methods no control may affect, header names whose values are kept as readable features, impact and rate limits, and labeled benign samples |

## `clients`

Principals `prepare` creates and reconciles, each with a standing grant on
the target. The draft adds `install-verifier` (used by `install verify`)
and `agent`.

| Field | Meaning |
| --- | --- |
| `name` | Lowercase name; its token is written to `STATE_DIR/secrets/clients/NAME.token` |
| `role` | `reader`, `defender` or `custodian` |
| `grant.capabilities` | For example `evidence.raw_read`, `assessment.submit`, `action.preview`, `action.gateway.request_deny`; custodians: `retention.administer`, `evidence.hold` |
| `grant.modes` | `simulate`, `enforce` |
| `grant.constraints` | Duration, concurrency, hourly rate, impact fraction, benign-label matches, behavior on an insufficient baseline, minimum evidence durability, evidence age and predicate size |

Agents can also be onboarded without editing the profile:
`drostctl agent create` ([agents and MCP](agents-and-mcp.md)).

## Optional E03 sections

`archive` (a local, same-host archive; the S3 adapter is unqualified) and
`body_inspection` keep their E03 meaning ([custody operations](custody-operations.md)).

## What survives upgrades

An upgrade or rollback changes only `release.dir` (and your `revision`).
Everything else in the profile, the state directory (evidence, catalog,
keys, credentials, front door state and audit, checkpoints), principals,
grants, active controls, retention policies and holds carry over. drostctl
regenerates configuration from the profile for the new release; it adds a
platform configuration field only when that release's platform reads it,
so rollbacks start. Adapter presets come from the adapter version the
profile names; a release that lacks it is refused at validation, and a
changed adapter is changed input in the plan (a new adapter version is an
explicit profile change). Your application's files change only through a reviewed
application change, and are restored byte for byte on revert.

## Unsupported combinations

`profile validate`, `profile draft` and `install plan` refuse, before any
change, with the field and the reason: an application that terminates TLS
itself, several candidate services or networks without a choice, a
certificate that does not cover the hostname, a non-loopback staging,
control or platform address, an edge subnet another network uses, no
operator restoration key, `client_auth require` without a probe client
certificate (or on a release whose platform cannot present one), a
capture-failure policy not chosen, an adapter not in the release, and any
host or project diagnostic of severity `unsupported` or `error`. There is
no silent fallback to a weaker topology.

## Explicit grouped sensor retention (E08, unqualified capacity)

The optional `group_retention` section applies to newly admitted sensor evidence. Existing evidence and HTTP retain their established retention rules. Its presence is bound into the reviewed plan and generated platform configuration; a customer release must advertise `group_retention_v1` or planning refuses it. Omission does not disable a configuration already persisted by the platform.

For a retained installation whose journal has never had a finite policy, enable
the reviewed `metadata.journal` horizon first, start the platform so that policy
is persisted, and then plan/apply `group_retention` as a second change. Setting
both sections for the first time in one upgrade is insufficient: grouped
storage is opened before the new metadata worker starts. The platform refuses
this order with `configure legacy journal retention before enabling grouped
mode on retained history`. This protects existing history from an implicit
retention decision. Choose the history horizons and admission cap explicitly;
the grouping section does not choose them for the customer. Fresh empty
installations do not need this preparatory restart. See the
[staged upgrade procedure](custody-operations.md#enabling-groups-on-retained-state).

```json
{
  "group_retention": {
    "bucket_seconds": 10,
    "raw_seconds": 60,
    "derived_seconds": 120,
    "journal_seconds": 600,
    "history_seconds": 600,
    "slots": 256,
    "max_records": 10000,
    "max_sources": 32,
    "max_protected_records": 100,
    "max_protected_bytes": 16777216
  }
}
```

These values illustrate the format; they are not a qualified production sizing preset. All periods and budgets must be finite. Derived retention must cover raw retention. The slot check is a minimum bound; actual target/kind count, membership limits, archive lag and protected-consumer lag also consume capacity. Admission refuses rather than overwrite live groups when capacity is exhausted. `archive_max_records` is optional (default 256, maximum 4096) and controls segment packaging, not capture completeness. Grouped profiles with an archive select indexed archive work.

The plan reports `group_retention_clock: sealed_after_durable_publication`. Windows start after immutable membership has durably published and sealing has been finalized; source occurrence and observation timestamps remain available separately. Late first arrivals join a current group; retries cannot refresh their original retention. Raw bytes, derived/ID lookup data, journal replay and group-summary history have separate windows. Exact holds and citations may retain their own protected copies. After an opaque ID leaves retained history, Sentry cannot claim that it once existed or when it expired.

Deletion still requires a custodian to review and apply a target retention policy through the scope/plan/policy API described in [custody operations](custody-operations.md). Disabled policies stop new retirement; already-dispatched physical work can finish. Existing installations are never silently assigned a destructive policy. Back up catalog, keys and archive versions before changing the contract; older writers cannot open the newer catalog schema. The [E08 contract](epics/e08-group-retirement.md) and [implementation ledger](epics/e08-implementation-ledger.md) state the remaining qualification limits.

## Incident protection horizon

`incident_protection_seconds` (top level, optional, 60 s to 3650 days,
requires `group_retention`) is how long each incident claim on cited
evidence lasts (`docs/incident-protection-lifecycle.md`). Omitted, claims are
kept until released otherwise. It must fit the protection budget in
`group_retention`: protected records at least new protected records per
second times the horizon. The release must advertise
`incident_protection_horizon` or planning refuses it. The value is bound
into the reviewed plan.

## Reference configuration

`reference_profile` (top level, optional) declares that the installation runs
a supported reference configuration. The only one is `capacity-4c8g-r1`
([supported configuration](supported-configuration.md)). Its settings are in
[`deploy/reference/capacity-4c8g-r1.json`](../deploy/reference/capacity-4c8g-r1.json):
copy them into the profile. The profile still states every value; with the
declaration, validation refuses any value that differs from the reference
(a value written at the platform default counts as that default), and the
plan reports `reference_profile`. Without the declaration the same fields are
the installation's own choice and nothing is compared.
