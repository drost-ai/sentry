# Custody operations (E03)

This runbook is for operators of an installation with E03 custody: a
PostgreSQL catalog, an archive, payload keys, retention, holds,
preservation, and recovery.

Everything here goes through the public tools: `drostctl`,
`sentry-platform` and the API. It never deletes user evidence by itself.

The contract is [e03-custody-contract.md](e03-custody-contract.md). Storage
details are in [evidence-storage.md](evidence-storage.md), and migration
and restore in [recovery.md](recovery.md).

## Profiles

A local profile (`drost.sentry.local-profile.v1`) gains three optional
sections:

| Section | Native | Compose |
| --- | --- | --- |
| `catalog` | `postgresql` with `runtime_dsn_file` and `owner_dsn_file` (owner-only files you provide; separate roles), `schema`, `runtime_role`. A non-local server requires verified TLS (`sslmode=verify-full`) | `postgresql` with `compose: true`: a `postgres:17.11` service of the project, pinned by digest. Data and socket live in the project's named volumes (kept by stop). No port is published. Apply generates scram passwords; the platform connects as the runtime role over the socket; only the one-off `catalog-migrate` service holds the owner's credentials |
| `archive` | `adapter: local` (a versioned directory under the state directory, which is not off-host) or `s3` (`bucket`, `prefix`, `region`, and separate `writer`, `reader` and `deleter` credentials as owner-only `credentials_file` or `role_arn`). `keys` and `preservation_keys`: `local` (rings created by apply, never replaced) or `aws-kms` (`key_arn`, `region`; the preservation key must differ) | Same. A `test_only_endpoint` names the test-only S3/KMS protocol fixture and is marked TEST-ONLY in the plan |
| `clients` | Adds the `custodian` role, whose grants carry only `retention.administer` and `evidence.hold` | Same |

`deploy/compose/engineering-profile.json` is the engineering profile:
- Compose-managed PostgreSQL;
- a local archive with separate archive and preservation rings;
- a custodian client.

It runs as its own Compose project and image (`drost-sentry-<installation>`),
so it shares nothing with another installation.

### Plan, apply and start

```sh
drostctl local plan  -profile P -out plan.json  # review: catalog, archive, keys, credentials files, processes
drostctl local apply -profile P -plan plan.json
drostctl local start -profile P
drostctl local verify -profile P
```

- **The plan** shows the catalog backend and transport, the archive
  location, key providers and credential files. It shows references only,
  never secret values. The plan digest binds the generated configurations,
  the Compose manifest and the build inputs.
- **Apply** refuses, before changing anything:
  - missing or group-readable credential or DSN files;
  - shared role credentials;
  - an S3 archive without separate roles;
  - a preservation key equal to the archive key;
  - a changed profile.

  It creates the key rings, migrates a native PostgreSQL schema as its
  owner, and runs `sentry-platform preflight`. The preflight checks
  catalog reachability, the archive bucket (versioning Enabled, no
  lifecycle rule shorter than the archive's needs) and the key providers.
- **Start** refuses an edited generated configuration or manifest
  (drift). In Compose it brings PostgreSQL up, waits for it, migrates the
  schema (idempotent) and only then starts the platform.

### Customer-provided services

- **PostgreSQL**: a native profile references your database by two DSN
  files, one for the runtime role and one for the schema owner. Use
  `sslmode=verify-full` with your CA for a non-local server. The server
  must run with `fsync=on` and `full_page_writes=on` (start and
  `preflight` refuse it otherwise). Sentry's sessions never commit
  asynchronously: a `synchronous_commit=off` default for the role or the
  database is overridden on its connections. Keep the WAL on storage that
  honours flushes (on macOS, `wal_sync_method=fsync_writethrough`).
- **S3 bucket**: reference your bucket with `region`, `bucket`, `prefix`
  and three role credentials. Sentry never creates, reconfigures or
  deletes buckets, keys or roles.
- **KMS key**: reference it by `key_arn`.
- **Permissions**: the IAM policy per role is in
  [aws-environment-plan.md](aws-environment-plan.md).

Amazon S3 and KMS stay **unqualified** until
`scripts/qualify-aws-provider.sh` runs under an explicit authorization
(E03 SC-17).

## Archive outage

While the archive is unreachable:
- Live capture and local durability continue.
- Records stay `pending`, and `overdue` after `archive.overdue_after_s`.
  Overdue is not a loss.
- Health reports the archive `degraded`.
- Grants with `max_archive_pending_seconds` or
  `allow_archive_overdue: false` withdraw the controls they no longer
  support and emit `action.reassessment_requested`.

Nothing is deleted. When the archive returns, segments resume from their
recorded state and commit; the custody history shows `recovered`.

If a segment is reported `conflict`, a different object exists at its key:
- It is left untouched.
- Its records are archived again under a new segment.
- Investigate who wrote the object.

## Protected-copy conflict budget recovery

Grouped retention isolates a raw-protected member before deleting its shared archive object. Eight automatic object-key conflicts stop replacement attempts. The original committed segment/version and the hold remain intact; the group waits and reports `protected_archive_copy`. Investigate and stop the conflicting writer first. Never remove a hold or delete a foreign object to clear this condition.

A local operator can authorize another eight attempts using the stopped installation's configuration and keys:

```sh
sentry-platform archive-copy-inspect -config platform.json -evidence ev_ID > retry.json
# Review the catalog, recovery history, group, source segment/version,
# custody revision and attempt limit. Set a nonempty operational reason.
sentry-platform archive-copy-retry -config platform.json -request retry.json
```

Both commands require exclusive catalog ownership; stop the platform before inspection and restart it after authorization. They do not contact the archive or start workers. A successful retry reserves a new copy durably and audits the authorization in the same transaction. The normal worker must still prove the replacement and publish it against current source, protection and lease. Until then the original proof remains authoritative.

Repeat the same reviewed request if command output is lost. Its expected limit is the renewal generation: a repeat returns `already_applied` without granting another budget, including after the replacement commits. A changed source/history or a later renewal is refused as stale. Obtain a fresh inspection only after investigating another exhausted budget. Requests are bounded to 16 KiB, reject unknown fields and require a reason of at most 1,024 UTF-8 bytes; keep evidence text and credentials out of that reason.

The lifetime limit is 64 copy attempts per record, including explicitly authorized retries. At that limit the source stays retained and further renewal is refused; retain the state and obtain a reviewed recovery change. No command edits custody by hand, weakens protection, replaces foreign bytes or resets the attempt count. Catalog schema22 fences older writers that cannot preserve the renewed budget. This is local recovery support, not AWS/provider qualification.

## Key rotation and key loss

- **Local rings.** Add the next key with a new file `archive-<n+1>.key`;
  new segments use the newest key. Old keys must stay as long as segments
  wrapped by them exist.
- **KMS.** Rotate the key in KMS (same ARN). Never schedule a key's
  deletion while archived or preserved data needs it.
- **Unavailable key provider.** Reads of evicted records answer
  `key_unavailable`, and archiving pauses. Restoring access resumes both.
- **Preserved data** uses the separate preservation key: losing routine
  keys does not affect it.

## Retention, holds and preservation

Deletion is off until a custodian applies a policy:
1. `GET /v1/retention/scope?target=…` returns this installation's scope
   (installation, catalog ID, archive bucket and prefix). The policy must
   name it, so a policy never reaches another installation's data.
2. `POST /v1/retention/plans` (dry run, with that scope).
3. `PUT /v1/retention/policies/{target}` with the plan ID.

Then:
- **Holds** (`POST /v1/holds`) protect records. A hold placed after a
  deletion was dispatched says `too_late`; it never claims to protect
  bytes that are gone.
- **Changing or disabling a policy** (plan and apply a new revision)
  cancels deletions that were planned but not dispatched. Deletions
  already dispatched still finish: `status.dispatched` in
  `GET /v1/retention/policies/{target}` counts them.
- **Preservation** (`POST /v1/preservation/jobs`) copies an incident's or
  an action's evidence under the preservation key. Routine expiry then
  removes only the routine copies.
- **Locked or denied archive versions** keep their deletion `blocked` and
  visible in `GET /v1/retention/policies/{target}`.

## Backup, restore and migration

- **Backup**: `drostctl local backup -profile P -reason text`. Copy the
  backup directory off the host. Back up the bucket (versioned) and the
  key material separately.
- **Restore**: `sentry-platform restore -config NEW -backup DIR`, into new
  state only. Confirm with `drostctl local recover -op resume-actions`
  after review.
- **Migration** bbolt → PostgreSQL: `sentry-platform migrate-plan` and
  `migrate-apply`, with the source stopped and kept.

Details are in [recovery.md](recovery.md).

## Enabling groups on retained state

Existing records keep their original retention rules. Group admission does not
migrate their retention clock or authorize deletion. On an installation with
retained journal history and no finite journal policy, use two reviewed changes:

1. Keep `group_retention` absent. Set the chosen `metadata.journal` history and
   admission limits in the profile, review the plan, apply it and start the
   platform. Confirm health before continuing. These are real history choices;
   do not copy test retention periods into a customer deployment.
2. Add the explicit `group_retention` windows and protected budgets, make a new
   plan and apply/start it. Confirm old evidence/incident/action IDs and verify
   the live path. Retention deletion still needs the custodian's scoped policy.

Local profiles use `drostctl local plan`, `apply`, `start` and `stop`. Customer
Compose profiles use the existing `install plan`/`prepare` upgrade procedure
and its disclosed maintenance conditions; do not bypass it by editing generated
configuration. Every plan is bound to its complete profile. Keep the preceding
profile, plans, backups and state for recovery.

The first stage persists the legacy journal policy before grouped storage is
opened at the next start. Trying both settings for the first time together on
retained history is refused; repeat with the staged sequence instead of changing
catalog rows. No data or keys need to be removed.

Consumers must handle `410 cursor_expired` once their cursor falls outside the
chosen replay horizon and resynchronize through the public journal contract.
An old client that always begins replay at sequence zero does not prove a
capture defect when it receives that response. Point lookup of still-retained
evidence, incidents and actions remains available under its own authority and
history rules.

## Stop and recover

- `drostctl local stop` stops processes or containers. It keeps evidence,
  keys, credentials, the archive directory and the Compose named volumes
  (`docker compose down` without `-v`).
- `drostctl local recover -op stop-new-actions|resume-actions|revoke-controls|restore-policy-set`
  works as in E01/E02.

No `drostctl` command deletes evidence, volumes or key material. Removing
an installation's state is a deliberate operator action outside these
tools.
