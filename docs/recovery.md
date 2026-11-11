# Migration, backup and restore (E03)

This is the operator method for moving an installation's catalog to
PostgreSQL and for recovering it from a backup. The contract is in
[e03-custody-contract.md section 11](e03-custody-contract.md#11-migration-backup-and-restore).
The tests are `internal/platform/recovery_test.go`, and the real-binary
qualification is `scripts/qualify-e03-migration.sh`.

Every operation fills **new** state and never modifies or erases its
source:
- the old bbolt catalog file;
- its blob files;
- snapshots and freed database pages.

Deleting rows is not erasure of older bytes in pages, the write-ahead log,
snapshots or backups.

## bbolt → PostgreSQL copy migration

1. **Stop the source platform.** The plan opens the bbolt catalog
   read-only and refuses one that is in use.
2. **Prepare the destination.**
   - Write a platform configuration with a **separate state directory**
     and `catalog.backend: postgresql`.
   - Migrate its schema as the schema owner:
     `sentry-platform migrate-catalog -config dst.json -owner-dsn-file … -runtime-role …`.
   - The destination must use the source's platform key file (the same
     key ID).
3. **Plan.** Run
   `sentry-platform migrate-plan -config src.json -to dst.json -out plan.json`.
   The plan binds:
   - both configuration digests;
   - the source inventory: catalog file digest, schema version, a digest
     over every entry and counter, entries per bucket, and the blob file
     inventory.

   It validates the source read-only and is `refused`, naming each problem
   and its repair option, for:
   - observations without time index entries, or the reverse;
   - observations without records, or records naming missing blob rows;
   - gaps in the retained journal, or checkpoints past its head;
   - transaction manifests naming missing segment records;
   - action index entries without active controls, or the reverse;
   - idempotency keys owned by missing actions;
   - missing policy revisions;
   - custody rows naming missing segment versions.

   It is also refused when the destination is not empty, the scope or key
   differs, or the schema version is unknown.
4. **Apply.** Run `sentry-platform migrate-apply -plan plan.json`.
   1. It refuses source drift: a changed configuration or catalog, or a
      different blob inventory.
   2. It copies every entry and counter into the empty destination and the
      blob files into the destination's own blob directory.
   3. It opens the destination: an E01/E02 schema-1 catalog is converted
      there, never in the source.
   4. It validates the indexes again and authenticates every record's
      bytes.

   Any problem empties the destination again, and the report says why.
5. **Switch.** Serve the destination configuration. The source state is
   kept for rollback: stop the destination and start the source again
   (nothing written after the switch is in the source).

## Backup

`drostctl local backup -profile P -reason text` asks the running platform
for an online backup (`POST /v1/admin/backups`, audited). It contains:
- a consistent catalog snapshot (one read transaction, written as a
  portable bbolt file);
- the blob files the snapshot references, held under reader leases so
  retention and eviction cannot remove them during the copy. From before
  the snapshot transaction begins until the leases are held, no blob file
  is removed at all: a record expired or evicted after the snapshot began
  keeps its file until the backup has it (the removal finishes later);
- `manifest.json` (`drost.sentry.backup-manifest.v1`), written last.

Before writing the manifest, the backup verifies every local payload the
snapshot requires against the copies: each blob row the snapshot has in
state `committed` (not evicted or expired) must have its sealed bytes, as
a copied file or in the snapshot's catalog, authenticate under the
platform key with its recorded size and keyed digest. If any is missing
or fails, the backup fails (`503 unavailable`, audited as `failed`), the
error names the payloads, and the directory is removed. Only a directory
with a manifest is a recovery point.

The manifest records:
- the snapshot time and journal head;
- the inventory digests;
- the platform key ID;
- the records still pending archival at the snapshot;
- the committed archive segment versions the catalog references;
- the key provider references.

Backups are written under the platform state directory's `backups/`. Copy
them off the host.

The backup does **not** contain archived objects or key material. Those
are separate responsibilities, named in the manifest:
- replicate or back up the versioned bucket;
- keep the platform key file, the archive and preservation key rings or
  KMS keys.

A database backup alone is not a raw-evidence backup.

## Restore

`sentry-platform restore -config new.json -backup DIR` restores into new,
empty state: a new state directory, a bbolt file or an empty migrated
PostgreSQL schema. The destination must also support the selected runtime:
`grouped-v1`, `grouped-v2`, `grouped-v3`, and `sealed-v1` require PostgreSQL.
Run `sentry-platform check-config -config new.json` before restoring. Portable
catalog snapshots do not enable an unsupported runtime/backend combination.

It refuses:

- a backup that does not match its manifest;
- a different installation or platform key;
- existing state (which it never touches).

After copying, it validates and authenticates the restored state, then
fences it in one transaction before anything serves it:

| Fence | Effect |
| --- | --- |
| Restore generation and incarnation | Recorded with the restore point (restore ID, backup ID, snapshot time, journal head). The restore ID is unique per restore and identifies the recovery history it begins: restoring one backup twice gives two histories with the same generation number and different restore IDs. `platform.restored` is appended for every target |
| Event cursors | Cursors issued after a restore name its restore ID (`c2_` form). Ones issued earlier in this history stay valid up to each later restore point. Past it they answer `410 cursor_expired` naming the restore point, never continuing into reused sequence numbers. A cursor of a history this platform does not continue (the other restore of the same backup, a discarded restore) answers `410 cursor_expired` whatever its position |
| Desired policy sets | Every target's set revision jumps by 2^20, so gateways install the restored set. Controls created after the snapshot drop off them. Sets carry `restore_incarnation`; an executor holding another history's set installs this one whatever the revision numbers ([gateway-policies.md](gateway-policies.md)) |
| Executors | Their instances, acknowledgments and status are cleared, so they register again. Only acknowledgments that name the restored history (executor-ack v2 with `restore_incarnation`, sent by E03 gateways) are accepted; others are `stale_revision`, and pre-E03 gateways must be upgraded ([gateway-policies.md](gateway-policies.md)). Every stored verification's scope changes, so it is retired to `superseded_verification` and redone |
| Emergency restorations | Active or awaiting closure: ended with their retirement. Their activations are never returned again and they cannot be reissued |
| New actions | A target with active controls starts in `recovery_required` (new actions stopped) until an operator confirms with `drostctl local recover -op resume-actions` |

Expired grants and controls expire at the first sweep.

**Recovery point.** Everything committed after the snapshot is lost and
reported as lost (evidence, actions, events). Restoring a backup does not
mean zero loss since that point. Measured on the development Mac (one
platform, small catalogs; see the qualification report):
- restore of 144 catalog entries and 9 blob files in about 70 ms;
- a real E02 installation migrated and restored (`scripts/qualify-e03-migration.sh` reports).

**Rollback.** Restore and migration never change their source:
- to roll back a restore, stop it and serve the previous state;
- to roll back a migration, serve the bbolt source again.

Do not run two platforms over the same evidence at once.
