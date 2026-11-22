package migrate

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"time"

	"github.com/drost-ai/sentry/internal/catalog"
	"github.com/drost-ai/sentry/internal/catalog/boltcat"
	"github.com/drost-ai/sentry/internal/contract"
	"github.com/drost-ai/sentry/internal/durable"
	"github.com/drost-ai/sentry/internal/store"
)

// Backup files.
const (
	FormatBackupManifest = contract.FormatBackupManifest
	snapshotFile         = "catalog.snapshot.db"
	manifestFile         = "manifest.json"
	blobsDir             = "blobs"
)

// BackupManifest describes one backup (contract.BackupManifest).
type BackupManifest = contract.BackupManifest

// SnapshotSource is what a backup needs from the running platform.
type SnapshotSource struct {
	Store *store.Store
	// Validate checks additional provenance inside the same snapshot.
	Validate func(*store.Tx) error
	// Archive lists, in the snapshot transaction, the pending records and
	// the committed segment versions (nil without an archive).
	Archive func(tx *store.Tx) (pending, segments []string, err error)
	// Keys names the key providers' references.
	Keys []string
}

// Backup writes a consistent snapshot of the running catalog (one read
// transaction) into dir/catalog.snapshot.db, copies the blob files it
// references (holding reader leases so retention or eviction cannot
// remove them meanwhile), verifies every local payload the snapshot
// requires against the copies and writes the manifest last. A backup with
// a missing or unverifiable payload fails and leaves nothing in dir: only
// a directory with a manifest is a recovery point.
func Backup(ctx context.Context, src SnapshotSource, dir string) (m BackupManifest, err error) {
	start := time.Now()
	st := src.Store
	m = BackupManifest{Format: FormatBackupManifest, BackupID: contract.NewID("bk"), Installation: st.Installation(), CatalogID: st.CatalogID(), CatalogKind: st.Catalog().Kind,
		KeyID: st.KeyID(), PendingArchive: []string{}, ArchiveSegments: []string{}, KeyReferences: append([]string{}, src.Keys...),
		Responsibilities: []string{
			"archived segment versions stay in the object store: back up or replicate the bucket (with versioning) separately",
			"key material (platform key file, archive and preservation key rings or KMS keys) is backed up separately; this backup names key identifiers only",
			"the platform key file must be the same key (platform_key_id) to read the restored catalog and blobs",
			"records listed in pending_archive had no archived copy at the snapshot",
		}}
	if entries, err := os.ReadDir(dir); err == nil && len(entries) > 0 {
		return m, fmt.Errorf("backup directory %s is not empty", dir)
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return m, err
	}
	defer func() {
		if err != nil {
			os.RemoveAll(dir) // it was empty: only this backup's files
		}
	}()
	dst, err := boltcat.Open(filepath.Join(dir, snapshotFile))
	if err != nil {
		return m, err
	}
	var blobIDs []string
	release := func() {}
	err = st.Snapshot(ctx, func(tx *store.Tx, raw catalog.Tx, buckets []string) error {
		if src.Validate != nil {
			if err := src.Validate(tx); err != nil {
				return err
			}
		}
		m.SnapshotAt = st.Now()
		m.JournalHead, _ = tx.Head()
		ids, rel, err := tx.LeaseCommittedBlobs()
		if err != nil {
			return err
		}
		blobIDs, release = ids, rel
		if src.Archive != nil {
			if m.PendingArchive, m.ArchiveSegments, err = src.Archive(tx); err != nil {
				return err
			}
		}
		return copyTx(ctx, raw, buckets, dst)
	})
	defer release()
	if closeErr := dst.Close(); closeErr != nil {
		err = errors.Join(err, fmt.Errorf("closing backup catalog: %w", closeErr))
	}
	if err != nil {
		return m, err
	}
	keep := map[string]bool{}
	for _, id := range blobIDs {
		keep[id] = true
	}
	if m.BlobFiles, _, err = copyBlobs(st.BlobDir(), filepath.Join(dir, blobsDir), keep); err != nil {
		return m, err
	}
	release()
	snap, err := boltcat.OpenBackupReadOnly(filepath.Join(dir, snapshotFile))
	if err != nil {
		return m, err
	}
	m.Inventory, err = Inspect(ctx, snap, filepath.Join(dir, blobsDir))
	var check store.PayloadCheck
	if err == nil {
		check, err = st.VerifyPayloads(ctx, snap, filepath.Join(dir, blobsDir))
	}
	snap.Close()
	if err != nil {
		return m, err
	}
	if err := check.Err(); err != nil {
		return m, fmt.Errorf("backup is incomplete: %w", err)
	}
	if err := ctx.Err(); err != nil {
		return m, err
	}
	m.SchemaVersion = m.Inventory.SchemaVersion
	sort.Strings(m.PendingArchive)
	m.DurationMS = time.Since(start).Milliseconds()
	data, _ := json.MarshalIndent(m, "", "  ")
	if err := os.WriteFile(filepath.Join(dir, manifestFile), append(data, '\n'), 0o600); err != nil {
		return m, err
	}
	f, err := os.Open(filepath.Join(dir, manifestFile))
	if err == nil {
		err = durable.SyncFiles([]*os.File{f})
		f.Close()
	}
	if err == nil {
		err = durable.SyncDirs([]string{dir})
	}
	return m, err
}

// Bound the writes retained by each destination transaction. The byte
// budget covers each bucket name plus its key and value or 8-byte counter.
// bbolt's internal bookkeeping and page allocations are separate.
const (
	backupCopyBatchRows  = 2000
	backupCopyBatchBytes = 8 << 20
)

// backupScanner is an optional source-side copy path. The callback copies
// to the destination only, leaving the source transaction available for
// further queries only after the complete bucket has been consumed.
type backupScanner interface {
	ScanBackup(bucket string, fn func(key, value []byte) error) error
}

// copyTx copies one already-open source snapshot into the private backup
// catalog. The manifest is published only after the complete copy is
// verified. A value larger than the budget is copied in a transaction of
// its own, up to the backend's existing value limit.
func copyTx(ctx context.Context, stx catalog.Tx, buckets []string, dst catalog.Backend) error {
	// The exported group registry sorts before the group buckets it creates.
	sort.Strings(buckets)
	scan := func(bucket string, fn func(key, value []byte) error) error {
		return stx.Scan(bucket, catalog.ScanOptions{}, fn)
	}
	if source, ok := stx.(backupScanner); ok {
		scan = source.ScanBackup
	}
	var batch catalog.Batch
	var items int
	var payloadBytes int64
	flush := func() error {
		if err := ctx.Err(); err != nil || items == 0 {
			return err
		}
		err := writeCopyBatch(ctx, dst, batch)
		batch = catalog.Batch{}
		items, payloadBytes = 0, 0
		return err
	}
	reserve := func(size int64) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		if items != 0 && (items >= backupCopyBatchRows || size > backupCopyBatchBytes-payloadBytes) {
			if err := flush(); err != nil {
				return err
			}
		}
		items++
		payloadBytes += size
		return nil
	}
	for _, bucket := range buckets {
		if err := ctx.Err(); err != nil {
			return err
		}
		if err := scan(bucket, func(key, value []byte) error {
			if err := reserve(int64(len(bucket)) + int64(len(key)) + int64(len(value))); err != nil {
				return err
			}
			batch.PutBuckets = append(batch.PutBuckets, bucket)
			batch.PutKeys = append(batch.PutKeys, append([]byte(nil), key...))
			batch.PutValues = append(batch.PutValues, append([]byte{}, value...))
			return nil
		}); err != nil {
			return err
		}
		counter, err := stx.Counter(bucket)
		if err != nil {
			return err
		}
		if counter != 0 {
			if err := reserve(int64(len(bucket)) + 8); err != nil {
				return err
			}
			batch.CounterBuckets = append(batch.CounterBuckets, bucket)
			batch.CounterValues = append(batch.CounterValues, counter)
		}
	}
	return flush()
}

// ReadManifest reads and checks a backup's manifest.
func ReadManifest(dir string) (BackupManifest, error) {
	var m BackupManifest
	data, err := os.ReadFile(filepath.Join(dir, manifestFile))
	if err != nil {
		return m, fmt.Errorf("backup manifest: %w", err)
	}
	if err := json.Unmarshal(data, &m); err != nil || m.Format != FormatBackupManifest {
		return m, errors.New("backup manifest is not a drost.sentry.backup-manifest.v1 document")
	}
	return m, nil
}
