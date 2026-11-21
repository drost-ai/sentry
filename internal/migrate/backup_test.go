package migrate

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"testing"

	"github.com/jackc/pgx/v5"

	"github.com/drost-ai/sentry/internal/catalog"
	"github.com/drost-ai/sentry/internal/catalog/boltcat"
	"github.com/drost-ai/sentry/internal/catalog/pgcat"
	"github.com/drost-ai/sentry/internal/pgtest"
	"github.com/drost-ai/sentry/internal/seal"
	"github.com/drost-ai/sentry/internal/store"
)

type observedBackupDestination struct {
	catalog.Backend
	batches     []backupBatchSize
	afterCommit func() error
}

type backupBatchSize struct {
	items int
	bytes int64
}

type observedBackupTx struct {
	catalog.Tx
	size backupBatchSize
}

func (dst *observedBackupDestination) Update(ctx context.Context, fn func(catalog.Tx) error) error {
	err := dst.Backend.Update(ctx, func(tx catalog.Tx) error {
		observed := observedBackupTx{Tx: tx}
		if err := fn(&observed); err != nil {
			return err
		}
		dst.batches = append(dst.batches, observed.size)
		return nil
	})
	if err == nil && len(dst.batches) == 1 && dst.afterCommit != nil {
		return dst.afterCommit()
	}
	return err
}

func (tx *observedBackupTx) Put(bucket string, key, value []byte) error {
	tx.size.items++
	tx.size.bytes += int64(len(bucket)) + int64(len(key)) + int64(len(value))
	return tx.Tx.Put(bucket, key, value)
}

func (tx *observedBackupTx) SetCounter(bucket string, value uint64) error {
	tx.size.items++
	tx.size.bytes += int64(len(bucket)) + 8
	return tx.Tx.SetCounter(bucket, value)
}

func TestBackupCopyTxPreservesOneSnapshotAndBoundsWrites(t *testing.T) {
	for _, kind := range []string{"bbolt", "postgresql", "postgresql-materialized"} {
		t.Run(kind, func(t *testing.T) {
			ctx := context.Background()
			root := t.TempDir()
			var src catalog.Backend
			var err error
			materialized := kind == "postgresql-materialized"
			postgres := kind != "bbolt"
			rows := backupCopyBatchRows + 100
			if postgres {
				srv := pgtest.Shared(t)
				db := srv.NewDatabase(t)
				if materialized {
					rows = 17 << 10
					bootstrap, err := pgx.Connect(ctx, srv.SuperDSN(db.Name))
					if err != nil {
						t.Fatal(err)
					}
					_, err = bootstrap.Exec(ctx, "ALTER DATABASE "+pgx.Identifier{db.Name}.Sanitize()+" SET temp_file_limit='3GB'")
					bootstrap.Close(ctx)
					if err != nil {
						t.Fatal(err)
					}
				}
				_, err = pgcat.Migrate(ctx, pgcat.MigrateOptions{OwnerDSN: db.OwnerDSN, Schema: "backup_copy",
					RuntimeRole: "sentry_runtime", AllowInsecureLocal: true})
				if err == nil {
					src, err = pgcat.Open(ctx, pgcat.Options{DSN: db.RuntimeDSN, Schema: "backup_copy", AllowInsecureLocal: true, MaterializedBackupScan: materialized})
				}
			} else {
				src, err = boltcat.Open(filepath.Join(root, "source.db"))
			}
			if err != nil {
				t.Fatal(err)
			}
			defer src.Close()

			err = src.Update(ctx, func(tx catalog.Tx) error {
				groups := tx.(catalog.GroupTx)
				if err := groups.PrepareGroupSlots(4); err != nil {
					return err
				}
				for _, id := range []string{"active", "retired"} {
					if err := groups.CreateGroup(id); err != nil {
						return err
					}
					if err := groups.PutGroup(id, "records", []byte(id), []byte("grouped evidence")); err != nil {
						return err
					}
				}
				if err := groups.RetireGroup("retired"); err != nil {
					return err
				}
				for row := 0; row < rows; row++ {
					key := fmt.Appendf(nil, "note-%06d", row)
					if err := tx.Put("notes", key, key); err != nil {
						return err
					}
				}
				if err := tx.Put("payload", []byte("big"), bytes.Repeat([]byte("p"), backupCopyBatchBytes+4096)); err != nil {
					return err
				}
				if err := tx.Put("payload", []byte("zero"), nil); err != nil {
					return err
				}
				if err := tx.SetCounter("empty_counter_only", 11); err != nil {
					return err
				}
				return tx.SetCounter("notes", 99)
			})
			if err != nil {
				t.Fatal(err)
			}

			want, err := Inspect(ctx, src, filepath.Join(root, "blobs"))
			if err != nil {
				t.Fatal(err)
			}
			path := filepath.Join(root, "output.db")
			dst, err := boltcat.Open(path)
			if err != nil {
				t.Fatal(err)
			}
			observed := observedBackupDestination{Backend: dst}
			if postgres {
				// Commit a real source change after the first destination
				// batch. The open repeatable-read view must never see it.
				observed.afterCommit = func() error {
					return src.Update(ctx, func(tx catalog.Tx) error {
						if err := tx.Put("payload", []byte("later"), []byte("after snapshot")); err != nil {
							return err
						}
						return tx.SetCounter("notes", 100)
					})
				}
			}
			err = src.View(ctx, func(tx catalog.Tx) error {
				buckets, err := catalog.ListBuckets(tx)
				if err != nil {
					return err
				}
				return copyTx(ctx, tx, buckets, &observed)
			})
			closeErr := dst.Close()
			if err != nil || closeErr != nil {
				t.Fatal(err, closeErr)
			}
			var full, oversized bool
			for _, batch := range observed.batches {
				full = full || batch.items == backupCopyBatchRows
				if batch.bytes > backupCopyBatchBytes {
					if batch.items != 1 || oversized {
						t.Fatalf("only the oversized value may exceed the bytes limit: %+v", observed.batches)
					}
					oversized = true
				}
				if batch.items > backupCopyBatchRows || batch.items == 0 {
					t.Fatalf("unexpected transaction size: %+v", observed.batches)
				}
			}
			if !full || !oversized || len(observed.batches) < 3 {
				t.Fatalf("missing expected batch boundaries: %+v", observed.batches)
			}
			reopened, err := boltcat.OpenReadOnly(path)
			if err != nil {
				t.Fatal(err)
			}
			defer reopened.Close()
			got, err := Inspect(ctx, reopened, filepath.Join(root, "blobs"))
			if err != nil {
				t.Fatal(err)
			}
			if got.ContentSHA256 != want.ContentSHA256 || !maps.Equal(got.Buckets, want.Buckets) ||
				!maps.Equal(got.Counters, want.Counters) || got.Buckets["__catalog_groups"] != 2 ||
				got.Buckets["records"] != 1 || got.Counters["empty_counter_only"] != 11 {
				t.Fatalf("backup changed content, groups, or counters: got %+v, want %+v", got, want)
			}
		})
	}
}

type interruptedBackupSource struct {
	catalog.Backend
	interrupt func() error
}

type interruptedBackupTx struct {
	catalog.Tx
	interrupt func() error
}

func (src *interruptedBackupSource) View(ctx context.Context, fn func(catalog.Tx) error) error {
	if src.interrupt == nil {
		return src.Backend.View(ctx, fn)
	}
	return src.Backend.View(ctx, func(tx catalog.Tx) error {
		return fn(interruptedBackupTx{Tx: tx, interrupt: src.interrupt})
	})
}

func (tx interruptedBackupTx) Buckets() ([]string, error) { return catalog.ListBuckets(tx.Tx) }

func (tx interruptedBackupTx) Scan(bucket string, opts catalog.ScanOptions, fn func(key, value []byte) error) error {
	if err := tx.Tx.Scan(bucket, opts, fn); err != nil {
		return err
	}
	if bucket == "backup_fixture" {
		return tx.interrupt()
	}
	return nil
}

func TestBackupCommittedPartialBatchesAreUnrestorableAndRetriable(t *testing.T) {
	for _, canceled := range []bool{false, true} {
		t.Run(fmt.Sprintf("cancel=%t", canceled), func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			root := t.TempDir()
			key := filepath.Join(root, "platform.key")
			if _, err := seal.GenerateKeyFile(key, "platform"); err != nil {
				t.Fatal(err)
			}
			db, err := boltcat.Open(filepath.Join(root, "source.db"))
			if err != nil {
				t.Fatal(err)
			}
			backend := &interruptedBackupSource{Backend: db}
			st, err := store.Open(store.Options{Dir: filepath.Join(root, "live"), Installation: "backupfixture", KeyFile: key, Catalog: backend})
			if err != nil {
				db.Close()
				t.Fatal(err)
			}
			defer st.Close()
			err = db.Update(ctx, func(tx catalog.Tx) error {
				value := make([]byte, 1<<13)
				for row := 0; row < backupCopyBatchRows; row++ {
					if err := tx.Put("backup_fixture", fmt.Appendf(nil, "%06d", row), value); err != nil {
						return err
					}
				}
				return tx.SetCounter("backup_fixture", 17)
			})
			if err != nil {
				t.Fatal(err)
			}
			dir := filepath.Join(root, "backup")
			restore, err := boltcat.Open(filepath.Join(root, "restore.db"))
			if err != nil {
				t.Fatal(err)
			}
			defer restore.Close()
			want := errors.New("injected source read failure")
			if canceled {
				want = context.Canceled
			}
			backend.interrupt = func() error {
				fi, err := os.Stat(filepath.Join(dir, snapshotFile))
				if err != nil || fi.Size() < backupCopyBatchBytes {
					t.Fatalf("failure preceded a committed partial output: %v, %v", fi, err)
				}
				_, opened, report, err := RestoreCopy(context.Background(), dir, Destination{Backend: restore})
				if opened != nil || report.Copying || !errors.Is(err, os.ErrNotExist) {
					t.Fatalf("a committed partial output was offered to restore: %+v, %v", report, err)
				}
				if canceled {
					cancel()
					return nil
				}
				return want
			}
			if _, err := Backup(ctx, SnapshotSource{Store: st}, dir); !errors.Is(err, want) {
				t.Fatalf("backup error = %v, want %v", err, want)
			}
			if _, err := os.Stat(dir); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("remaining partial output or manifest after error: %v", err)
			}
			if n, err := Entries(context.Background(), restore); n != 0 || err != nil {
				t.Fatalf("partial restore altered destination: entries %d, error %v", n, err)
			}

			backend.interrupt = nil
			manifest, err := Backup(context.Background(), SnapshotSource{Store: st}, dir)
			if err != nil {
				t.Fatal(err)
			}
			saved, err := ReadManifest(dir)
			if err != nil || saved.BackupID != manifest.BackupID || saved.Inventory.Counters["backup_fixture"] != 17 ||
				saved.Inventory.Buckets["backup_fixture"] != backupCopyBatchRows {
				t.Fatalf("clean retry did not publish the complete verified catalog: %+v, %v", saved, err)
			}
		})
	}
}
