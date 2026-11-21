// Package migrate copies a catalog and its blob files into a separate
// destination, verifies the copy and never modifies the source
// (docs/e03-custody-contract.md section 11). The same copy serves three
// purposes: bbolt -> PostgreSQL migration (plan-bound to the source
// inventory), backup (a consistent snapshot into a portable bbolt file
// with the referenced blob files and a manifest) and restore (a backup
// copied into new, empty state that is then fenced).
package migrate

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/drost-ai/sentry/internal/catalog"
	"github.com/drost-ai/sentry/internal/contract"
	"github.com/drost-ai/sentry/internal/durable"
)

// Inventory describes a catalog and its blob directory exactly enough to
// detect drift between planning and applying (contract.CatalogInventory).
type Inventory = contract.CatalogInventory

// Inspect inventories a backend's content (one read transaction) and a
// blob directory.
func Inspect(ctx context.Context, b catalog.Backend, blobDir string) (Inventory, error) {
	inv := Inventory{Kind: b.Describe().Kind, Location: b.Describe().Location, Buckets: map[string]int{}, Counters: map[string]uint64{}}
	h := sha256.New()
	err := b.View(ctx, func(tx catalog.Tx) error {
		// Planning or applying a migration, and restoring a backup, all
		// inspect their source first: none of them understands HTTP groups.
		buckets, err := catalog.ListBuckets(tx)
		if err != nil {
			return err
		}
		sort.Strings(buckets)
		for _, bucket := range buckets {
			n := 0
			if err := tx.Scan(bucket, catalog.ScanOptions{}, func(k, v []byte) error {
				n++
				fmt.Fprintf(h, "%s\x00%x\x00%x\n", bucket, k, v)
				return nil
			}); err != nil {
				return err
			}
			logicalBucket := bucket
			if _, name, alias := catalog.ParseGroupBucket(bucket); alias {
				logicalBucket = name
			} else if bucket == catalog.GroupRegistryBucket {
				logicalBucket = "__catalog_groups"
			}
			inv.Buckets[logicalBucket] += n
			c, err := tx.Counter(bucket)
			if err != nil {
				return err
			}
			if c != 0 {
				inv.Counters[bucket] = c
				fmt.Fprintf(h, "%s\x00counter\x00%d\n", bucket, c)
			}
		}
		if v, err := tx.Get("meta", []byte("schema_version")); err == nil {
			inv.SchemaVersion = string(v)
		}
		if v, err := tx.Get("meta", []byte("installation")); err == nil {
			inv.Installation = string(v)
		}
		if v, err := tx.Get("meta", []byte("catalog_id")); err == nil {
			inv.CatalogID = string(v)
		}
		return nil
	})
	if err != nil {
		return inv, err
	}
	inv.ContentSHA256 = hex.EncodeToString(h.Sum(nil))
	inv.BlobFiles, inv.BlobBytes, inv.BlobSHA256, err = blobInventory(blobDir)
	return inv, err
}

// blobInventory lists the committed blob files of a blob directory.
func blobInventory(dir string) (int, int64, string, error) {
	var names []string
	sizes := map[string]int64{}
	err := filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			if errors.Is(err, fs.ErrNotExist) {
				return nil
			}
			return err
		}
		if d.IsDir() {
			if d.Name() == "staging" {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(d.Name(), ".ssb") {
			return nil
		}
		info, err := d.Info()
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(dir, p)
		names = append(names, rel)
		sizes[rel] = info.Size()
		return nil
	})
	if err != nil {
		return 0, 0, "", err
	}
	sort.Strings(names)
	h := sha256.New()
	var total int64
	for _, n := range names {
		fmt.Fprintf(h, "%s %d\n", n, sizes[n])
		total += sizes[n]
	}
	return len(names), total, hex.EncodeToString(h.Sum(nil)), nil
}

// Entries counts a backend's entries (an empty destination has none).
func Entries(ctx context.Context, b catalog.Backend) (int, error) {
	n := 0
	err := b.View(ctx, func(tx catalog.Tx) error {
		buckets, err := catalog.ListBuckets(tx)
		if err != nil {
			return err
		}
		for _, bucket := range buckets {
			if err := tx.Scan(bucket, catalog.ScanOptions{}, func(_, _ []byte) error { n++; return nil }); err != nil {
				return err
			}
		}
		return nil
	})
	return n, err
}

// RequireEmpty refuses a destination that already holds entries: copies
// only ever fill new state, and only state they wrote is ever emptied.
func RequireEmpty(ctx context.Context, dst catalog.Backend) error {
	n, err := Entries(ctx, dst)
	if err != nil {
		return err
	}
	if n > 0 {
		return fmt.Errorf("migrate: the destination catalog is not empty (%d entries); nothing was written", n)
	}
	return nil
}

// copyCatalog copies every entry and counter of src into dst in batches;
// the caller has checked that dst is empty (RequireEmpty).
func copyCatalog(ctx context.Context, src, dst catalog.Backend) error {
	const batch = 2000
	return src.View(ctx, func(stx catalog.Tx) error {
		buckets, err := catalog.ListBuckets(stx)
		if err != nil {
			return err
		}
		sort.Strings(buckets)
		var b catalog.Batch
		flush := func() error {
			if len(b.PutKeys) == 0 && len(b.CounterBuckets) == 0 {
				return nil
			}
			cur := b
			b = catalog.Batch{}
			return writeCopyBatch(ctx, dst, cur)
		}
		for _, bucket := range buckets {
			if err := stx.Scan(bucket, catalog.ScanOptions{}, func(k, v []byte) error {
				b.PutBuckets = append(b.PutBuckets, bucket)
				b.PutKeys = append(b.PutKeys, append([]byte(nil), k...))
				b.PutValues = append(b.PutValues, append([]byte{}, v...))
				if len(b.PutKeys) >= batch {
					return flush()
				}
				return nil
			}); err != nil {
				return err
			}
			c, err := stx.Counter(bucket)
			if err != nil {
				return err
			}
			if c != 0 {
				b.CounterBuckets = append(b.CounterBuckets, bucket)
				b.CounterValues = append(b.CounterValues, c)
			}
		}
		return flush()
	})
}

// writeCopyBatch applies a prepared batch to a destination transaction. The
// batch is immutable if the destination retries the transaction callback.
func writeCopyBatch(ctx context.Context, dst catalog.Backend, batch catalog.Batch) error {
	return dst.Update(ctx, func(dtx catalog.Tx) error {
		if w, ok := dtx.(catalog.BatchWriter); ok {
			return w.WriteBatch(batch)
		}
		for i, key := range batch.PutKeys {
			if err := dtx.Put(batch.PutBuckets[i], key, batch.PutValues[i]); err != nil {
				return err
			}
		}
		for i, bucket := range batch.CounterBuckets {
			if err := dtx.SetCounter(bucket, batch.CounterValues[i]); err != nil {
				return err
			}
		}
		return nil
	})
}

// copyBlobs copies the committed blob files of src into dst (which must be
// absent or empty), syncing them; only names (ids) present in keep are
// copied when keep is not nil.
func copyBlobs(src, dst string, keep map[string]bool) (int, int64, error) {
	if entries, err := os.ReadDir(dst); err == nil && len(entries) > 0 {
		return 0, 0, fmt.Errorf("migrate: the destination blob directory %s is not empty", dst)
	}
	n, total := 0, int64(0)
	var files []*os.File
	var dirs []string
	defer func() {
		for _, f := range files {
			f.Close()
		}
	}()
	err := filepath.WalkDir(src, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			if errors.Is(err, fs.ErrNotExist) {
				return nil
			}
			return err
		}
		if d.IsDir() {
			if d.Name() == "staging" {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(d.Name(), ".ssb") {
			return nil
		}
		if keep != nil && !keep[strings.TrimSuffix(d.Name(), ".ssb")] {
			return nil
		}
		rel, _ := filepath.Rel(src, p)
		out := filepath.Join(dst, rel)
		if err := os.MkdirAll(filepath.Dir(out), 0o700); err != nil {
			return err
		}
		in, err := os.Open(p)
		if err != nil {
			return err
		}
		defer in.Close()
		f, err := os.OpenFile(out, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
		if err != nil {
			return err
		}
		w, err := io.Copy(f, in)
		if err != nil {
			f.Close()
			return err
		}
		files = append(files, f)
		if !contains(dirs, filepath.Dir(out)) {
			dirs = append(dirs, filepath.Dir(out))
		}
		if len(files) >= 64 {
			if err := durable.SyncFiles(files); err != nil {
				return err
			}
			for _, f := range files {
				f.Close()
			}
			files = files[:0]
		}
		n++
		total += w
		return nil
	})
	if err != nil {
		return n, total, err
	}
	if err := durable.SyncFiles(files); err != nil {
		return n, total, err
	}
	return n, total, durable.SyncDirs(dirs)
}

func contains(list []string, v string) bool {
	for _, x := range list {
		if x == v {
			return true
		}
	}
	return false
}
