package migrate

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"

	"github.com/drost-ai/sentry/internal/catalog"
	"github.com/drost-ai/sentry/internal/catalog/boltcat"
	"github.com/drost-ai/sentry/internal/contract"
	"github.com/drost-ai/sentry/internal/store"
)

// FormatPlan identifies migration plans.
const FormatPlan = "drost.sentry.migration-plan.v1"

// Plan binds a bbolt -> PostgreSQL migration to the source inventory and
// the two configurations.
type Plan struct {
	Format       string    `json:"format"`
	PlanID       string    `json:"plan_id"`
	CreatedAt    time.Time `json:"created_at"`
	SourceConfig string    `json:"source_config"`
	SourceSHA256 string    `json:"source_config_sha256"`
	DestConfig   string    `json:"destination_config"`
	DestSHA256   string    `json:"destination_config_sha256"`
	Source       Inventory `json:"source"`
	Destination  string    `json:"destination"` // description, never credentials
	State        string    `json:"state"`       // applicable | refused
	Problems     []string  `json:"problems"`
}

// Report is the outcome of applying a plan or restoring a backup.
type Report struct {
	PlanID      string    `json:"plan_id,omitempty"`
	BackupID    string    `json:"backup_id,omitempty"`
	RestoreID   string    `json:"restore_id,omitempty"`
	Destination string    `json:"destination"`
	Entries     int       `json:"entries"`
	BlobFiles   int       `json:"blob_files"`
	BlobBytes   int64     `json:"blob_bytes"`
	Records     int       `json:"records_verified"`
	Problems    []string  `json:"problems"`
	StartedAt   time.Time `json:"started_at"`
	DurationMS  int64     `json:"duration_ms"`
	Result      string    `json:"result"` // migrated | restored | aborted
	// Copying is set once this operation started writing the destination
	// (only then may an abort empty it).
	Copying bool `json:"-"`
	Fence   any  `json:"fence,omitempty"`
}

// FileSHA256 digests a file (configurations, catalog files).
func FileSHA256(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// InspectBolt inventories a stopped bbolt catalog (opened read-only: the
// source is never written) and its blob directory.
func InspectBolt(ctx context.Context, catalogFile, blobDir string) (Inventory, error) {
	b, err := boltcat.OpenReadOnly(catalogFile)
	if errors.Is(err, catalog.ErrLocked) {
		return Inventory{}, errors.New("the source catalog is in use: stop the source platform before planning or applying a migration")
	}
	if err != nil {
		return Inventory{}, err
	}
	defer b.Close()
	// Planning and applying an offline migration both inspect their
	// stopped source here. Migration has not been taken through HTTP
	// evidence groups, so a source marked as one that may hold them is
	// refused (backup and restore are not: they inspect a snapshot).
	var marked bool
	if err := b.View(ctx, func(tx catalog.Tx) error {
		var err error
		marked, err = store.HTTPGroupsMarked(tx)
		return err
	}); err != nil {
		return Inventory{}, err
	}
	if marked {
		return Inventory{}, store.ErrHTTPGroupsUnsupported
	}
	inv, err := Inspect(ctx, b, blobDir)
	if err != nil {
		return inv, err
	}
	inv.CatalogSHA256, err = FileSHA256(catalogFile)
	return inv, err
}

// Validator checks a destination store's primary rows and indexes and
// authenticates its records' bytes; it returns problems found.
type Validator func(st *store.Store) ([]string, int, error)

// Destination is an empty catalog backend and blob directory to fill.
type Destination struct {
	Backend  catalog.Backend
	StateDir string
	// Open opens the filled destination as a store (it converts an older
	// schema and claims the blob directory).
	Open func() (*store.Store, error)
	// Discard removes what an aborted copy left (called with the backend
	// and any store on it closed).
	Discard func(ctx context.Context) error
}

// Wipe deletes every entry and counter of a backend (an aborted copy).
func Wipe(ctx context.Context, b catalog.Backend) error {
	return b.Update(ctx, func(tx catalog.Tx) error {
		if g, ok := tx.(catalog.GroupTx); ok {
			groups, err := g.Groups(true)
			if err != nil {
				return err
			}
			for _, state := range groups {
				if err := g.RetireGroup(state.ID); err != nil {
					return err
				}
				if err := g.PhysicalDropGroup(state.ID); err != nil {
					return err
				}
			}
		}
		buckets, err := catalog.ListBuckets(tx)
		if err != nil {
			return err
		}
		for _, bucket := range buckets {
			var keys [][]byte
			if err := tx.Scan(bucket, catalog.ScanOptions{}, func(k, _ []byte) error { keys = append(keys, append([]byte(nil), k...)); return nil }); err != nil {
				return err
			}
			for _, k := range keys {
				if err := tx.Delete(bucket, k); err != nil {
					return err
				}
			}
			if err := tx.SetCounter(bucket, 0); err != nil {
				return err
			}
		}
		return nil
	})
}

// Apply copies the source (a stopped bbolt catalog and its blob directory,
// whose inventory must equal the plan's) into the empty destination,
// validates it and leaves the source untouched. On any problem the
// destination is emptied again and the report says why.
func Apply(ctx context.Context, plan Plan, catalogFile, blobDir string, dst Destination, validate Validator) (Report, error) {
	rep := Report{PlanID: plan.PlanID, Destination: dst.Backend.Describe().Location, StartedAt: time.Now(), Problems: []string{}}
	var st *store.Store
	abort := func(err error) (Report, error) {
		rep.Result = "aborted"
		rep.Problems = append(rep.Problems, err.Error())
		if werr := Wipe(ctx, dst.Backend); werr != nil {
			rep.Problems = append(rep.Problems, "emptying the destination failed: "+werr.Error())
		}
		if st != nil {
			st.Close()
		} else {
			dst.Backend.Close()
		}
		if dst.Discard != nil {
			dst.Discard(ctx)
		}
		os.RemoveAll(filepath.Join(dst.StateDir, "blobs"))
		rep.DurationMS = time.Since(rep.StartedAt).Milliseconds()
		return rep, err
	}
	if plan.Format != FormatPlan || plan.State != "applicable" {
		return rep, errors.New("the plan is not an applicable migration plan")
	}
	inv, err := InspectBolt(ctx, catalogFile, blobDir)
	if err != nil {
		return rep, err
	}
	if inv.ContentSHA256 != plan.Source.ContentSHA256 || inv.BlobSHA256 != plan.Source.BlobSHA256 || inv.CatalogSHA256 != plan.Source.CatalogSHA256 {
		return rep, errors.New("the source changed since the plan (drift): plan again")
	}
	if err := RequireEmpty(ctx, dst.Backend); err != nil {
		return rep, err
	}
	src, err := boltcat.OpenReadOnly(catalogFile)
	if err != nil {
		return rep, err
	}
	defer src.Close()
	if err := copyCatalog(ctx, src, dst.Backend); err != nil {
		return abort(fmt.Errorf("copying the catalog: %w", err))
	}
	if err := claimNewBlobDir(ctx, dst.Backend); err != nil {
		return abort(err)
	}
	for _, n := range inv.Buckets {
		rep.Entries += n
	}
	if rep.BlobFiles, rep.BlobBytes, err = copyBlobs(blobDir, filepath.Join(dst.StateDir, "blobs"), nil); err != nil {
		return abort(fmt.Errorf("copying blob files: %w", err))
	}
	if st, err = dst.Open(); err != nil {
		return abort(fmt.Errorf("opening the destination: %w", err))
	}
	if err := st.RebindImportedNativeCustody(ctx); err != nil {
		return abort(fmt.Errorf("validating native import binding: %w", err))
	}
	problems, n, err := validate(st)
	rep.Records = n
	if err != nil {
		return abort(err)
	}
	if len(problems) > 0 {
		rep.Problems = append(rep.Problems, problems...)
		return abort(errors.New("the copy failed validation; the source is unchanged"))
	}
	st.Close()
	rep.Result = "migrated"
	rep.DurationMS = time.Since(rep.StartedAt).Milliseconds()
	return rep, nil
}

// RestoreCopy copies a backup (whose snapshot must match its manifest)
// into the empty destination and opens it. The caller fences and
// validates the restored store before anything serves it.
func RestoreCopy(ctx context.Context, dir string, dst Destination) (BackupManifest, *store.Store, Report, error) {
	rep := Report{Destination: dst.Backend.Describe().Location, StartedAt: time.Now(), Problems: []string{}, RestoreID: contract.NewID("mg")}
	m, err := ReadManifest(dir)
	if err != nil {
		return m, nil, rep, err
	}
	rep.BackupID = m.BackupID
	snap, err := boltcat.OpenBackupReadOnly(filepath.Join(dir, snapshotFile))
	if err != nil {
		return m, nil, rep, err
	}
	defer snap.Close()
	inv, err := Inspect(ctx, snap, filepath.Join(dir, blobsDir))
	if err != nil {
		return m, nil, rep, err
	}
	if inv.ContentSHA256 != m.Inventory.ContentSHA256 || inv.BlobSHA256 != m.Inventory.BlobSHA256 {
		return m, nil, rep, errors.New("the backup does not match its manifest (corrupt or altered); nothing was restored")
	}
	if err := RequireEmpty(ctx, dst.Backend); err != nil {
		return m, nil, rep, err
	}
	rep.Copying = true
	if err := copyCatalog(ctx, snap, dst.Backend); err != nil {
		Wipe(ctx, dst.Backend)
		return m, nil, rep, fmt.Errorf("copying the snapshot: %w", err)
	}
	if err := claimNewBlobDir(ctx, dst.Backend); err != nil {
		return m, nil, rep, err
	}
	for _, n := range inv.Buckets {
		rep.Entries += n
	}
	if rep.BlobFiles, rep.BlobBytes, err = copyBlobs(filepath.Join(dir, blobsDir), filepath.Join(dst.StateDir, "blobs"), nil); err != nil {
		return m, nil, rep, err
	}
	st, err := dst.Open()
	if err == nil {
		err = st.RebindImportedNativeCustody(ctx)
	}
	return m, st, rep, err
}

// WritePlan writes a plan document.
func WritePlan(path string, p Plan) error {
	data, _ := json.MarshalIndent(p, "", "  ")
	return os.WriteFile(path, append(data, '\n'), 0o600)
}

// ReadPlan reads a plan document.
func ReadPlan(path string) (Plan, error) {
	var p Plan
	data, err := os.ReadFile(path)
	if err != nil {
		return p, err
	}
	if err := json.Unmarshal(data, &p); err != nil || p.Format != FormatPlan {
		return p, errors.New("not a drost.sentry.migration-plan.v1 document")
	}
	return p, nil
}

// claimNewBlobDir records in the copied catalog that its (new, empty)
// destination blob directory is to be claimed when the store opens: the
// copy is the same catalog, and the directory was created by this copy.
func claimNewBlobDir(ctx context.Context, b catalog.Backend) error {
	return b.Update(ctx, func(tx catalog.Tx) error {
		if err := tx.Put("meta", []byte("blob_owner_pending"), []byte("1")); err != nil {
			return err
		}
		return tx.Put("meta", []byte("native_custody_import_pending"), []byte("v1"))
	})
}
