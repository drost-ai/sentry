package platform

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/drost-ai/sentry/internal/action"
	"github.com/drost-ai/sentry/internal/api"
	"github.com/drost-ai/sentry/internal/archive"
	"github.com/drost-ai/sentry/internal/catalog"
	"github.com/drost-ai/sentry/internal/catalog/boltcat"
	"github.com/drost-ai/sentry/internal/catalog/pgcat"
	"github.com/drost-ai/sentry/internal/contract"
	"github.com/drost-ai/sentry/internal/migrate"
	"github.com/drost-ai/sentry/internal/retention"
	"github.com/drost-ai/sentry/internal/seal"
	"github.com/drost-ai/sentry/internal/store"
	"github.com/drost-ai/sentry/internal/targets"
)

// Migration, backup and restore (E03 SC-12, docs/e03-custody-contract.md
// section 11).

// Backup takes an online, consistent backup into a new directory under
// the state directory's backups/.
func (p *Platform) Backup(ctx context.Context) (migrate.BackupManifest, error) {
	done, err := p.Store.BeginOperation()
	if err != nil {
		return migrate.BackupManifest{}, err
	}
	defer done()
	dir := filepath.Join(p.Config.BackupDir(), time.Now().UTC().Format("20060102T150405Z")+"-"+strings.ToLower(contract.NewID("bk")[3:11]))
	src := migrate.SnapshotSource{Store: p.Store, Validate: retention.CheckMetadata}
	if p.Archive != nil {
		src.Archive = archive.BackupFacts
		src.Keys = []string{"archive keys: " + p.Archive.Keys.Kind() + " " + p.Archive.Keys.KeyRef()}
		if p.Archive.Preservation != nil {
			src.Keys = append(src.Keys, "preservation keys: "+p.Archive.Preservation.Kind()+" "+p.Archive.Preservation.KeyRef())
		}
	}
	m, err := migrate.Backup(ctx, src, dir)
	m.Directory = dir
	return m, err
}

// BackupDir is where online backups are written.
func (c *Config) BackupDir() string {
	return filepath.Join(c.Path(c.StateDir), "backups")
}

func catalogFile(cfg *Config) string { return filepath.Join(cfg.Path(cfg.StateDir), "catalog.db") }

func blobDir(cfg *Config) string { return filepath.Join(cfg.Path(cfg.StateDir), "blobs") }

// keyIDOf reads the platform key file's key identifier.
func keyIDOf(cfg *Config) (string, error) {
	k, err := seal.LoadKeyFile(cfg.Path(cfg.KeyFile))
	if err != nil {
		return "", err
	}
	return k.ID(), nil
}

// validator checks a filled destination: indexes of the store, the action
// ledger and the archive, then authenticates every record with local
// bytes.
func validator(st *store.Store) ([]string, int, error) {
	var problems []string
	err := st.View(func(tx *store.Tx) error {
		// A read is run again on a fresh snapshot if a group slot it had
		// not read yet was retired under it (Store.View): start over.
		problems = problems[:0]
		for _, f := range []func(*store.Tx, int) ([]store.Problem, error){
			func(tx *store.Tx, n int) ([]store.Problem, error) { return tx.ValidateIndexes(n) },
			action.ValidateIndexes, archive.ValidateIndexes, retention.ValidateMetadata,
		} {
			ps, err := f(tx, 64)
			if err != nil {
				return err
			}
			for _, p := range ps {
				problems = append(problems, p.String())
			}
		}
		return nil
	})
	if err != nil {
		return problems, 0, err
	}
	n := 0
	err = st.EachLocalRecord(func(id string) error {
		n++
		if err := st.VerifyRecord(id); err != nil {
			problems = append(problems, fmt.Sprintf("record %s failed verification: %v (repair: restore its blob file from the source)", id, err))
			if len(problems) >= 64 {
				return store.ErrStop
			}
		}
		return nil
	})
	return problems, n, err
}

// openDestination opens the destination catalog of cfg, which must be
// new: no bbolt catalog file in its state directory, or an empty
// PostgreSQL schema, and no blob files.
func openDestination(ctx context.Context, cfg *Config) (migrate.Destination, func(), error) {
	stateDir := cfg.Path(cfg.StateDir)
	reservation, err := store.ReserveStateDirectory(stateDir)
	if err != nil {
		return migrate.Destination{}, nil, err
	}
	ready := false
	defer func() {
		if !ready {
			reservation.Close()
		}
	}()
	if entries, err := os.ReadDir(blobDir(cfg)); err == nil && len(entries) > 0 {
		return migrate.Destination{}, nil, fmt.Errorf("destination blob directory %s is not empty", blobDir(cfg))
	}
	var opened *store.Store
	var b catalog.Backend
	discard := func(context.Context) error { return nil }
	if cfg.Catalog == nil || cfg.Catalog.Backend == "" || cfg.Catalog.Backend == "bbolt" {
		if _, err := os.Stat(catalogFile(cfg)); err == nil {
			return migrate.Destination{}, nil, fmt.Errorf("destination %s already holds a catalog; restore and migration only fill new state", catalogFile(cfg))
		}
		if err := os.MkdirAll(stateDir, 0o700); err != nil {
			return migrate.Destination{}, nil, err
		}
		bc, err := boltcat.Open(catalogFile(cfg))
		if err != nil {
			return migrate.Destination{}, nil, err
		}
		b = bc
		discard = func(context.Context) error { return os.Remove(catalogFile(cfg)) }
	} else {
		dsn, err := ReadSecretFile(cfg.Path(cfg.Catalog.PostgreSQL.DSNFile))
		if err != nil {
			return migrate.Destination{}, nil, err
		}
		pc, err := pgcat.Open(ctx, pgcat.Options{DSN: dsn, Schema: cfg.Catalog.PostgreSQL.Schema, AllowInsecureLocal: cfg.Catalog.PostgreSQL.AllowInsecureLocal, Owner: "sentry-platform migrate/restore"})
		if err != nil {
			return migrate.Destination{}, nil, err
		}
		b = pc
	}
	if err := os.MkdirAll(stateDir, 0o700); err != nil {
		b.Close()
		return migrate.Destination{}, nil, err
	}
	dst := migrate.Destination{Backend: b, StateDir: stateDir, Discard: discard, Open: func() (*store.Store, error) {
		st, err := store.Open(store.Options{ExperimentalScopedNativeReads: cfg.ExperimentalScopedNativeReads, Dir: stateDir, KeyFile: cfg.Path(cfg.KeyFile), Installation: cfg.Installation, JournalRetention: cfg.JournalRetention, ProtectedConsumers: protectedConsumers, Catalog: b, DirectoryReservation: reservation})
		opened = st
		return st, err
	}}
	ready = true
	return dst, func() {
		if opened != nil {
			opened.Close()
		} else {
			b.Close()
		}
		reservation.Close()
	}, nil
}

// PlanMigration plans a bbolt -> PostgreSQL migration of a stopped source
// platform into a separate destination (its own state directory and an
// empty, migrated PostgreSQL schema).
func PlanMigration(ctx context.Context, srcPath, dstPath string) (migrate.Plan, error) {
	plan := migrate.Plan{Format: migrate.FormatPlan, PlanID: contract.NewID("mg"), CreatedAt: time.Now().UTC(), SourceConfig: srcPath, DestConfig: dstPath, State: "applicable", Problems: []string{}}
	src, err := LoadConfig(srcPath)
	if err != nil {
		return plan, err
	}
	dst, err := LoadConfig(dstPath)
	if err != nil {
		return plan, err
	}
	if plan.SourceSHA256, err = migrate.FileSHA256(srcPath); err != nil {
		return plan, err
	}
	if plan.DestSHA256, err = migrate.FileSHA256(dstPath); err != nil {
		return plan, err
	}
	refuse := func(why string) { plan.State, plan.Problems = "refused", append(plan.Problems, why) }
	if src.Catalog != nil && src.Catalog.Backend != "" && src.Catalog.Backend != "bbolt" {
		refuse("the source catalog must be bbolt")
	}
	if dst.Catalog == nil || dst.Catalog.Backend != "postgresql" {
		refuse("the destination catalog must be postgresql")
	}
	if src.Installation != dst.Installation {
		refuse("source and destination installations differ")
	}
	if filepath.Clean(src.Path(src.StateDir)) == filepath.Clean(dst.Path(dst.StateDir)) {
		refuse("the destination state directory must be separate from the source")
	}
	srcKey, err1 := keyIDOf(src)
	dstKey, err2 := keyIDOf(dst)
	if err1 != nil || err2 != nil || srcKey != dstKey {
		refuse("the destination must use the source's platform key (same key ID)")
	}
	if plan.Source, err = migrate.InspectBolt(ctx, catalogFile(src), blobDir(src)); err != nil {
		return plan, err
	}
	schemaNumber, schemaErr := strconv.Atoi(plan.Source.SchemaVersion)
	if schemaErr != nil || schemaNumber < 1 || schemaNumber > store.SchemaVersion || strconv.Itoa(schemaNumber) != plan.Source.SchemaVersion {
		refuse("unknown source catalog schema version " + plan.Source.SchemaVersion)
	}
	// Validate the source read-only: a corrupt source is refused before
	// anything is copied.
	ps, err := validateReadOnly(ctx, catalogFile(src))
	if err != nil {
		return plan, err
	}
	for _, p := range ps {
		refuse("source: " + p)
	}
	if dst.Catalog != nil && dst.Catalog.Backend == "postgresql" {
		d, done, err := openDestination(ctx, dst)
		if err != nil {
			refuse(err.Error())
		} else {
			plan.Destination = d.Backend.Describe().Location
			if n, err := migrate.Entries(ctx, d.Backend); err != nil || n > 0 {
				refuse("the destination catalog is not empty")
			}
			done()
		}
	}
	return plan, nil
}

// validateReadOnly runs the index checks over a stopped bbolt catalog
// opened read-only.
func validateReadOnly(ctx context.Context, path string) ([]string, error) {
	b, err := boltcat.OpenReadOnly(path)
	if err != nil {
		return nil, err
	}
	defer b.Close()
	var out []string
	err = store.ViewBackend(b, func(tx *store.Tx) error {
		for _, f := range []func(*store.Tx, int) ([]store.Problem, error){
			func(tx *store.Tx, n int) ([]store.Problem, error) { return tx.ValidateIndexes(n) },
			action.ValidateIndexes, archive.ValidateIndexes, retention.ValidateMetadata,
		} {
			ps, err := f(tx, 64)
			if err != nil {
				return err
			}
			for _, p := range ps {
				out = append(out, p.String())
			}
		}
		return nil
	})
	return out, err
}

// ApplyMigration applies a plan: the configurations and the source must
// be unchanged since planning.
func ApplyMigration(ctx context.Context, planPath string) (migrate.Report, error) {
	plan, err := migrate.ReadPlan(planPath)
	if err != nil {
		return migrate.Report{}, err
	}
	for path, want := range map[string]string{plan.SourceConfig: plan.SourceSHA256, plan.DestConfig: plan.DestSHA256} {
		if got, err := migrate.FileSHA256(path); err != nil || got != want {
			return migrate.Report{}, fmt.Errorf("configuration %s changed since the plan; plan again", path)
		}
	}
	src, err := LoadConfig(plan.SourceConfig)
	if err != nil {
		return migrate.Report{}, err
	}
	dst, err := LoadConfig(plan.DestConfig)
	if err != nil {
		return migrate.Report{}, err
	}
	d, done, err := openDestination(ctx, dst)
	if err != nil {
		return migrate.Report{}, err
	}
	defer done()
	return migrate.Apply(ctx, plan, catalogFile(src), blobDir(src), d, validator)
}

// Restore restores a backup into the new, empty state of cfg and fences
// it: a new restore generation, the journal's restore point, every
// target's set revision past anything distributed before, executor
// instances re-registering, stored verifications retired, emergency
// restorations fenced and targets with active controls in
// recovery_required. It reports the recovery point (the snapshot) and the
// measured restore time.
func Restore(ctx context.Context, backupDir, cfgPath string) (migrate.Report, error) {
	cfg, err := LoadConfig(cfgPath)
	if err != nil {
		return migrate.Report{}, err
	}
	m, err := migrate.ReadManifest(backupDir)
	if err != nil {
		return migrate.Report{}, err
	}
	if m.Installation != cfg.Installation {
		return migrate.Report{}, fmt.Errorf("the backup belongs to installation %q, not %q", m.Installation, cfg.Installation)
	}
	if id, err := keyIDOf(cfg); err != nil || id != m.KeyID {
		return migrate.Report{}, errors.New("the configured platform key is not the backup's (platform_key_id); restore needs the same key")
	}
	d, done, err := openDestination(ctx, cfg)
	if err != nil {
		return migrate.Report{}, err
	}
	defer done()
	_, st, rep, err := migrate.RestoreCopy(ctx, backupDir, d)
	abort := func(err error) (migrate.Report, error) {
		rep.Result = "aborted"
		rep.Problems = append(rep.Problems, err.Error())
		if !rep.Copying {
			// Nothing was copied: only what openDestination created (a new
			// bbolt file) is removed; existing state is left as it was.
			d.Backend.Close()
			d.Discard(ctx)
			return rep, err
		}
		migrate.Wipe(ctx, d.Backend)
		if st != nil {
			st.Close()
		} else {
			d.Backend.Close()
		}
		d.Discard(ctx)
		os.RemoveAll(filepath.Join(d.StateDir, "blobs"))
		return rep, err
	}
	if err != nil {
		return abort(err)
	}
	problems, n, err := validator(st)
	rep.Records = n
	if err != nil {
		return abort(err)
	}
	if len(problems) > 0 {
		rep.Problems = append(rep.Problems, problems...)
		return abort(errors.New("the restored state failed validation"))
	}
	err = st.Update(func(tx *store.Tx) error {
		gen, err := tx.BeginRestoreGeneration(store.RestorePoint{RestoreID: rep.RestoreID, BackupID: m.BackupID, SnapshotAt: m.SnapshotAt, JournalHead: m.JournalHead})
		if err != nil {
			return err
		}
		if st.UsesSealedCustody() {
			cancelled, err := tx.RecoverNativePendingClaims(func(*store.Tx) error { return nil })
			if err != nil {
				return err
			}
			if err := archive.FenceRestoredNativeSegments(tx, cancelled); err != nil {
				return err
			}
		}
		fence, err := action.New(st, nil).FenceRestore(tx, rep.RestoreID)
		if err != nil {
			return err
		}
		fenced, err := api.FenceRestorations(tx, rep.RestoreID)
		if err != nil {
			return err
		}
		rep.Fence = map[string]any{"restore_generation": gen, "actions": fence, "emergency_restorations_fenced": fenced}
		if err := tx.Audit(contract.AuditEntry{Principal: "platform", Operation: "platform.restore", Subject: rep.RestoreID, Outcome: "allowed", Reason: "backup " + m.BackupID}); err != nil {
			return err
		}
		data, _ := json.Marshal(map[string]any{"restore_id": rep.RestoreID, "backup_id": m.BackupID, "snapshot_at": m.SnapshotAt, "restore_generation": gen, "journal_restore_point": m.JournalHead})
		targets, err := targetsOf(tx)
		if err != nil {
			return err
		}
		for _, target := range targets {
			if _, err := tx.AppendEvent(contract.Event{Type: contract.EventPlatformRestored, Target: target, Subject: contract.Subject{Kind: "platform", ID: rep.RestoreID}, Data: data}); err != nil {
				return err
			}
		}
		return nil
	})
	st.Close()
	if err != nil {
		return abort(err)
	}
	rep.Result = "restored"
	rep.DurationMS = time.Since(rep.StartedAt).Milliseconds()
	return rep, nil
}

// targetsOf lists the configured targets.
func targetsOf(tx *store.Tx) ([]string, error) {
	return targets.Names(tx)
}
