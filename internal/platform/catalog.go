package platform

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"strings"
	"time"

	"github.com/drost-ai/sentry/internal/catalog"
	"github.com/drost-ai/sentry/internal/catalog/pgcat"
	"github.com/drost-ai/sentry/internal/contract"
	"github.com/drost-ai/sentry/internal/detect"
	"github.com/drost-ai/sentry/internal/pgprofile"
	"github.com/drost-ai/sentry/internal/store"
)

// CatalogConfig (E03) selects the catalog backend. Absent, or backend
// "bbolt", keeps the local profile's catalog.db in state_dir. Blob files
// stay in state_dir/blobs on this host with either backend.
type CatalogConfig struct {
	Backend    string            `json:"backend"`
	PostgreSQL *PostgreSQLConfig `json:"postgresql,omitempty"`
}

// PostgreSQLConfig configures the PostgreSQL catalog. dsn_file is an
// owner-only secret file holding the runtime role's connection string; the
// configuration never holds it. The schema is created and migrated by the
// schema owner (sentry-platform migrate-catalog), never by the runtime.
type PostgreSQLConfig struct {
	DSNFile string `json:"dsn_file"`
	Schema  string `json:"schema"`
	// AllowInsecureLocal permits an unverified connection to a Unix socket
	// or loopback server (local and test profiles only).
	AllowInsecureLocal         bool   `json:"allow_insecure_local,omitempty"`
	BackupSourceScan           string `json:"backup_source_scan,omitempty"`
	MaxConns                   int    `json:"max_conns,omitempty"`
	ExperimentalWriterLanes    int    `json:"experimental_writer_lanes,omitempty"`
	ExperimentalIngestPriority bool   `json:"experimental_ingest_priority,omitempty"`
}

func (c *CatalogConfig) validate() error {
	switch c.Backend {
	case "bbolt":
		if c.PostgreSQL != nil {
			return errors.New("catalog.postgresql is only valid with backend postgresql")
		}
	case "postgresql":
		p := c.PostgreSQL
		if p == nil || p.DSNFile == "" || !pgcat.ValidSchema(p.Schema) {
			return errors.New("catalog.postgresql needs dsn_file and a schema name ([a-z][a-z0-9_]{0,62})")
		}
		if p.BackupSourceScan != "" && p.BackupSourceScan != pgprofile.MaterializedBackupV1 {
			return errors.New("invalid catalog.postgresql.backup_source_scan policy")
		}
		if p.ExperimentalWriterLanes != 0 && p.ExperimentalWriterLanes != 1 && p.ExperimentalWriterLanes != 3 {
			return errors.New("catalog.postgresql.experimental_writer_lanes must be 0, 1 or 3")
		}
		if p.ExperimentalWriterLanes == 3 && p.MaxConns > 0 && p.MaxConns < 4 {
			return errors.New("three writer lanes require max_conns >= 4 (or 0 for the default)")
		}
		if p.ExperimentalWriterLanes == 3 && p.ExperimentalIngestPriority {
			return errors.New("experimental_ingest_priority requires one writer")
		}
		if p.MaxConns < 0 || p.MaxConns > 64 {
			return errors.New("catalog.postgresql.max_conns must be within 0-64")
		}
	default:
		return fmt.Errorf("catalog.backend must be bbolt or postgresql")
	}
	return nil
}

// ReadSecretFile reads a one-line secret from an owner-only file.
func ReadSecretFile(path string) (string, error) {
	info, err := os.Stat(path)
	if err != nil {
		return "", err
	}
	if info.Mode().Perm()&0o077 != 0 {
		return "", fmt.Errorf("%s must not be readable by group or others", path)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	v := strings.TrimSpace(string(data))
	if v == "" {
		return "", fmt.Errorf("%s is empty", path)
	}
	return v, nil
}

// openCatalog opens the configured backend (nil: the store opens bbolt).
func openCatalog(cfg *Config, logger *slog.Logger) (catalog.Backend, error) {
	if cfg.Catalog == nil || cfg.Catalog.Backend == "bbolt" {
		return nil, nil
	}
	p := cfg.Catalog.PostgreSQL
	dsn, err := ReadSecretFile(cfg.Path(p.DSNFile))
	if err != nil {
		return nil, fmt.Errorf("catalog dsn_file: %w", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	return pgcat.Open(ctx, pgcat.Options{DSN: dsn, Schema: p.Schema, AllowInsecureLocal: p.AllowInsecureLocal, MaxConns: int32(p.MaxConns), ExperimentalWriterLanes: p.ExperimentalWriterLanes, ExperimentalIngestPriority: p.ExperimentalIngestPriority || cfg.groupedCustodyRuntime(), MaterializedBackupScan: p.BackupSourceScan == pgprofile.MaterializedBackupV1, Owner: "sentry-platform/" + cfg.Installation, Log: logger})
}

// protectedConsumers are the platform's journal consumers whose
// checkpoints pruning never passes.
var protectedConsumers = []string{detect.CheckpointName}

// OpenStore opens the platform's store with its configured catalog.
func OpenStore(cfg *Config, logger *slog.Logger) (*store.Store, error) {
	if err := cfg.validateCustodyRuntime(); err != nil {
		return nil, err
	}
	if logger == nil {
		logger = slog.Default()
	}
	journal := store.JournalLimits{}
	if cfg.Metadata != nil {
		journal = cfg.Metadata.Journal
	}
	bootstrapID := ""
	if cfg.CatalogBootstrapFile != "" {
		file := cfg.Path(cfg.CatalogBootstrapFile)
		info, err := os.Lstat(file)
		if err != nil {
			return nil, err
		}
		if !info.Mode().IsRegular() || info.Mode().Perm()&0077 != 0 {
			return nil, errors.New("bootstrap identity file must be an owner-only regular file")
		}
		data, err := os.ReadFile(file)
		if err != nil {
			return nil, err
		}
		bootstrapID = strings.TrimSpace(string(data))
		if !contract.ValidID("ct", bootstrapID) {
			return nil, errors.New("invalid bootstrap catalog identity file")
		}
	}
	st, err := store.Open(store.Options{BootstrapCatalogID: bootstrapID, ExperimentalGroupedHTTP: cfg.ExperimentalGroupedHTTP, ExperimentalScopedNativeReads: cfg.ExperimentalScopedNativeReads || cfg.CustodyRuntime == SealedCustodyV1, Faults: cfg.StoreFaults, ExperimentalSharedPayloads: cfg.ExperimentalSharedPayloads, Dir: cfg.Path(cfg.StateDir), KeyFile: cfg.Path(cfg.KeyFile), Installation: cfg.Installation, JournalRetention: cfg.JournalRetention, JournalLimits: journal,
		ProtectedConsumers: protectedConsumers, CatalogFactory: func() (catalog.Backend, error) { return openCatalog(cfg, logger) }, Clock: cfg.Clock})
	if err != nil {
		return nil, err
	}
	required, checkErr := st.SealedCustodyRequired()
	if checkErr != nil || required && cfg.CustodyRuntime != SealedCustodyV1 {
		st.Close()
		if checkErr != nil {
			return nil, checkErr
		}
		return nil, errors.New("sealed-group custody runtime is not enabled by this build")
	}
	if cfg.GroupRetention != nil {
		if err := st.ConfigureEvidenceGroups(*cfg.GroupRetention); err != nil {
			st.Close()
			return nil, err
		}
	}
	return st, nil
}

// MigrateCatalog creates or upgrades the PostgreSQL catalog schema as the
// schema owner (ownerDSNFile: an owner-only file with the schema owner's
// connection string) and grants the runtime role data access only.
func MigrateCatalog(cfg *Config, ownerDSNFile, runtimeRole string) (pgcat.MigrationReport, error) {
	if cfg.Catalog == nil || cfg.Catalog.Backend != "postgresql" {
		return pgcat.MigrationReport{}, errors.New("the configuration does not select a postgresql catalog")
	}
	dsn, err := ReadSecretFile(ownerDSNFile)
	if err != nil {
		return pgcat.MigrationReport{}, fmt.Errorf("owner dsn file: %w", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	return pgcat.Migrate(ctx, pgcat.MigrateOptions{OwnerDSN: dsn, Schema: cfg.Catalog.PostgreSQL.Schema, RuntimeRole: runtimeRole, AllowInsecureLocal: cfg.Catalog.PostgreSQL.AllowInsecureLocal})
}

// InspectCatalog checks the owner's target without opening the runtime catalog
// or modifying its ownership. It is safe while the old platform is serving.
func InspectCatalog(cfg *Config, ownerDSNFile, runtimeRole string) (pgcat.Inspection, error) {
	if cfg.Catalog == nil || cfg.Catalog.Backend != "postgresql" || cfg.Catalog.PostgreSQL == nil {
		return pgcat.Inspection{}, errors.New("the configuration does not select a postgresql catalog")
	}
	dsn, err := ReadSecretFile(ownerDSNFile)
	if err != nil {
		return pgcat.Inspection{}, fmt.Errorf("owner dsn file: %w", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	runtimeDSN, err := ReadSecretFile(cfg.Path(cfg.Catalog.PostgreSQL.DSNFile))
	if err != nil {
		return pgcat.Inspection{}, fmt.Errorf("runtime dsn file: %w", err)
	}
	return pgcat.InspectBinding(ctx, pgcat.MigrateOptions{OwnerDSN: dsn, Schema: cfg.Catalog.PostgreSQL.Schema, RuntimeRole: runtimeRole, AllowInsecureLocal: cfg.Catalog.PostgreSQL.AllowInsecureLocal}, runtimeDSN)
}
