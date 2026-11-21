package localctl

import (
	"errors"
	"fmt"
	"io"
	"os"
	"regexp"

	"github.com/drost-ai/sentry/internal/pgprofile"
)

// CatalogProfile (E03) selects the platform's catalog backend. Absent, or
// backend "bbolt", keeps catalog.db in the platform state directory.
//
// A PostgreSQL catalog uses a database the operator provides: the profile
// references two owner-only secret files, each holding a connection
// string. The profile never holds the values, and drostctl never prints
// them. runtime_dsn_file is the platform's runtime role; owner_dsn_file is
// the schema owner that apply uses to create or migrate the schema
// (sentry-platform migrate-catalog). The two roles must differ.
type CatalogProfile struct {
	Backend    string             `json:"backend"`
	PostgreSQL *PostgreSQLProfile `json:"postgresql,omitempty"`
}

// PostgreSQLProfile references an operator-provided PostgreSQL database.
type PostgreSQLProfile struct {
	Schema         string `json:"schema"`
	RuntimeRole    string `json:"runtime_role"`
	RuntimeDSNFile string `json:"runtime_dsn_file"`
	OwnerDSNFile   string `json:"owner_dsn_file"`
	// AllowInsecureLocal permits an unverified connection to a Unix socket
	// or loopback server; any other server needs sslmode=verify-full.
	AllowInsecureLocal bool `json:"allow_insecure_local,omitempty"`
	// Compose (compose profiles, E03) runs PostgreSQL 17 as a service of
	// the project: apply generates the roles' passwords and connection
	// strings (no DSN files are referenced), and the platform reaches it
	// over the project's private socket volume.
	Compose bool `json:"compose,omitempty"`
	// ResourceProfile sizes a compose-managed PostgreSQL with one of the
	// declared profiles Sentry is qualified on (internal/pgprofile), for
	// example capacity-4c8g-v2. Empty keeps the server's own settings. An
	// external database is sized by its operator.
	ResourceProfile string `json:"resource_profile,omitempty"`
	// BackupSourceScan opts the managed database into a versioned backup policy.
	BackupSourceScan string `json:"backup_source_scan,omitempty"`
}

var pgName = regexp.MustCompile(`^[a-z][a-z0-9_]{0,62}$`)

func (p *Profile) postgres() *PostgreSQLProfile {
	if p.Catalog == nil || p.Catalog.Backend != "postgresql" {
		return nil
	}
	return p.Catalog.PostgreSQL
}

func (p *Profile) validateCatalog() []error {
	c := p.Catalog
	if c == nil {
		return nil
	}
	switch c.Backend {
	case "bbolt":
		if c.PostgreSQL != nil {
			return []error{errors.New("catalog.postgresql is only valid with backend postgresql")}
		}
		return nil
	case "postgresql":
	default:
		return []error{errors.New("catalog.backend must be bbolt or postgresql")}
	}
	pg := c.PostgreSQL
	if pg == nil {
		return []error{errors.New("catalog.postgresql is required with backend postgresql")}
	}
	var errs []error
	if pg.BackupSourceScan != "" && (!pg.Compose || pg.BackupSourceScan != pgprofile.MaterializedBackupV1) {
		errs = append(errs, errors.New("catalog.postgresql.backup_source_scan must be materialized-flat-v1 on a compose-managed catalog"))
	}
	if !pgName.MatchString(pg.Schema) || !pgName.MatchString(pg.RuntimeRole) {
		errs = append(errs, errors.New("catalog.postgresql.schema and runtime_role must match [a-z][a-z0-9_]{0,62}"))
	}
	switch {
	case pg.Compose:
		if p.Mode != ModeCompose {
			errs = append(errs, errors.New("catalog.postgresql.compose is only valid in compose profiles"))
		}
		if pg.RuntimeDSNFile != "" || pg.OwnerDSNFile != "" {
			errs = append(errs, errors.New("a compose-managed catalog has generated credentials; remove runtime_dsn_file and owner_dsn_file"))
		}
		if pg.RuntimeRole == composePGOwner {
			errs = append(errs, errors.New("the runtime role must differ from the schema owner"))
		}
		if !pgprofile.Known(pg.ResourceProfile) {
			errs = append(errs, fmt.Errorf("catalog.postgresql.resource_profile must be one of %v", pgprofile.Names))
		}
	case pg.ResourceProfile != "":
		errs = append(errs, errors.New("catalog.postgresql.resource_profile applies only to a compose-managed catalog; size an external database on its server"))
	case p.Mode == ModeCompose:
		errs = append(errs, errors.New("a compose profile uses a compose-managed catalog (catalog.postgresql.compose: true); an external database is configured in native profiles"))
	case pg.RuntimeDSNFile == "" || pg.OwnerDSNFile == "" || pg.RuntimeDSNFile == pg.OwnerDSNFile:
		errs = append(errs, errors.New("catalog.postgresql needs separate runtime_dsn_file and owner_dsn_file"))
	}
	return errs
}

// checkSecretFile verifies a referenced secret file exists, is a regular
// file and is not readable by group or others. It never reads it into
// output.
func checkSecretFile(name, path string) error {
	info, err := os.Stat(path)
	if err != nil {
		return fmt.Errorf("%s %s: %w", name, path, err)
	}
	if !info.Mode().IsRegular() || info.Mode().Perm()&0o077 != 0 {
		return fmt.Errorf("%s %s must be a regular file readable only by its owner (mode 0600)", name, path)
	}
	return nil
}

// catalogPreflight checks the PostgreSQL secret references before apply
// changes anything.
func (p *Profile) catalogPreflight() error {
	pg := p.postgres()
	if pg == nil || pg.Compose {
		return nil
	}
	return errors.Join(checkSecretFile("catalog.postgresql.runtime_dsn_file", p.Resolve(pg.RuntimeDSNFile)),
		checkSecretFile("catalog.postgresql.owner_dsn_file", p.Resolve(pg.OwnerDSNFile)))
}

// platformCatalogConfig is the platform configuration's catalog section.
func (p *Profile) platformCatalogConfig() map[string]any {
	pg := p.postgres()
	if pg == nil {
		return nil
	}
	c := map[string]any{"dsn_file": p.Resolve(pg.RuntimeDSNFile), "schema": pg.Schema}
	if pg.AllowInsecureLocal {
		c["allow_insecure_local"] = true
	}
	if pg.Compose {
		// The project's private socket: a local connection.
		c = map[string]any{"dsn_file": "../secrets/platform/pg-runtime.dsn", "schema": pg.Schema, "allow_insecure_local": true}
	}
	if pg.BackupSourceScan != "" {
		c["backup_source_scan"] = pg.BackupSourceScan
	}
	return map[string]any{"backend": "postgresql", "postgresql": c}
}

// migrateCatalog creates or upgrades the schema as its owner through the
// platform binary (drostctl links no database driver).
func (p *Profile) migrateCatalog(out io.Writer, candidate, planDigest string) error {
	pg := p.postgres()
	if pg == nil || pg.Compose {
		return nil // a compose-managed catalog is migrated at start
	}
	d, err := p.nativeUpgradeDriver(out, candidate)
	if err != nil {
		return err
	}
	_, err = prepareCatalogUpgrade(p, planDigest, d)
	return err
}

// CatalogPlan is the catalog part of a reviewed plan: the backend and its
// secret references (paths, never values).
type CatalogPlan struct {
	Backend        string `json:"backend"`
	Schema         string `json:"schema,omitempty"`
	RuntimeRole    string `json:"runtime_role,omitempty"`
	RuntimeDSNFile string `json:"runtime_dsn_file,omitempty"`
	OwnerDSNFile   string `json:"owner_dsn_file,omitempty"`
	Transport      string `json:"transport,omitempty"`
	Note           string `json:"note"`
}

func (p *Profile) catalogPlan() *CatalogPlan {
	pg := p.postgres()
	if pg == nil {
		return &CatalogPlan{Backend: "bbolt", Note: "catalog.db in the platform state directory (local profile)"}
	}
	transport := "verified TLS required unless the server is local"
	if pg.AllowInsecureLocal {
		transport = "unverified connections allowed to a Unix socket or loopback server only"
	}
	if pg.Compose {
		return &CatalogPlan{Backend: "postgresql", Schema: pg.Schema, RuntimeRole: pg.RuntimeRole, Transport: "the project's private Unix socket volume; no published port",
			Note: "compose-managed " + composePostgresImage + "; data in the project's named volume " + composePGData + " (kept by stop); scram passwords generated by apply; schema migrated at start by the catalog-migrate service (owner credentials only there)"}
	}
	return &CatalogPlan{Backend: "postgresql", Schema: pg.Schema, RuntimeRole: pg.RuntimeRole, RuntimeDSNFile: p.Resolve(pg.RuntimeDSNFile), OwnerDSNFile: p.Resolve(pg.OwnerDSNFile), Transport: transport,
		Note: "operator-provided database; apply migrates the schema as its owner; blob files stay on this host; one platform owns the catalog (advisory lock and generation fence)"}
}
