package pgcat

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"

	"github.com/jackc/pgx/v5"
)

// Inspection is a read-only upgrade preflight. It never calls Open, acquires
// ownership, advances a generation, changes grants or executes migration SQL.
// Session/lock observations are hints; Migrate still holds/checks its real fence.
type Inspection struct {
	Installation            string `json:"installation,omitempty"`
	HistorySHA256           string `json:"history_sha256"`
	Schema                  string `json:"schema"`
	Current                 int    `json:"current_version"`
	Supported               int    `json:"supported_version"`
	NeedsMigration          bool   `json:"needs_migration"`
	TargetSHA256            string `json:"target_sha256"`
	CatalogID               string `json:"catalog_id,omitempty"`
	OwnerGeneration         int64  `json:"owner_generation"`
	OwnerLeaseActive        bool   `json:"owner_lease_active"`
	RuntimeSessions         int    `json:"runtime_sessions"`
	RuntimeMetadataReadable bool   `json:"runtime_metadata_readable"`
}

func Inspect(ctx context.Context, o MigrateOptions) (Inspection, error) {
	r := Inspection{Schema: o.Schema, Supported: SchemaVersion}
	if !ValidSchema(o.Schema) || !roleRE.MatchString(o.RuntimeRole) {
		return r, errors.New("postgresql catalog: invalid schema or runtime role name")
	}
	cfg, _, err := parseConfig(o.OwnerDSN, o.AllowInsecureLocal)
	if err != nil {
		return r, err
	}
	conn, err := pgx.ConnectConfig(ctx, cfg.ConnConfig)
	if err != nil {
		return r, safeError("inspect connect", err)
	}
	defer conn.Close(context.Background())
	tx, err := conn.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly})
	if err != nil {
		return r, safeError("inspect transaction", err)
	}
	defer tx.Rollback(context.Background())
	var role string
	if err := tx.QueryRow(ctx, "SELECT current_user").Scan(&role); err != nil {
		return r, safeError("inspect role", err)
	}
	if role == o.RuntimeRole {
		return r, errors.New("postgresql catalog: inspection requires the distinct schema owner, not the runtime role")
	}
	q := quoteIdent(o.Schema)
	var schemaOwner string
	err = tx.QueryRow(ctx, "SELECT pg_get_userbyid(nspowner) FROM pg_namespace WHERE nspname=$1", o.Schema).Scan(&schemaOwner)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return r, safeError("inspect schema ownership", err)
	}
	if err == nil && schemaOwner != role {
		return r, errors.New("postgresql catalog: the inspection connection does not own the selected schema")
	}
	exists := func(table string) (bool, error) {
		var yes bool
		err := tx.QueryRow(ctx, "SELECT to_regclass($1) IS NOT NULL", q+"."+table).Scan(&yes)
		return yes, err
	}
	versioned, err := exists("schema_migrations")
	if err != nil {
		return r, safeError("inspect schema", err)
	}
	if versioned {
		applied, err := appliedVersions(ctx, tx, o.Schema)
		if err != nil {
			return r, err
		}
		if err := compareApplied(applied); err != nil {
			return r, err
		}
		r.Current = len(applied)
	}
	emptyHistory := sha256.Sum256(nil)
	r.HistorySHA256 = hex.EncodeToString(emptyHistory[:])
	r.NeedsMigration = r.Current < SchemaVersion
	ownerTable, err := exists("catalog_owner")
	if err != nil {
		return r, safeError("inspect owner table", err)
	}
	if ownerTable {
		if err := tx.QueryRow(ctx, "SELECT generation FROM "+q+".catalog_owner WHERE id=1").Scan(&r.OwnerGeneration); err != nil {
			return r, safeError("inspect owner", err)
		}
	}
	entries, err := exists("catalog_entries")
	if err != nil {
		return r, safeError("inspect data table", err)
	}
	if entries {
		var id []byte
		err := tx.QueryRow(ctx, "SELECT value FROM "+q+".catalog_entries WHERE bucket='meta' AND key=convert_to('catalog_id','UTF8')").Scan(&id)
		if err != nil && !errors.Is(err, pgx.ErrNoRows) {
			return r, safeError("inspect catalog identity", err)
		}
		r.CatalogID = string(id)
		var installation, history []byte
		for key, dst := range map[string]*[]byte{"installation": &installation, "restore_points": &history} {
			err := tx.QueryRow(ctx, "SELECT value FROM "+q+".catalog_entries WHERE bucket='meta' AND key=convert_to($1,'UTF8')", key).Scan(dst)
			if err != nil && !errors.Is(err, pgx.ErrNoRows) {
				return r, safeError("inspect installation/history", err)
			}
		}
		r.Installation = string(installation)
		hash := sha256.Sum256(history)
		r.HistorySHA256 = hex.EncodeToString(hash[:])
	}
	key := uint64(lockKey(o.Schema))
	if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM pg_locks WHERE locktype='advisory' AND granted AND classid=$1::oid AND objid=$2::oid AND objsubid=1 AND database=(SELECT oid FROM pg_database WHERE datname=current_database()))`, key>>32, key&0xffffffff).Scan(&r.OwnerLeaseActive); err != nil {
		return r, safeError("inspect owner lease", err)
	}
	if err := tx.QueryRow(ctx, `SELECT count(*) FROM pg_stat_activity a WHERE a.datname=current_database() AND a.pid<>pg_backend_pid() AND (a.usename=$1 OR (a.usename<>$2 AND pg_has_role(a.usesysid,(SELECT oid FROM pg_roles WHERE rolname=$1),'MEMBER')))`, o.RuntimeRole, role).Scan(&r.RuntimeSessions); err != nil {
		return r, safeError("inspect runtime sessions", err)
	}
	identity, _ := json.Marshal(struct {
		Host             string
		Port             uint16
		Database, Schema string
	}{cfg.ConnConfig.Host, cfg.ConnConfig.Port, cfg.ConnConfig.Database, o.Schema})
	sum := sha256.Sum256(identity)
	r.TargetSHA256 = hex.EncodeToString(sum[:])
	if err := tx.Commit(ctx); err != nil {
		return r, safeError("inspect commit", err)
	}
	return r, nil
}

// InspectBinding also verifies the runtime credential addresses this exact
// observed live database instance and authenticates as the expected role.
// Neither connection acquires catalog ownership or changes any row.
func InspectBinding(ctx context.Context, o MigrateOptions, runtimeDSN string) (Inspection, error) {
	r, err := Inspect(ctx, o)
	if err != nil {
		return r, err
	}
	owner, _, err := parseConfig(o.OwnerDSN, o.AllowInsecureLocal)
	if err != nil {
		return r, err
	}
	runtime, _, err := parseConfig(runtimeDSN, o.AllowInsecureLocal)
	if err != nil {
		return r, err
	}
	a, b := owner.ConnConfig, runtime.ConnConfig
	ownerConn, err := pgx.ConnectConfig(ctx, a)
	if err != nil {
		return r, safeError("inspect owner binding", err)
	}
	defer ownerConn.Close(context.Background())
	var ownerDatabase, ownerStart string
	var ownerOID uint32
	if err := ownerConn.QueryRow(ctx, "SELECT current_database(),oid,extract(epoch from pg_postmaster_start_time())::text FROM pg_database WHERE datname=current_database()").Scan(&ownerDatabase, &ownerOID, &ownerStart); err != nil {
		return r, safeError("inspect owner endpoint", err)
	}
	conn, err := pgx.ConnectConfig(ctx, b)
	if err != nil {
		return r, safeError("inspect runtime connect", err)
	}
	defer conn.Close(context.Background())
	tx, err := conn.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly})
	if err != nil {
		return r, safeError("inspect runtime transaction", err)
	}
	defer tx.Rollback(context.Background())
	var runtimeDatabase, runtimeStart string
	var runtimeOID uint32
	if err := tx.QueryRow(ctx, "SELECT current_database(),oid,extract(epoch from pg_postmaster_start_time())::text FROM pg_database WHERE datname=current_database()").Scan(&runtimeDatabase, &runtimeOID, &runtimeStart); err != nil {
		return r, safeError("inspect runtime endpoint", err)
	}
	if runtimeDatabase != ownerDatabase || runtimeOID != ownerOID || runtimeStart != ownerStart {
		return r, errors.New("postgresql catalog: owner and runtime credentials address different database instances")
	}
	var role string
	if err := tx.QueryRow(ctx, "SELECT current_user").Scan(&role); err != nil {
		return r, safeError("inspect runtime role", err)
	}
	if role != o.RuntimeRole {
		return r, errors.New("postgresql catalog: runtime credential authenticates as a different role")
	}
	// The owner may need to repair grants on an otherwise current schema.
	// Runtime data privileges are not required to prove the actual DB/user
	// binding, and refusing here would prevent the very grant refresh needed.
	// We still compare metadata whenever it is readable; unexpected SQL errors
	// remain fatal rather than being mistaken for an empty catalog.
	if err := tx.QueryRow(ctx, `SELECT coalesce(bool_or(has_schema_privilege(current_user,n.oid,'USAGE') AND has_table_privilege(current_user,c.oid,'SELECT')),false) FROM pg_namespace n JOIN pg_class c ON c.relnamespace=n.oid WHERE n.nspname=$1 AND c.relname='catalog_entries'`, o.Schema).Scan(&r.RuntimeMetadataReadable); err != nil {
		return r, safeError("inspect runtime privileges", err)
	}
	if !r.RuntimeMetadataReadable {
		if err := tx.Commit(ctx); err != nil {
			return r, safeError("inspect runtime commit", err)
		}
		return r, nil
	}
	var exists bool
	q := quoteIdent(o.Schema)
	if err := tx.QueryRow(ctx, "SELECT to_regclass($1) IS NOT NULL", q+".catalog_entries").Scan(&exists); err != nil {
		return r, safeError("inspect runtime schema", err)
	}
	if exists {
		values := map[string]string{}
		for _, key := range []string{"catalog_id", "installation", "restore_points"} {
			var value []byte
			err := tx.QueryRow(ctx, "SELECT value FROM "+q+".catalog_entries WHERE bucket='meta' AND key=convert_to($1,'UTF8')", key).Scan(&value)
			if err != nil && !errors.Is(err, pgx.ErrNoRows) {
				return r, safeError("inspect runtime identity", err)
			}
			values[key] = string(value)
		}
		h := sha256.Sum256([]byte(values["restore_points"]))
		if values["catalog_id"] != r.CatalogID || values["installation"] != r.Installation || hex.EncodeToString(h[:]) != r.HistorySHA256 {
			return r, errors.New("postgresql catalog: owner/runtime catalog identity or restore history changed during inspection")
		}
	} else if r.CatalogID != "" {
		return r, errors.New("postgresql catalog: runtime connection cannot see the inspected catalog")
	}
	if err := tx.Commit(ctx); err != nil {
		return r, safeError("inspect runtime commit", err)
	}
	return r, nil
}
