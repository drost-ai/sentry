package pgcat

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/drost-ai/sentry/internal/catalog"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

const bucketPartitionCount = 64
const bucketSchemaVersion = 2

var bucketMigration = func() migration {
	stmts := []string{
		// This replaces only the empty table created by Migrate in this same
		// fresh-schema operation. Existing flat schemas are refused beforehand.
		`DROP TABLE {{schema}}.catalog_entries`,
		`CREATE TABLE {{schema}}.catalog_entries (bucket text COLLATE "C" NOT NULL,key bytea NOT NULL,value bytea NOT NULL,PRIMARY KEY(bucket,key)) PARTITION BY HASH(bucket)`,
		`REVOKE ALL ON {{schema}}.catalog_entries FROM PUBLIC`,
	}
	for i := 0; i < bucketPartitionCount; i++ {
		name := fmt.Sprintf("catalog_entries_p%02d", i)
		stmts = append(stmts, fmt.Sprintf("CREATE TABLE {{schema}}.%s PARTITION OF {{schema}}.catalog_entries FOR VALUES WITH (MODULUS %d, REMAINDER %d)", name, bucketPartitionCount, i), "REVOKE ALL ON {{schema}}."+name+" FROM PUBLIC")
	}
	return migration{version: bucketSchemaVersion, name: "experimental catalog bucket partitions", stmts: stmts}
}()

type schemaReader interface {
	Query(context.Context, string, ...any) (pgx.Rows, error)
}

func checkBucketSchema(ctx context.Context, q schemaReader, schema string) error {
	applied, err := appliedVersions(ctx, q, schema)
	if err != nil {
		return err
	}
	if len(migrations) != 1 || len(applied) != 2 || applied[1] != migrations[0].checksum() || applied[2] != bucketMigration.checksum() {
		return errors.New("postgresql catalog: experimental bucket schema/version/checksum mismatch; refusing to use it")
	}
	rows, err := q.Query(ctx, `SELECT p.partstrat::text,pg_get_partkeydef(p.partrelid),count(i.inhrelid) FROM pg_partitioned_table p JOIN pg_class c ON c.oid=p.partrelid JOIN pg_namespace n ON n.oid=c.relnamespace LEFT JOIN pg_inherits i ON i.inhparent=c.oid WHERE n.nspname=$1 AND c.relname='catalog_entries' GROUP BY p.partrelid,p.partstrat`, schema)
	if err != nil {
		return safeError("bucket layout", err)
	}
	defer rows.Close()
	if !rows.Next() {
		return errors.New("postgresql catalog: partitioned catalog parent is absent")
	}
	var strategy, key string
	var children int
	if err := rows.Scan(&strategy, &key, &children); err != nil {
		return safeError("bucket layout", err)
	}
	if strategy != "h" || key != "HASH (bucket)" || children != bucketPartitionCount {
		return errors.New("postgresql catalog: experimental bucket layout differs from its declaration")
	}
	return rows.Err()
}

// migrateBucketPartitions creates only a fresh experimental catalog. The
// session owner lock excludes every runtime for the entire operation; the
// migration fence serializes the DDL. There is no existing-data conversion.
func migrateBucketPartitions(ctx context.Context, o MigrateOptions) (MigrationReport, error) {
	rep := MigrationReport{Schema: o.Schema, To: bucketSchemaVersion}
	if !ValidSchema(o.Schema) || !roleRE.MatchString(o.RuntimeRole) {
		return rep, errors.New("postgresql catalog: invalid schema or runtime role name")
	}
	if len(migrations) != 1 || SchemaVersion != 1 {
		return rep, errors.New("experimental bucket prototype requires the version-1 base schema")
	}
	cfg, _, err := parseConfig(o.OwnerDSN, o.AllowInsecureLocal)
	if err != nil {
		return rep, err
	}
	enforceDurable(cfg, nil)
	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		return rep, safeError("connect", err)
	}
	defer pool.Close()
	conn, err := pool.Acquire(ctx)
	if err != nil {
		return rep, safeError("connect", err)
	}
	defer conn.Release()
	var owner string
	if err := conn.QueryRow(ctx, "SELECT current_user").Scan(&owner); err != nil {
		return rep, safeError("owner", err)
	}
	if owner == o.RuntimeRole {
		return rep, errors.New("postgresql catalog: schema owner and runtime role must differ")
	}
	var got bool
	if err := conn.QueryRow(ctx, "SELECT pg_try_advisory_lock($1)", lockKey(o.Schema)).Scan(&got); err != nil {
		return rep, safeError("migration owner fence", err)
	}
	if !got {
		return rep, catalog.ErrLocked
	}
	defer func() {
		c, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		conn.Exec(c, "SELECT pg_advisory_unlock($1)", lockKey(o.Schema))
	}()
	var exists bool
	var nspOwner string
	if err := conn.QueryRow(ctx, "SELECT EXISTS(SELECT 1 FROM pg_namespace WHERE nspname=$1),coalesce((SELECT pg_get_userbyid(nspowner) FROM pg_namespace WHERE nspname=$1),'')", o.Schema).Scan(&exists, &nspOwner); err != nil {
		return rep, safeError("schema", err)
	}
	if exists {
		if nspOwner != owner {
			return rep, errors.New("postgresql catalog: experimental schema is owned by another role")
		}
		if err := checkBucketSchema(ctx, conn, o.Schema); err != nil {
			return rep, fmt.Errorf("experimental bucket layout requires a fresh schema or an already matching experimental catalog: %w", err)
		}
		rep.From = bucketSchemaVersion
	} else {
		base := o
		base.ExperimentalBucketPartitions = false
		initial, err := Migrate(ctx, base)
		if err != nil {
			return rep, err
		}
		rep.Applied = append(rep.Applied, initial.Applied...)
	}
	tx, err := conn.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.Serializable})
	if err != nil {
		return rep, safeError("bucket migration", err)
	}
	defer tx.Rollback(context.Background())
	if _, err := tx.Exec(ctx, "SELECT pg_advisory_xact_lock($1)", lockKey("migrate:"+o.Schema)); err != nil {
		return rep, safeError("migration fence", err)
	}
	q, r := quoteIdent(o.Schema), quoteIdent(o.RuntimeRole)
	if !exists {
		applied, err := appliedVersions(ctx, tx, o.Schema)
		if err != nil {
			return rep, err
		}
		if len(applied) != 1 || applied[1] != migrations[0].checksum() {
			return rep, errors.New("fresh base schema changed before bucket initialization")
		}
		if _, err := tx.Exec(ctx, "LOCK TABLE "+q+".catalog_entries IN ACCESS EXCLUSIVE MODE"); err != nil {
			return rep, safeError("empty catalog fence", err)
		}
		var count int64
		if err := tx.QueryRow(ctx, "SELECT count(*) FROM "+q+".catalog_entries").Scan(&count); err != nil {
			return rep, safeError("empty catalog check", err)
		}
		if count != 0 {
			return rep, errors.New("fresh catalog acquired records; refusing experimental replacement")
		}
		for _, statement := range bucketMigration.stmts {
			if _, err := tx.Exec(ctx, strings.ReplaceAll(statement, "{{schema}}", q)); err != nil {
				return rep, safeError("bucket migration", err)
			}
		}
		if _, err := tx.Exec(ctx, "INSERT INTO "+q+".schema_migrations(version,name,checksum) VALUES($1,$2,$3)", bucketMigration.version, bucketMigration.name, bucketMigration.checksum()); err != nil {
			return rep, safeError("bucket marker", err)
		}
	} else if err := checkBucketSchema(ctx, tx, o.Schema); err != nil {
		return rep, err
	}
	// Runtime data access is through the parent, never DDL or direct child access.
	for _, statement := range []string{"GRANT USAGE ON SCHEMA " + q + " TO " + r, "REVOKE CREATE ON SCHEMA " + q + " FROM " + r, "REVOKE ALL ON ALL TABLES IN SCHEMA " + q + " FROM " + r, "GRANT SELECT,INSERT,UPDATE,DELETE ON " + q + ".catalog_entries," + q + ".catalog_counters TO " + r, "GRANT SELECT,UPDATE ON " + q + ".catalog_owner TO " + r, "GRANT SELECT ON " + q + ".schema_migrations TO " + r} {
		if _, err := tx.Exec(ctx, statement); err != nil {
			return rep, safeError("bucket runtime grants", err)
		}
	}
	if err := tx.Commit(ctx); err != nil {
		return rep, safeError("bucket commit", err)
	}
	if !exists {
		rep.Applied = append(rep.Applied, bucketSchemaVersion)
	}
	return rep, nil
}
