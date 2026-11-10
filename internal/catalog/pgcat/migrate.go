package pgcat

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// migration is one versioned schema step. Its checksum (SHA-256 of the
// statements) is recorded when applied; a database whose recorded checksum
// differs from this binary's is refused.
type migration struct {
	version int
	name    string
	stmts   []string // {{schema}} is replaced by the quoted schema
}

// migrations are applied in order, each in its own transaction under the
// migration fence.
var migrations = []migration{
	{1, "catalog key space", []string{
		`CREATE TABLE {{schema}}.catalog_entries (
			bucket text COLLATE "C" NOT NULL,
			key bytea NOT NULL,
			value bytea NOT NULL,
			PRIMARY KEY (bucket, key))`,
		`CREATE TABLE {{schema}}.catalog_counters (
			bucket text COLLATE "C" PRIMARY KEY,
			value bigint NOT NULL CHECK (value >= 0))`,
		`CREATE TABLE {{schema}}.catalog_owner (
			id int PRIMARY KEY CHECK (id = 1),
			generation bigint NOT NULL,
			owner text NOT NULL,
			acquired_at timestamptz NOT NULL)`,
		`INSERT INTO {{schema}}.catalog_owner VALUES (1, 0, 'none', now())`,
	}},
	{2, "indexed catalog counter reads", []string{
		`CREATE FUNCTION {{schema}}.counter_value(text) RETURNS bigint LANGUAGE SQL STABLE STRICT SECURITY INVOKER SET enable_seqscan=off SET search_path=pg_catalog AS $$SELECT coalesce((SELECT value FROM {{schema}}.catalog_counters WHERE bucket=$1),0)$$`,
		`REVOKE ALL ON FUNCTION {{schema}}.counter_value(text) FROM PUBLIC`,
	}},
	{3, "physically grouped catalog", []string{
		`CREATE TABLE {{schema}}.catalog_group_slots(slot integer PRIMARY KEY CHECK(slot>=0 AND slot<4096),generation bigint NOT NULL DEFAULT 0 CHECK(generation>=0),group_id text UNIQUE)`,
		`CREATE TABLE {{schema}}.catalog_groups(group_id text PRIMARY KEY,slot integer UNIQUE NOT NULL REFERENCES {{schema}}.catalog_group_slots(slot),generation bigint NOT NULL CHECK(generation>0),retired boolean NOT NULL DEFAULT false)`,
		`CREATE TABLE {{schema}}.catalog_group_entries(slot integer NOT NULL,bucket text COLLATE "C" NOT NULL,key bytea NOT NULL,value bytea NOT NULL,PRIMARY KEY(slot,bucket,key)) PARTITION BY LIST(slot)`,
		`CREATE FUNCTION {{schema}}.group_slots_prepare(n integer) RETURNS void LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $body$
		DECLARE i integer;
		BEGIN
		 IF n<1 OR n>4096 THEN RAISE EXCEPTION 'invalid group capacity'; END IF;
		 FOR i IN 0..n-1 LOOP
		  IF NOT EXISTS(SELECT 1 FROM {{schema}}.catalog_group_slots WHERE slot=i) THEN
		   EXECUTE 'CREATE TABLE {{schema}}.group_data_'||i||' PARTITION OF {{schema}}.catalog_group_entries FOR VALUES IN ('||i||')';
		   EXECUTE 'CREATE INDEX ON {{schema}}.group_data_'||i||'(key,bucket)';
		   INSERT INTO {{schema}}.catalog_group_slots(slot) VALUES(i);
		  END IF;
		 END LOOP;
		END $body$`,
		`CREATE FUNCTION {{schema}}.group_slot_drop(g text) RETURNS void LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $body$
		DECLARE s integer; generation_id bigint; is_retired boolean; slot_group text; slot_generation bigint;
		BEGIN
		 SELECT slot,generation,retired INTO s,generation_id,is_retired FROM {{schema}}.catalog_groups WHERE group_id=g FOR UPDATE;
		 IF NOT FOUND THEN RETURN; END IF;
		 IF NOT is_retired THEN RAISE EXCEPTION 'group is active'; END IF;
		 SELECT group_id,generation INTO slot_group,slot_generation FROM {{schema}}.catalog_group_slots WHERE slot=s FOR UPDATE;
		 IF slot_group IS DISTINCT FROM g OR slot_generation<>generation_id THEN RAISE EXCEPTION 'group slot was replaced'; END IF;
		 EXECUTE 'TRUNCATE TABLE {{schema}}.group_data_'||s;
		 DELETE FROM {{schema}}.catalog_groups WHERE group_id=g;
		 UPDATE {{schema}}.catalog_group_slots SET group_id=NULL WHERE slot=s;
		END $body$`,
		`REVOKE ALL ON FUNCTION {{schema}}.group_slots_prepare(integer) FROM PUBLIC`,
		`REVOKE ALL ON FUNCTION {{schema}}.group_slot_drop(text) FROM PUBLIC`,
	}},
	{4, "indexed group namespaces", []string{
		`ALTER TABLE {{schema}}.catalog_groups ADD COLUMN buckets text[] NOT NULL DEFAULT '{}'`,
		`UPDATE {{schema}}.catalog_groups g SET buckets=coalesce((SELECT array_agg(DISTINCT e.bucket ORDER BY e.bucket) FROM {{schema}}.catalog_group_entries e WHERE e.slot=g.slot),'{}')`,
	}},
	{5, "constant-cost native allocation accounting", []string{
		`CREATE TABLE {{schema}}.catalog_group_allocation(id integer PRIMARY KEY CHECK(id=1),allocated integer NOT NULL CHECK(allocated>=0 AND allocated<=4096))`,
		`INSERT INTO {{schema}}.catalog_group_allocation SELECT 1,count(*) FROM {{schema}}.catalog_groups`,
		`CREATE FUNCTION {{schema}}.group_allocation_changed() RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $body$
        BEGIN
          IF TG_OP='INSERT' THEN
            UPDATE {{schema}}.catalog_group_allocation SET allocated=allocated+1 WHERE id=1;
          ELSE
            UPDATE {{schema}}.catalog_group_allocation SET allocated=allocated-1 WHERE id=1;
          END IF;
          IF NOT FOUND THEN RAISE EXCEPTION 'group allocation accounting missing'; END IF;
          RETURN NULL;
        END $body$`,
		`REVOKE ALL ON FUNCTION {{schema}}.group_allocation_changed() FROM PUBLIC`,
		`CREATE TRIGGER group_allocation_changed AFTER INSERT OR DELETE ON {{schema}}.catalog_groups FOR EACH ROW EXECUTE FUNCTION {{schema}}.group_allocation_changed()`,
	}},
	{6, "fenced native record-key membership", []string{
		`ALTER TABLE {{schema}}.catalog_groups ADD COLUMN key_revision bigint NOT NULL DEFAULT 0 CHECK(key_revision>=0),ADD COLUMN key_filter_head bytea`,
		`CREATE FUNCTION {{schema}}.group_keys_inserted() RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $body$ BEGIN
 UPDATE {{schema}}.catalog_groups SET key_revision=key_revision+1,key_filter_head=NULL,buckets=CASE WHEN 'records'=ANY(buckets) THEN buckets ELSE array_append(buckets,'records') END WHERE slot IN (SELECT DISTINCT slot FROM new_rows WHERE bucket='records'); RETURN NULL; END $body$`,
		`CREATE FUNCTION {{schema}}.group_keys_deleted() RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $body$ BEGIN
 UPDATE {{schema}}.catalog_groups SET key_revision=key_revision+1,key_filter_head=NULL,buckets=CASE WHEN 'records'=ANY(buckets) THEN buckets ELSE array_append(buckets,'records') END WHERE slot IN (SELECT DISTINCT slot FROM old_rows WHERE bucket='records'); RETURN NULL; END $body$`,
		`CREATE FUNCTION {{schema}}.group_keys_updated() RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $body$ BEGIN
 UPDATE {{schema}}.catalog_groups SET key_revision=key_revision+1,key_filter_head=NULL,buckets=CASE WHEN 'records'=ANY(buckets) THEN buckets ELSE array_append(buckets,'records') END WHERE slot IN (
 SELECT DISTINCT slot FROM (
 (SELECT slot,bucket,key FROM new_rows EXCEPT SELECT slot,bucket,key FROM old_rows)
 UNION ALL (SELECT slot,bucket,key FROM old_rows EXCEPT SELECT slot,bucket,key FROM new_rows)
 ) changed WHERE bucket='records'); RETURN NULL; END $body$`,
		`REVOKE ALL ON FUNCTION {{schema}}.group_keys_inserted(),{{schema}}.group_keys_deleted(),{{schema}}.group_keys_updated() FROM PUBLIC`,
		`CREATE FUNCTION {{schema}}.group_key_triggers(t text) RETURNS void LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $body$ BEGIN
 EXECUTE 'CREATE TRIGGER group_keys_inserted AFTER INSERT ON {{schema}}.'||quote_ident(t)||' REFERENCING NEW TABLE AS new_rows FOR EACH STATEMENT EXECUTE FUNCTION {{schema}}.group_keys_inserted()';
 EXECUTE 'CREATE TRIGGER group_keys_deleted AFTER DELETE ON {{schema}}.'||quote_ident(t)||' REFERENCING OLD TABLE AS old_rows FOR EACH STATEMENT EXECUTE FUNCTION {{schema}}.group_keys_deleted()';
 EXECUTE 'CREATE TRIGGER group_keys_updated AFTER UPDATE ON {{schema}}.'||quote_ident(t)||' REFERENCING NEW TABLE AS new_rows OLD TABLE AS old_rows FOR EACH STATEMENT EXECUTE FUNCTION {{schema}}.group_keys_updated()';
 END $body$`,
		`REVOKE ALL ON FUNCTION {{schema}}.group_key_triggers(text) FROM PUBLIC`,
		`SELECT {{schema}}.group_key_triggers('catalog_group_entries')`,
		`DO $body$ DECLARE s integer; BEGIN FOR s IN SELECT slot FROM {{schema}}.catalog_group_slots LOOP PERFORM {{schema}}.group_key_triggers('group_data_'||s); END LOOP; END $body$`,
		`CREATE OR REPLACE FUNCTION {{schema}}.group_slots_prepare(n integer) RETURNS void LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $body$
 DECLARE i integer;
 BEGIN
  IF n<1 OR n>4096 THEN RAISE EXCEPTION 'invalid group capacity'; END IF;
  FOR i IN 0..n-1 LOOP
   IF NOT EXISTS(SELECT 1 FROM {{schema}}.catalog_group_slots WHERE slot=i) THEN
    EXECUTE 'CREATE TABLE {{schema}}.group_data_'||i||' PARTITION OF {{schema}}.catalog_group_entries FOR VALUES IN ('||i||')';
    EXECUTE 'CREATE INDEX ON {{schema}}.group_data_'||i||'(key,bucket)';
    INSERT INTO {{schema}}.catalog_group_slots(slot) VALUES(i);
    PERFORM {{schema}}.group_key_triggers('group_data_'||i);
   END IF;
  END LOOP;
 END $body$`,
	}},
	{7, "fenced custody identity-key membership", []string{
		`UPDATE {{schema}}.catalog_groups SET key_revision=key_revision+1,key_filter_head=NULL`,
		`CREATE OR REPLACE FUNCTION {{schema}}.group_keys_inserted() RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $body$ BEGIN
 UPDATE {{schema}}.catalog_groups SET key_revision=key_revision+1,key_filter_head=NULL,buckets=ARRAY(SELECT DISTINCT unnest(buckets||ARRAY['records','custody']) ORDER BY 1) WHERE slot IN (SELECT DISTINCT slot FROM new_rows WHERE bucket IN ('records','custody')); RETURN NULL; END $body$`,
		`CREATE OR REPLACE FUNCTION {{schema}}.group_keys_deleted() RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $body$ BEGIN
 UPDATE {{schema}}.catalog_groups SET key_revision=key_revision+1,key_filter_head=NULL WHERE slot IN (SELECT DISTINCT slot FROM old_rows WHERE bucket IN ('records','custody')); RETURN NULL; END $body$`,
		`CREATE OR REPLACE FUNCTION {{schema}}.group_keys_updated() RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $body$ BEGIN
 UPDATE {{schema}}.catalog_groups SET key_revision=key_revision+1,key_filter_head=NULL,buckets=ARRAY(SELECT DISTINCT unnest(buckets||ARRAY['records','custody']) ORDER BY 1) WHERE slot IN (
 SELECT DISTINCT slot FROM (
 (SELECT slot,bucket,key FROM new_rows EXCEPT SELECT slot,bucket,key FROM old_rows)
 UNION ALL (SELECT slot,bucket,key FROM old_rows EXCEPT SELECT slot,bucket,key FROM new_rows)
 ) changed WHERE bucket IN ('records','custody')); RETURN NULL; END $body$`,
	}},
	{8, "fenced pending scan ranges", []string{
		`CREATE OR REPLACE FUNCTION {{schema}}.group_keys_inserted() RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $body$ BEGIN
 UPDATE {{schema}}.catalog_groups SET key_revision=key_revision+1,key_filter_head=NULL,buckets=ARRAY(SELECT DISTINCT unnest(buckets||ARRAY['records','custody','custody_pending']) ORDER BY 1) WHERE slot IN (SELECT DISTINCT slot FROM new_rows WHERE bucket IN ('records','custody','custody_pending')); RETURN NULL; END $body$`,
		`CREATE OR REPLACE FUNCTION {{schema}}.group_keys_updated() RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $body$ BEGIN
 UPDATE {{schema}}.catalog_groups SET key_revision=key_revision+1,key_filter_head=NULL,buckets=ARRAY(SELECT DISTINCT unnest(buckets||ARRAY['records','custody','custody_pending']) ORDER BY 1) WHERE slot IN (
 SELECT DISTINCT slot FROM (
 (SELECT slot,bucket,key FROM new_rows EXCEPT SELECT slot,bucket,key FROM old_rows)
 UNION ALL (SELECT slot,bucket,key FROM old_rows EXCEPT SELECT slot,bucket,key FROM new_rows)
 ) changed WHERE bucket IN ('records','custody','custody_pending')); RETURN NULL; END $body$`,
	}},
	{9, "reader-aware owner handoff protocol", []string{
		// Protocol barrier: pre-v9 binaries cannot reopen after a quiescent upgrade.
		`SELECT 1`,
	}},
	{10, "actual journal-key range protocol", []string{
		`UPDATE {{schema}}.catalog_groups g SET buckets=ARRAY(SELECT DISTINCT unnest(g.buckets||ARRAY['journal']) ORDER BY 1) WHERE EXISTS(SELECT 1 FROM {{schema}}.catalog_group_entries e WHERE e.slot=g.slot AND e.bucket='journal')`,
		`CREATE OR REPLACE FUNCTION {{schema}}.group_keys_inserted() RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $body$ BEGIN
 WITH changed AS (SELECT slot,array_agg(DISTINCT bucket) AS namespaces,bool_or(bucket IN ('records','custody','custody_pending','journal')) AS revise FROM new_rows GROUP BY slot)
 UPDATE {{schema}}.catalog_groups g SET key_revision=key_revision+CASE WHEN c.revise THEN 1 ELSE 0 END,key_filter_head=CASE WHEN c.revise THEN NULL ELSE key_filter_head END,buckets=ARRAY(SELECT DISTINCT unnest(g.buckets||c.namespaces) ORDER BY 1)
 FROM changed c WHERE g.slot=c.slot AND(c.revise OR NOT g.buckets @> c.namespaces); RETURN NULL; END $body$`,
		`CREATE OR REPLACE FUNCTION {{schema}}.group_keys_deleted() RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $body$ BEGIN
 UPDATE {{schema}}.catalog_groups SET key_revision=key_revision+1,key_filter_head=NULL WHERE slot IN(SELECT DISTINCT slot FROM old_rows WHERE bucket IN('records','custody','journal')); RETURN NULL; END $body$`,
		`CREATE OR REPLACE FUNCTION {{schema}}.group_keys_updated() RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $body$ BEGIN
 WITH difference AS ((SELECT slot,bucket,key FROM new_rows EXCEPT SELECT slot,bucket,key FROM old_rows) UNION ALL (SELECT slot,bucket,key FROM old_rows EXCEPT SELECT slot,bucket,key FROM new_rows)),
 changed AS (SELECT slot,bool_or(bucket IN('records','custody','custody_pending','journal')) AS revise FROM difference GROUP BY slot)
 UPDATE {{schema}}.catalog_groups g SET key_revision=key_revision+CASE WHEN c.revise THEN 1 ELSE 0 END,key_filter_head=CASE WHEN c.revise THEN NULL ELSE key_filter_head END,buckets=ARRAY(SELECT DISTINCT unnest(g.buckets||coalesce((SELECT array_agg(DISTINCT bucket) FROM new_rows n WHERE n.slot=g.slot),'{}'::text[])) ORDER BY 1)
 FROM changed c WHERE g.slot=c.slot; RETURN NULL; END $body$`,
	}},
	{11, "authenticated sealed-group custody protocol", []string{
		`ALTER TABLE {{schema}}.catalog_groups ADD COLUMN value_revision bigint NOT NULL DEFAULT 0 CHECK(value_revision>=0)`,
		`CREATE OR REPLACE FUNCTION {{schema}}.group_keys_inserted() RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $body$ BEGIN
 WITH changed AS (SELECT slot,array_agg(DISTINCT bucket) AS namespaces,bool_or(bucket IN ('records','custody','custody_pending','journal')) AS revise,bool_or(bucket='records') AS values_changed FROM new_rows GROUP BY slot)
 UPDATE {{schema}}.catalog_groups g SET key_revision=key_revision+CASE WHEN c.revise THEN 1 ELSE 0 END,value_revision=value_revision+CASE WHEN c.values_changed THEN 1 ELSE 0 END,key_filter_head=CASE WHEN c.revise THEN NULL ELSE key_filter_head END,buckets=ARRAY(SELECT DISTINCT unnest(g.buckets||c.namespaces) ORDER BY 1)
 FROM changed c WHERE g.slot=c.slot AND(c.revise OR NOT g.buckets @> c.namespaces); RETURN NULL; END $body$`,
		`CREATE OR REPLACE FUNCTION {{schema}}.group_keys_deleted() RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $body$ BEGIN
 WITH changed AS (SELECT slot,bool_or(bucket IN('records','custody','journal')) AS revise,bool_or(bucket='records') AS values_changed FROM old_rows GROUP BY slot)
 UPDATE {{schema}}.catalog_groups g SET key_revision=key_revision+CASE WHEN c.revise THEN 1 ELSE 0 END,value_revision=value_revision+CASE WHEN c.values_changed THEN 1 ELSE 0 END,key_filter_head=CASE WHEN c.revise THEN NULL ELSE key_filter_head END
 FROM changed c WHERE g.slot=c.slot AND(c.revise OR c.values_changed); RETURN NULL; END $body$`,
		`CREATE OR REPLACE FUNCTION {{schema}}.group_keys_updated() RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $body$ BEGIN
 WITH difference AS ((SELECT slot,bucket,key FROM new_rows EXCEPT SELECT slot,bucket,key FROM old_rows) UNION ALL (SELECT slot,bucket,key FROM old_rows EXCEPT SELECT slot,bucket,key FROM new_rows)),
 key_changes AS (SELECT slot,bool_or(bucket IN('records','custody','custody_pending','journal')) AS revise FROM difference GROUP BY slot),
 record_changes AS (SELECT DISTINCT slot FROM ((SELECT slot,bucket,key,value FROM new_rows WHERE bucket='records' EXCEPT SELECT slot,bucket,key,value FROM old_rows WHERE bucket='records') UNION ALL (SELECT slot,bucket,key,value FROM old_rows WHERE bucket='records' EXCEPT SELECT slot,bucket,key,value FROM new_rows WHERE bucket='records')) d),
 changed AS (SELECT slot FROM key_changes UNION SELECT slot FROM record_changes)
 UPDATE {{schema}}.catalog_groups g SET key_revision=key_revision+CASE WHEN coalesce(k.revise,false) THEN 1 ELSE 0 END,value_revision=value_revision+CASE WHEN r.slot IS NOT NULL THEN 1 ELSE 0 END,key_filter_head=CASE WHEN coalesce(k.revise,false) THEN NULL ELSE key_filter_head END,buckets=ARRAY(SELECT DISTINCT unnest(g.buckets||coalesce((SELECT array_agg(DISTINCT bucket) FROM new_rows n WHERE n.slot=g.slot),'{}'::text[])) ORDER BY 1)
 FROM changed c LEFT JOIN key_changes k USING(slot) LEFT JOIN record_changes r USING(slot) WHERE g.slot=c.slot; RETURN NULL; END $body$`,
	}},
	{12, "unfinished native assignment proof-lifetime protocol", []string{
		// Protocol fence, like migration9: Store29 retains unfinished native
		// proof after every member detaches. SQL11 readers must refuse before
		// acquiring/changing catalog ownership, not discover Store29 afterward.
		// No table layout changes are needed; the durable version is the fence.
		`SELECT 1`,
	}},
}

// SchemaVersion is the newest catalog schema this binary knows.
var SchemaVersion = migrations[len(migrations)-1].version

func (m migration) checksum() string {
	h := sha256.Sum256([]byte(strings.Join(m.stmts, ";\n")))
	return hex.EncodeToString(h[:])
}

// MigrateOptions configure Migrate.
type MigrateOptions struct {
	// OwnerDSN connects as the schema-owner role (never the runtime role).
	OwnerDSN string
	Schema   string
	// RuntimeRole is granted data access (SELECT, INSERT, UPDATE, DELETE
	// on the catalog tables) and nothing else.
	RuntimeRole        string
	AllowInsecureLocal bool
}

// MigrationReport describes what Migrate did.
type MigrationReport struct {
	Schema  string `json:"schema"`
	From    int    `json:"from_version"`
	To      int    `json:"to_version"`
	Applied []int  `json:"applied"`
}

var roleRE = schemaRE

// Migrate creates or upgrades the catalog schema as the schema owner. It
// holds an exclusive migration fence (a transaction-level advisory lock)
// for each step, refuses a database whose schema is newer than this binary
// or whose applied steps differ from this binary's, and applies each
// missing step in its own transaction: a failed step leaves the schema at
// the previous version.
func Migrate(ctx context.Context, o MigrateOptions) (MigrationReport, error) {
	rep := MigrationReport{Schema: o.Schema, To: SchemaVersion}
	if !ValidSchema(o.Schema) || !roleRE.MatchString(o.RuntimeRole) {
		return rep, errors.New("postgresql catalog: invalid schema or runtime role name")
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
	var owner string
	if err := pool.QueryRow(ctx, "SELECT current_user").Scan(&owner); err != nil {
		return rep, safeError("connect", err)
	}
	if owner == o.RuntimeRole {
		return rep, errors.New("postgresql catalog: the schema owner and the runtime role must be different roles")
	}
	q := quoteIdent(o.Schema)
	// Upgrades cross reader/owner protocol boundaries. Refuse a live runtime
	// before changing any schema step, and hold its owner lease for the entire
	// migration. A stopped old process/all old connections remains required:
	// no instantaneous session scan can fence dormant pre-protocol code.
	var versionTable bool
	if err := pool.QueryRow(ctx, "SELECT to_regclass($1) IS NOT NULL", q+".schema_migrations").Scan(&versionTable); err != nil {
		return rep, safeError("migration preflight", err)
	}
	needsUpgrade := !versionTable
	if versionTable {
		before, err := appliedVersions(ctx, pool, o.Schema)
		if err != nil {
			return rep, err
		}
		if err := compareApplied(before); err != nil {
			return rep, err
		}
		needsUpgrade = len(before) < len(migrations)
	}
	var offline *pgx.Conn
	if needsUpgrade {
		lease, err := pgx.ConnectConfig(ctx, cfg.ConnConfig)
		if err != nil {
			return rep, safeError("offline migration lease", err)
		}
		defer lease.Close(context.Background())
		if _, err := durableCommit(ctx, lease); err != nil {
			return rep, err
		}
		var held bool
		if err := lease.QueryRow(ctx, "SELECT pg_try_advisory_lock($1)", lockKey(o.Schema)).Scan(&held); err != nil {
			return rep, safeError("offline migration lease", err)
		}
		if !held {
			return rep, errors.New("postgresql catalog: stop the old platform before schema migration; its owner lease is active")
		}
		var sessions int
		if err := lease.QueryRow(ctx, `SELECT count(*) FROM pg_stat_activity a WHERE a.datname=current_database() AND a.pid<>pg_backend_pid() AND (a.usename=$1 OR (a.usename<>$2 AND pg_has_role(a.usesysid,(SELECT oid FROM pg_roles WHERE rolname=$1),'MEMBER')))`, o.RuntimeRole, owner).Scan(&sessions); err != nil {
			return rep, safeError("offline reader check", err)
		}
		if sessions != 0 {
			return rep, fmt.Errorf("postgresql catalog: close all old runtime connections before schema migration; %d remain", sessions)
		}
		offline = lease
	}
	fence := lockKey("migrate:" + o.Schema)
	step := func(fn func(pgx.Tx) error) error {
		var tx pgx.Tx
		var err error
		if offline != nil {
			// Lease and mutations must use the same physical session. Losing
			// that session then aborts the step rather than dropping its fence.
			tx, err = offline.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.Serializable})
		} else {
			tx, err = pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.Serializable})
		}
		if err != nil {
			return safeError("migrate", err)
		}
		defer tx.Rollback(context.Background())
		if _, err := tx.Exec(ctx, "SELECT pg_advisory_xact_lock($1)", fence); err != nil {
			return safeError("migration fence", err)
		}
		if err := fn(tx); err != nil {
			return err
		}
		if err := tx.Commit(ctx); err != nil {
			return safeError("migrate", err)
		}
		return nil
	}
	// The schema and the version table.
	if err := step(func(tx pgx.Tx) error {
		var exists bool
		if err := tx.QueryRow(ctx, "SELECT EXISTS (SELECT 1 FROM pg_namespace WHERE nspname = $1)", o.Schema).Scan(&exists); err != nil {
			return safeError("migrate", err)
		}
		if exists {
			var nspOwner string
			if err := tx.QueryRow(ctx, "SELECT pg_get_userbyid(nspowner) FROM pg_namespace WHERE nspname = $1", o.Schema).Scan(&nspOwner); err != nil {
				return safeError("migrate", err)
			}
			if nspOwner != owner {
				return fmt.Errorf("postgresql catalog: schema %s is owned by %s, not by the connecting schema owner", o.Schema, nspOwner)
			}
		}
		for _, s := range []string{
			"CREATE SCHEMA IF NOT EXISTS " + q,
			"REVOKE ALL ON SCHEMA " + q + " FROM PUBLIC",
			"CREATE TABLE IF NOT EXISTS " + q + ".schema_migrations (version int PRIMARY KEY, name text NOT NULL, checksum text NOT NULL, applied_at timestamptz NOT NULL DEFAULT now(), applied_by text NOT NULL DEFAULT current_user)",
		} {
			if _, err := tx.Exec(ctx, s); err != nil {
				return safeError("migrate", err)
			}
		}
		return nil
	}); err != nil {
		return rep, err
	}
	applied, err := appliedVersions(ctx, pool, o.Schema)
	if err != nil {
		return rep, err
	}
	if err := compareApplied(applied); err != nil {
		return rep, err
	}
	rep.From = len(applied)
	for _, m := range migrations {
		if _, done := applied[m.version]; done {
			continue
		}
		m := m
		if err := step(func(tx pgx.Tx) error {
			// Re-check under the fence: another migrator may have applied it.
			var n int
			if err := tx.QueryRow(ctx, "SELECT count(*) FROM "+q+".schema_migrations WHERE version = $1", m.version).Scan(&n); err != nil {
				return safeError("migrate", err)
			}
			if n > 0 {
				return nil
			}
			for _, s := range m.stmts {
				if _, err := tx.Exec(ctx, strings.ReplaceAll(s, "{{schema}}", q)); err != nil {
					return safeError(fmt.Sprintf("migration %d (%s)", m.version, m.name), err)
				}
			}
			_, err := tx.Exec(ctx, "INSERT INTO "+q+".schema_migrations (version, name, checksum) VALUES ($1, $2, $3)", m.version, m.name, m.checksum())
			if err != nil {
				return safeError("migrate", err)
			}
			rep.Applied = append(rep.Applied, m.version)
			return nil
		}); err != nil {
			return rep, err
		}
	}
	// Runtime grants: data access only. The runtime role cannot create,
	// alter, drop or truncate anything in the schema.
	if err := step(func(tx pgx.Tx) error {
		r := quoteIdent(o.RuntimeRole)
		for _, s := range []string{
			"GRANT USAGE ON SCHEMA " + q + " TO " + r,
			"REVOKE CREATE ON SCHEMA " + q + " FROM " + r,
			"REVOKE ALL ON ALL TABLES IN SCHEMA " + q + " FROM " + r,
			"REVOKE INSERT(key_revision,value_revision),UPDATE(key_revision,value_revision) ON " + q + ".catalog_groups FROM " + r,
			"GRANT SELECT, INSERT, UPDATE, DELETE ON " + q + ".catalog_entries, " + q + ".catalog_counters TO " + r,
			"GRANT SELECT, UPDATE ON " + q + ".catalog_owner TO " + r,
			"GRANT SELECT ON " + q + ".schema_migrations," + q + ".catalog_group_allocation TO " + r,
			"GRANT EXECUTE ON FUNCTION " + q + ".counter_value(text) TO " + r,
			"GRANT SELECT ON " + q + ".catalog_group_slots," + q + ".catalog_groups TO " + r,
			"GRANT INSERT(group_id,slot,generation,retired),UPDATE(retired,buckets,key_filter_head) ON " + q + ".catalog_groups TO " + r,
			"GRANT UPDATE(group_id,generation) ON " + q + ".catalog_group_slots TO " + r,
			"GRANT SELECT,INSERT,UPDATE,DELETE ON " + q + ".catalog_group_entries TO " + r,
			"GRANT EXECUTE ON FUNCTION " + q + ".group_slots_prepare(integer)," + q + ".group_slot_drop(text) TO " + r,
		} {
			if _, err := tx.Exec(ctx, s); err != nil {
				return safeError("grant", err)
			}
		}
		return nil
	}); err != nil {
		return rep, err
	}
	return rep, nil
}

func appliedVersions(ctx context.Context, q interface {
	Query(context.Context, string, ...any) (pgx.Rows, error)
}, schema string) (map[int]string, error) {
	rows, err := q.Query(ctx, "SELECT version, checksum FROM "+quoteIdent(schema)+".schema_migrations ORDER BY version")
	if err != nil {
		return nil, safeError("schema version", err)
	}
	defer rows.Close()
	out := map[int]string{}
	for rows.Next() {
		var v int
		var sum string
		if err := rows.Scan(&v, &sum); err != nil {
			return nil, safeError("schema version", err)
		}
		out[v] = sum
	}
	return out, rows.Err()
}

// compareApplied refuses a database with a step this binary does not know
// (a newer schema) or whose applied step differs from this binary's.
func compareApplied(applied map[int]string) error {
	known := map[int]migration{}
	for _, m := range migrations {
		known[m.version] = m
	}
	for v, sum := range applied {
		m, ok := known[v]
		if !ok {
			return fmt.Errorf("postgresql catalog: schema version %d is newer than this binary supports (%d); refusing to use it", v, SchemaVersion)
		}
		if m.checksum() != sum {
			return fmt.Errorf("postgresql catalog: applied schema step %d differs from this binary's definition; refusing to use it", v)
		}
	}
	return nil
}

func checkSchemaVersion(ctx context.Context, pool *pgxpool.Pool, schema string) error {
	applied, err := appliedVersions(ctx, pool, schema)
	if err != nil {
		var e *Error
		if errors.As(err, &e) && e.Code == "42P01" {
			return fmt.Errorf("postgresql catalog: schema %s is not initialized; run the migration as the schema owner first", schema)
		}
		return err
	}
	if err := compareApplied(applied); err != nil {
		return err
	}
	if len(applied) < len(migrations) {
		return fmt.Errorf("postgresql catalog: schema %s is at version %d; this binary needs %d (run the migration as the schema owner)", schema, len(applied), SchemaVersion)
	}
	return nil
}

// checkRuntimeRole refuses to run as the schema owner or as a role that
// can change the schema.
func checkRuntimeRole(ctx context.Context, pool *pgxpool.Pool, schema string) error {
	var user string
	var super, nspOwner, canCreate bool
	err := pool.QueryRow(ctx, `SELECT current_user, r.rolsuper,
			COALESCE((SELECT pg_get_userbyid(nspowner) = current_user FROM pg_namespace WHERE nspname = $1), false),
			COALESCE(has_schema_privilege(current_user, $1, 'CREATE'), false)
		FROM pg_roles r WHERE r.rolname = current_user`, schema).Scan(&user, &super, &nspOwner, &canCreate)
	if err != nil {
		var pgErr *Error
		if e := safeError("runtime role", err); errors.As(e, &pgErr) && pgErr.Code == "3F000" {
			return fmt.Errorf("postgresql catalog: schema %s does not exist; run the migration first", schema)
		}
		return safeError("runtime role", err)
	}
	switch {
	case super:
		return errors.New("postgresql catalog: the runtime role must not be a superuser")
	case nspOwner:
		return errors.New("postgresql catalog: the runtime role owns the catalog schema; use a separate schema-owner role for migrations")
	case canCreate:
		return errors.New("postgresql catalog: the runtime role can create objects in the catalog schema; revoke CREATE")
	}
	return nil
}

// Managed row triggers own these monotonic mutation fences. This denies direct
// runtime-role rewinds, including inherited grants. It does not establish
// resistance to schema-owner/admin or coordinated catalog rollback.
func checkNativeRevisionPrivileges(ctx context.Context, pool *pgxpool.Pool, schema string) error {
	var canRewrite bool
	err := pool.QueryRow(ctx, `SELECT bool_or(has_column_privilege(current_user,$1,c,p)) FROM unnest(ARRAY['key_revision','value_revision']) c CROSS JOIN unnest(ARRAY['INSERT','UPDATE']) p`, schema+".catalog_groups").Scan(&canRewrite)
	if err != nil {
		return safeError("native revision privileges", err)
	}
	if canRewrite {
		return errors.New("postgresql catalog: runtime role can insert or update native revision fences; rerun catalog migration and revoke inherited revision-column grants")
	}
	return nil
}
