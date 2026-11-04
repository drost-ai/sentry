package q01bench

import (
	"context"
	"testing"

	"github.com/drost-ai/sentry/internal/pgtest"
	"github.com/jackc/pgx/v5"
)

// Only counts and fixed relation names are returned; no SQL text, evidence
// values, credentials or process command lines enter the diagnostic.
func readPredicateLocks(ctx context.Context, conn *pgx.Conn, schema string) (map[string]int, error) {
	rows, err := conn.Query(ctx, `WITH RECURSIVE family(oid,root,kind) AS (
        SELECT x.oid,x.oid,x.kind FROM (VALUES($1::regclass::oid,'catalog_entries'::text),($2::regclass::oid,'catalog_entries_pkey'::text),(to_regclass($3::text)::oid,'catalog_counters'::text),(to_regclass($4::text)::oid,'catalog_counters_pkey'::text)) x(oid,kind)
        UNION ALL SELECT i.inhrelid,f.root,f.kind FROM pg_inherits i JOIN family f ON i.inhparent=f.oid
    ) SELECT f.kind,l.locktype,f.oid=f.root,count(*) FROM pg_locks l JOIN family f ON f.oid=l.relation
    WHERE l.mode='SIReadLock' AND l.database=(SELECT oid FROM pg_database WHERE datname=current_database()) GROUP BY f.kind,l.locktype,f.oid=f.root`, pgx.Identifier{schema, "catalog_entries"}.Sanitize(), pgx.Identifier{schema, "catalog_entries_pkey"}.Sanitize(), pgx.Identifier{schema, "catalog_counters"}.Sanitize(), pgx.Identifier{schema, "catalog_counters_pkey"}.Sanitize())
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]int{}
	for rows.Next() {
		var relation, kind string
		var n int
		var root bool
		if err := rows.Scan(&relation, &kind, &root, &n); err != nil {
			return nil, err
		}
		out[relation+"/"+kind] += n
		if root {
			out[relation+"/root_"+kind] += n
		}
	}
	return out, rows.Err()
}

func TestPredicateSamplerObservesRealSerializableReadLocks(t *testing.T) {
	db := pgtest.Shared(t).NewDatabase(t)
	conn, err := pgx.Connect(context.Background(), db.OwnerDSN)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close(context.Background())
	// The sampler test owns an otherwise idle catalog-shaped table. A live
	// platform may legitimately abort this broad SERIALIZABLE probe; that
	// would test its conflict handling, not whether the sampler sees locks.
	if _, err := conn.Exec(context.Background(), "CREATE SCHEMA sentry_predicate_probe; CREATE TABLE sentry_predicate_probe.catalog_entries (bucket text, key bytea, value bytea, PRIMARY KEY(bucket,key)); INSERT INTO sentry_predicate_probe.catalog_entries VALUES ('probe','x','y')"); err != nil {
		t.Fatal(err)
	}
	tx, err := conn.BeginTx(context.Background(), pgx.TxOptions{IsoLevel: pgx.Serializable})
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(context.Background())
	// Isolate sampler behavior from the profile's planner preference.
	if _, err := tx.Exec(context.Background(), "SET LOCAL enable_seqscan=on; SET LOCAL enable_indexscan=off; SET LOCAL enable_indexonlyscan=off; SET LOCAL enable_bitmapscan=off"); err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(context.Background(), "SELECT count(*) FROM sentry_predicate_probe.catalog_entries"); err != nil {
		t.Fatal(err)
	}
	observer, err := pgx.Connect(context.Background(), db.OwnerDSN)
	if err != nil {
		t.Fatal(err)
	}
	defer observer.Close(context.Background())
	locks, err := readPredicateLocks(context.Background(), observer, "sentry_predicate_probe")
	if err != nil {
		t.Fatal(err)
	}
	if locks["catalog_entries/relation"] == 0 {
		t.Fatalf("whole-table serializable read absent: %v", locks)
	}
}
