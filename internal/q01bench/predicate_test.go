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
	rows, err := conn.Query(ctx, `SELECT c.relname,l.locktype,count(*) FROM pg_locks l JOIN pg_class c ON c.oid=l.relation JOIN pg_namespace n ON n.oid=c.relnamespace WHERE l.mode='SIReadLock' AND l.database=(SELECT oid FROM pg_database WHERE datname=current_database()) AND n.nspname=$1 AND c.relname IN ('catalog_entries','catalog_entries_pkey') GROUP BY c.relname,l.locktype`, schema)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]int{}
	for rows.Next() {
		var relation, kind string
		var n int
		if err := rows.Scan(&relation, &kind, &n); err != nil {
			return nil, err
		}
		out[relation+"/"+kind] = n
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
