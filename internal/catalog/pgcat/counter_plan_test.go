package pgcat

import (
	"encoding/json"
	"errors"
	"os"
	"testing"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

// Isolate the catalog's actual counter query on two independent keys.
// A failed case is a false dependency, not a lost-update requirement.
func TestDisjointCounterPredicateLocks(t *testing.T) {
	if os.Getenv("SENTRY_COUNTER_LOCK_PROBE") != "1" {
		t.Skip("explicit counter-lock diagnostic")
	}
	for _, mode := range []string{"default", "index-preferred", "function"} {
		indexed := mode == "index-preferred"
		t.Run(mode, func(t *testing.T) {
			_, db := setup(t)
			openConn := func() *pgx.Conn {
				c, err := pgx.Connect(ctx, db.OwnerDSN)
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { c.Close(ctx) })
				return c
			}
			owner, a, b := openConn(), openConn(), openConn()
			if _, err := owner.Exec(ctx, "INSERT INTO sentry_cat.catalog_counters VALUES('journal',0),('metadata_receipt_generation',0),('audit',0),('journal_value_bytes',0); ANALYZE sentry_cat.catalog_counters"); err != nil {
				t.Fatal(err)
			}
			if _, err := owner.Exec(ctx, `CREATE FUNCTION sentry_cat.counter_probe(text) RETURNS bigint LANGUAGE SQL STABLE SECURITY INVOKER SET enable_seqscan=off AS $$SELECT coalesce((SELECT value FROM sentry_cat.catalog_counters WHERE bucket=$1),0)$$`); err != nil {
				t.Fatal(err)
			}
			ta, err := a.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.Serializable})
			if err != nil {
				t.Fatal(err)
			}
			defer ta.Rollback(ctx)
			tb, err := b.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.Serializable})
			if err != nil {
				t.Fatal(err)
			}
			defer tb.Rollback(ctx)
			keys := []string{"journal", "metadata_receipt_generation"}
			for i, tx := range []pgx.Tx{ta, tb} {
				setting := "on"
				if indexed {
					setting = "off"
				}
				if _, err := tx.Exec(ctx, "SET LOCAL enable_seqscan="+setting); err != nil {
					t.Fatal(err)
				}
				query := "SELECT value FROM sentry_cat.catalog_counters WHERE bucket=$1"
				if mode == "function" {
					query = "SELECT sentry_cat.counter_probe($1)"
				}
				var n int64
				if err := tx.QueryRow(ctx, query, keys[i]).Scan(&n); err != nil || n != 0 {
					t.Fatalf("counter read %d %v", n, err)
				}
			}
			if mode == "function" {
				var setting string
				if err := ta.QueryRow(ctx, "SHOW enable_seqscan").Scan(&setting); err != nil || setting != "on" {
					t.Fatalf("helper changed caller setting: %q %v", setting, err)
				}
			}
			locks := map[string]int{}
			rows, err := owner.Query(ctx, "SELECT c.relname,l.locktype,count(*) FROM pg_locks l JOIN pg_class c ON c.oid=l.relation WHERE l.relation IN ('sentry_cat.catalog_counters'::regclass,'sentry_cat.catalog_counters_pkey'::regclass) AND l.mode='SIReadLock' AND pid=ANY($1::int[]) GROUP BY c.relname,l.locktype", []int32{int32(a.PgConn().PID()), int32(b.PgConn().PID())})
			if err != nil {
				t.Fatal(err)
			}
			for rows.Next() {
				var relation, kind string
				var n int
				if err := rows.Scan(&relation, &kind, &n); err != nil {
					t.Fatal(err)
				}
				locks[relation+"/"+kind] = n
			}
			rows.Close()
			if err := rows.Err(); err != nil {
				t.Fatal(err)
			}
			errs := []error{nil, nil}
			for i, tx := range []pgx.Tx{ta, tb} {
				_, errs[i] = tx.Exec(ctx, "INSERT INTO sentry_cat.catalog_counters(bucket,value) VALUES($1,1) ON CONFLICT(bucket) DO UPDATE SET value=excluded.value", keys[i])
			}
			for i, tx := range []pgx.Tx{ta, tb} {
				if errs[i] == nil {
					errs[i] = tx.Commit(ctx)
				} else {
					tx.Rollback(ctx)
				}
			}
			aborted := 0
			for _, err := range errs {
				if err != nil {
					var pe *pgconn.PgError
					if !errors.As(err, &pe) || pe.Code != "40001" {
						t.Fatal(err)
					}
					aborted++
				}
			}
			raw, _ := json.Marshal(map[string]any{"mode": mode, "index_preferred": indexed, "locks_after_reads": locks, "serialization_aborts": aborted, "logical_keys_independent": true})
			t.Log(string(raw))
			if mode != "default" {
				if aborted != 0 {
					t.Fatal("independent index-selected counters conflicted")
				}
			} else if aborted == 0 {
				t.Fatal("counter relation-lock conflict not reproduced")
			}
		})
	}
}
