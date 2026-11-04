package pgcat

import (
	"crypto/md5"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"testing"

	"github.com/jackc/pgx/v5"
)

// A bounded plan diagnostic on synthetic private databases. EXPLAIN ANALYZE
// writes run inside transactions that are rolled back after measurement.
func TestBucketQueryPlans(t *testing.T) {
	if os.Getenv("SENTRY_BUCKET_PLAN_PROBE") != "1" {
		t.Skip("explicit query-plan diagnostic")
	}
	for _, partitioned := range []bool{false, true} {
		t.Run(fmt.Sprint(partitioned), func(t *testing.T) {
			_, db := setup(t)
			if partitioned {
				_, db = bucketSetup(t)
			}
			conn, err := pgx.Connect(ctx, db.OwnerDSN)
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close(ctx)
			names := []string{"records", "journal", "record_envelopes", "deletion_intents", "deletion_receipt_ranges", "meta"}
			if _, err := conn.Exec(ctx, `INSERT INTO sentry_cat.catalog_entries SELECT ($1::text[])[1+(i%6)],convert_to(md5(i::text),'UTF8'),convert_to(repeat(md5(i::text),16),'UTF8') FROM generate_series(1,100000) i`, names); err != nil {
				t.Fatal(err)
			}
			var leaves []string
			rows, err := conn.Query(ctx, "SELECT c.relname FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname='sentry_cat' AND c.relkind='r' AND c.relname LIKE 'catalog_entries%'")
			if err != nil {
				t.Fatal(err)
			}
			for rows.Next() {
				var name string
				if err := rows.Scan(&name); err != nil {
					t.Fatal(err)
				}
				leaves = append(leaves, name)
			}
			rows.Close()
			for _, leaf := range leaves {
				if _, err := conn.Exec(ctx, "ANALYZE "+pgx.Identifier{"sentry_cat", leaf}.Sanitize()); err != nil {
					t.Fatal(err)
				}
			}
			buckets := []string{}
			keys := [][]byte{}
			values := [][]byte{}
			readKeys := [][]byte{}
			for i := 1; i <= 256; i++ {
				n := i * 300
				hash := md5.Sum([]byte(fmt.Sprint(n)))
				key := []byte(hex.EncodeToString(hash[:]))
				readKeys = append(readKeys, key)
				buckets = append(buckets, names[i%len(names)])
				mixed := md5.Sum([]byte(fmt.Sprint(n + i%len(names))))
				keys = append(keys, []byte(hex.EncodeToString(mixed[:])))
				values = append(values, []byte("diagnostic"))
			}
			queries := []struct {
				name, sql string
				args      []any
			}{
				{"get_many", "SELECT key,value FROM sentry_cat.catalog_entries WHERE bucket=$1 AND key=ANY($2::bytea[])", []any{"records", readKeys}},
				{"delete_mixed", "DELETE FROM sentry_cat.catalog_entries e USING unnest($1::text[],$2::bytea[]) d(bucket,key) WHERE e.bucket=d.bucket AND e.key=d.key", []any{buckets, keys}},
				{"delete_one_bucket", "DELETE FROM sentry_cat.catalog_entries WHERE bucket=$1 AND key=ANY($2::bytea[])", []any{"records", readKeys}},
				{"upsert_mixed", "INSERT INTO sentry_cat.catalog_entries(bucket,key,value) SELECT * FROM unnest($1::text[],$2::bytea[],$3::bytea[]) ON CONFLICT(bucket,key) DO UPDATE SET value=excluded.value", []any{buckets, keys, values}},
			}
			for _, analyzed := range []bool{false, true} {
				if analyzed {
					if _, err := conn.Exec(ctx, "ANALYZE sentry_cat.catalog_entries"); err != nil {
						t.Fatal(err)
					}
				}
				for _, q := range queries {
					tx, err := conn.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.Serializable})
					if err != nil {
						t.Fatal(err)
					}
					if _, err := tx.Exec(ctx, "SET LOCAL statement_timeout='15s'"); err != nil {
						t.Fatal(err)
					}
					var raw []byte
					err = tx.QueryRow(ctx, "EXPLAIN(ANALYZE,BUFFERS,FORMAT JSON) "+q.sql, q.args...).Scan(&raw)
					tx.Rollback(ctx)
					if err != nil {
						t.Fatal(err)
					}
					var plans []map[string]any
					if err := json.Unmarshal(raw, &plans); err != nil {
						t.Fatal(err)
					}
					types := map[string]int{}
					executed := map[string]bool{}
					var walk func(map[string]any)
					walk = func(n map[string]any) {
						if name, ok := n["Node Type"].(string); ok {
							types[name]++
						}
						if relation, ok := n["Relation Name"].(string); ok {
							if loops, _ := n["Actual Loops"].(float64); loops > 0 {
								executed[relation] = true
							}
						}
						if children, ok := n["Plans"].([]any); ok {
							for _, c := range children {
								walk(c.(map[string]any))
							}
						}
					}
					walk(plans[0]["Plan"].(map[string]any))
					report, _ := json.Marshal(map[string]any{"partitioned": partitioned, "parent_analyzed": analyzed, "operation": q.name, "planning_ms": plans[0]["Planning Time"], "execution_ms": plans[0]["Execution Time"], "node_types": types, "executed_relations": len(executed)})
					t.Log(string(report))
				}
			}
		})
	}
}
