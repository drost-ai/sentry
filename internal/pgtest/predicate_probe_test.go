package pgtest

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

// This diagnostic uses disjoint application read/write sets. A relation-wide
// predicate lock can still introduce a false conflict. Run each profile in a
// separate test process because Shared starts one private PostgreSQL server.
func TestPredicateBudgetDisjointTransactions(t *testing.T) {
	if os.Getenv("SENTRY_PGTEST_PREDICATE_PROBE") != "1" {
		t.Skip("explicit lock-granularity diagnostic")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	s := Shared(t)
	db := s.NewDatabase(t)
	open := func() *pgx.Conn {
		c, err := pgx.Connect(ctx, db.OwnerDSN)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { c.Close(context.Background()) })
		return c
	}
	owner := open()
	count, rowsToCreate := 100, 10000
	large := os.Getenv("SENTRY_PGTEST_PREDICATE_PROBE_LARGE") == "1"
	if large {
		count, rowsToCreate = 2048, 262144
	}
	settings := map[string]string{}
	for _, name := range []string{"max_pred_locks_per_transaction", "max_pred_locks_per_relation", "max_pred_locks_per_page"} {
		var value string
		if err := owner.QueryRow(ctx, "SELECT current_setting($1)", name).Scan(&value); err != nil {
			t.Fatal(err)
		}
		settings[name] = value
	}
	if _, err := owner.Exec(ctx, fmt.Sprintf(`CREATE TABLE entries (bucket text,key bytea,value bytea,PRIMARY KEY(bucket,key)); INSERT INTO entries VALUES ('writes','a','0'),('writes','b','0'); INSERT INTO entries SELECT 'reads',convert_to(lpad(i::text,8,'0'),'UTF8'),convert_to(repeat(md5(i::text),16),'UTF8') FROM generate_series(0,%d) i; ANALYZE entries`, rowsToCreate-1)); err != nil {
		t.Fatal(err)
	}
	a, b := open(), open()
	ta, err := a.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.Serializable})
	if err != nil {
		t.Fatal(err)
	}
	defer ta.Rollback(context.Background())
	tb, err := b.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.Serializable})
	if err != nil {
		t.Fatal(err)
	}
	defer tb.Rollback(context.Background())
	for i, tx := range []pgx.Tx{ta, tb} {
		keys := make([][]byte, count)
		for j := range keys {
			keys[j] = []byte(fmt.Sprintf("%08d", j*100+i*50))
		}
		var n int
		if err := tx.QueryRow(ctx, "SELECT count(*) FROM entries WHERE bucket='reads' AND key=ANY($1::bytea[])", keys).Scan(&n); err != nil || n != count {
			t.Fatalf("disjoint read %d: %d %v", i, n, err)
		}
	}
	locks := map[string]int{}
	rows, err := owner.Query(ctx, "SELECT locktype,count(*) FROM pg_locks WHERE relation='entries'::regclass AND mode='SIReadLock' AND pid=ANY($1::int[]) GROUP BY locktype", []int32{int32(a.PgConn().PID()), int32(b.PgConn().PID())})
	if err != nil {
		t.Fatal(err)
	}
	for rows.Next() {
		var k string
		var n int
		if err := rows.Scan(&k, &n); err != nil {
			t.Fatal(err)
		}
		locks[k] = n
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	errs := make([]error, 2)
	_, errs[0] = ta.Exec(ctx, "UPDATE entries SET value='1' WHERE bucket='writes' AND key='a'")
	_, errs[1] = tb.Exec(ctx, "UPDATE entries SET value='1' WHERE bucket='writes' AND key='b'")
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
	raw, _ := json.Marshal(map[string]any{"profile": os.Getenv("SENTRY_PGTEST_PREDICATE_PROFILE"), "locks_after_reads": locks, "serialization_aborts": aborted, "logical_read_write_sets_disjoint": true, "settings": settings, "read_rows_per_transaction": count, "fixture_rows": rowsToCreate})
	t.Log(string(raw))
	if os.Getenv("SENTRY_PGTEST_PREDICATE_PROFILE") == "indexed" || os.Getenv("SENTRY_PGTEST_PREDICATE_PROFILE") == "precise" || (os.Getenv("SENTRY_PGTEST_PREDICATE_PROFILE") == "expanded" && !large) {
		if locks["relation"] != 0 || aborted != 0 {
			t.Fatal("expanded profile did not isolate disjoint sets")
		}
	} else if locks["relation"] != 2 || aborted == 0 {
		t.Fatal("default relation-lock conflict was not reproduced")
	}
}
