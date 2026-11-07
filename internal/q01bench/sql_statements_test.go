package q01bench

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/drost-ai/sentry/internal/pgtest"
	"github.com/jackc/pgx/v5"
)

type statementStats struct {
	QueryID        string  `json:"query_id"`
	Family         string  `json:"family"`
	Query          string  `json:"normalized_query"`
	QuerySHA256    string  `json:"query_sha256"`
	QueryTruncated bool    `json:"query_truncated,omitempty"`
	Calls          int64   `json:"calls"`
	Plans          int64   `json:"plans"`
	PlanMS         float64 `json:"plan_ms"`
	ExecMS         float64 `json:"exec_ms"`
	Rows           int64   `json:"rows"`
	SharedHits     int64   `json:"shared_hits"`
	SharedReads    int64   `json:"shared_reads"`
	WALBytes       float64 `json:"wal_bytes"`
}
type statementSnapshot struct {
	StartedAt  time.Time                 `json:"started_at"`
	EndedAt    time.Time                 `json:"ended_at"`
	Reset      time.Time                 `json:"stats_reset"`
	Dealloc    int64                     `json:"deallocations"`
	Statements map[string]statementStats `json:"statements"`
	Settings   map[string]string         `json:"settings"`
}

func sqlProfileRequested() (bool, error) {
	switch os.Getenv("SENTRY_Q01_SQL_PROFILE") {
	case "", "0":
		return false, nil
	case "1":
		if os.Getenv("SENTRY_PGTEST_SQL_STATEMENTS") != "1" {
			return false, fmt.Errorf("SQL profile requires explicit SENTRY_PGTEST_SQL_STATEMENTS=1")
		}
		return true, nil
	default:
		return false, fmt.Errorf("SENTRY_Q01_SQL_PROFILE must be0or1")
	}
}

func readStatementSnapshot(ctx context.Context, c *pgx.Conn) (statementSnapshot, error) {
	s := statementSnapshot{StartedAt: time.Now().UTC(), Statements: map[string]statementStats{}}
	if err := c.QueryRow(ctx, "SELECT stats_reset,dealloc FROM pg_stat_statements_info").Scan(&s.Reset, &s.Dealloc); err != nil {
		return s, err
	}
	s.Settings = map[string]string{}
	for _, name := range []string{"shared_preload_libraries", "pg_stat_statements.track_planning", "pg_stat_statements.track_utility", "pg_stat_statements.track", "pg_stat_statements.max"} {
		var value string
		if err := c.QueryRow(ctx, "SELECT current_setting($1)", name).Scan(&value); err != nil {
			return s, err
		}
		s.Settings[name] = value
	}
	rows, err := c.Query(ctx, `SELECT queryid::text,query,calls,plans,total_plan_time,total_exec_time,rows,shared_blks_hit,shared_blks_read,wal_bytes::double precision FROM pg_stat_statements WHERE dbid=(SELECT oid FROM pg_database WHERE datname=current_database()) AND userid=(SELECT oid FROM pg_roles WHERE rolname='sentry_runtime') AND toplevel ORDER BY queryid LIMIT 5001`)
	if err != nil {
		return s, err
	}
	defer rows.Close()
	for rows.Next() {
		var r statementStats
		if err := rows.Scan(&r.QueryID, &r.Query, &r.Calls, &r.Plans, &r.PlanMS, &r.ExecMS, &r.Rows, &r.SharedHits, &r.SharedReads, &r.WALBytes); err != nil {
			return s, err
		}
		r.Family = writerQueryClass(r.Query)
		h := sha256.Sum256([]byte(r.Query))
		r.QuerySHA256 = hex.EncodeToString(h[:])
		if len(r.Query) > 64<<10 {
			r.Query = r.Query[:64<<10]
			r.QueryTruncated = true
		}
		s.Statements[r.QueryID] = r
		if len(s.Statements) > 5000 {
			return s, fmt.Errorf("SQL statement profile exceeds5000 rows")
		}
	}
	s.EndedAt = time.Now().UTC()
	return s, rows.Err()
}

func statementDifference(a, b statementSnapshot) map[string]any {
	out := map[string]any{"start": a.EndedAt, "end": b.EndedAt, "complete": false, "scope": "statement completions for this fixture database and sentry_runtime only; includes read and write pools, not writer-only; normalized SQL without parameter values; planning instrumentation adds overhead"}
	if !a.Reset.Equal(b.Reset) || a.Dealloc != b.Dealloc {
		out["error"] = "statement statistics reset or evicted during the window"
		return out
	}
	var rows []statementStats
	for id, r := range b.Statements {
		p := a.Statements[id]
		r.Calls -= p.Calls
		r.Plans -= p.Plans
		r.PlanMS -= p.PlanMS
		r.ExecMS -= p.ExecMS
		r.Rows -= p.Rows
		r.SharedHits -= p.SharedHits
		r.SharedReads -= p.SharedReads
		r.WALBytes -= p.WALBytes
		if r.Calls < 0 || r.Plans < 0 || r.PlanMS < 0 || r.ExecMS < 0 {
			out["error"] = "statement counters moved backwards"
			return out
		}
		if r.Calls > 0 || r.Plans > 0 || r.PlanMS > 0 {
			rows = append(rows, r)
		}
	}
	sort.Slice(rows, func(i, j int) bool { return rows[i].PlanMS+rows[i].ExecMS > rows[j].PlanMS+rows[j].ExecMS })
	out["complete"], out["statements"] = true, rows
	out["settings"] = b.Settings
	return out
}

func (b *bench) sqlSnapshot() statementSnapshot {
	c, err := b.pgConn(b.env.PGServer.SuperDSN(b.env.PG.Name))
	if err != nil {
		b.t.Fatal(err)
	}
	defer c.Close(context.Background())
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	s, err := readStatementSnapshot(ctx, c)
	if err != nil {
		b.t.Fatal("SQL statement profile", err)
	}
	return s
}

func (b *bench) enableSQLProfile() {
	enabled, err := sqlProfileRequested()
	if err != nil {
		b.t.Fatal(err)
	}
	if !enabled {
		return
	}
	if b.env.PG == nil {
		b.t.Fatal("SQL statement profile requires PostgreSQL")
	}
	c, err := b.pgConn(b.env.PGServer.SuperDSN(b.env.PG.Name))
	if err != nil {
		b.t.Fatal(err)
	}
	defer c.Close(context.Background())
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if _, err := c.Exec(ctx, "CREATE EXTENSION IF NOT EXISTS pg_stat_statements"); err != nil {
		b.t.Fatal(err)
	}
	if _, err := readStatementSnapshot(ctx, c); err != nil {
		b.t.Fatal("SQL profile preload unavailable", err)
	}
}

func TestSQLStatementProfileKeepsParametersAndOtherRolesOut(t *testing.T) {
	if os.Getenv("SENTRY_PGTEST_SQL_STATEMENTS") != "1" {
		t.Skip("explicit diagnostic profile")
	}
	srv := pgtest.Shared(t)
	db := srv.NewDatabase(t)
	c, err := pgx.Connect(t.Context(), srv.SuperDSN(db.Name))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close(context.Background())
	if _, err := c.Exec(t.Context(), "CREATE EXTENSION pg_stat_statements"); err != nil {
		t.Fatal(err)
	}
	a, err := readStatementSnapshot(t.Context(), c)
	if err != nil {
		t.Fatal(err)
	}
	r, err := pgx.Connect(t.Context(), db.RuntimeDSN)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close(context.Background())
	const secret = "SQL_PROFILE_RAW_SENTINEL_VALUE"
	var size int
	if err := r.QueryRow(t.Context(), "SELECT length($1::text)", secret).Scan(&size); err != nil || size != len(secret) {
		t.Fatal(size, err)
	}
	if _, err := c.Exec(t.Context(), "SELECT length('SUPERUSER_NOT_REPORTED')"); err != nil {
		t.Fatal(err)
	}
	b, err := readStatementSnapshot(t.Context(), c)
	if err != nil {
		t.Fatal(err)
	}
	d := statementDifference(a, b)
	if d["complete"] != true {
		t.Fatal(d)
	}
	rows := d["statements"].([]statementStats)
	found := false
	for _, row := range rows {
		if strings.Contains(row.Query, secret) || strings.Contains(row.Query, "SUPERUSER_NOT_REPORTED") {
			t.Fatal("raw value or other role included")
		}
		if strings.Contains(row.Query, "length") {
			found = true
			if row.Calls != 1 {
				t.Fatal("wrong statement delta", strconv.FormatInt(row.Calls, 10))
			}
		}
	}
	if !found {
		t.Fatal("runtime statement missing", d)
	}
	b.Dealloc++
	if statementDifference(a, b)["complete"] != false {
		t.Fatal("evicted statistics claimed complete")
	}
}
