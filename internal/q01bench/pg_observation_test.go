package q01bench

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/drost-ai/sentry/internal/pgtest"
	"github.com/jackc/pgx/v5"
)

type pgSetting struct {
	Value          string `json:"value"`
	Unit           string `json:"unit,omitempty"`
	Source         string `json:"source"`
	PendingRestart bool   `json:"pending_restart"`
}

func (s pgSetting) display() string {
	if s.Unit == "" {
		return s.Value
	}
	// A unit can itself be a multiple:16384 units of8kB is128MiB,
	// not163848kB. Retain raw components as well as this readable display.
	return s.Value + " * " + s.Unit
}

var measuredPGSettings = []string{"shared_buffers", "synchronous_commit", "fsync", "wal_level", "max_wal_size", "min_wal_size", "checkpoint_timeout", "checkpoint_completion_target", "checkpoint_warning", "autovacuum", "autovacuum_vacuum_scale_factor", "work_mem", "effective_cache_size", "max_connections", "wal_sync_method", "full_page_writes", "wal_buffers", "wal_compression", "track_io_timing", "track_wal_io_timing", "track_counts", "max_pred_locks_per_transaction", "max_pred_locks_per_relation", "max_pred_locks_per_page", "enable_seqscan"}

func readPGSettings(ctx context.Context, conn *pgx.Conn) (map[string]string, map[string]pgSetting, error) {
	rows, err := conn.Query(ctx, "SELECT name,setting,coalesce(unit,''),source,pending_restart FROM pg_catalog.pg_settings WHERE name=ANY($1::text[])", measuredPGSettings)
	if err != nil {
		return nil, nil, err
	}
	defer rows.Close()
	display := map[string]string{}
	details := map[string]pgSetting{}
	for rows.Next() {
		var name string
		var s pgSetting
		if err := rows.Scan(&name, &s.Value, &s.Unit, &s.Source, &s.PendingRestart); err != nil {
			return nil, nil, err
		}
		display[name] = s.display()
		details[name] = s
	}
	if err := rows.Err(); err != nil {
		return nil, nil, err
	}
	if len(details) != len(measuredPGSettings) {
		return nil, nil, fmt.Errorf("incomplete PostgreSQL settings: %d of%d", len(details), len(measuredPGSettings))
	}
	return display, details, nil
}
func readPGCumulative(ctx context.Context, conn *pgx.Conn, kind string) (json.RawMessage, error) {
	var query string
	switch kind {
	case "checkpointer":
		query = "SELECT to_jsonb(s) FROM pg_catalog.pg_stat_checkpointer s"
	case "wal":
		query = "SELECT to_jsonb(s) FROM pg_catalog.pg_stat_wal s"
	case "bgwriter":
		query = "SELECT to_jsonb(s) FROM pg_catalog.pg_stat_bgwriter s"
	default:
		return nil, errors.New("unknown PostgreSQL counter family")
	}
	var raw json.RawMessage
	if err := conn.QueryRow(ctx, query).Scan(&raw); err != nil {
		return nil, err
	}
	if len(raw) > 16<<10 {
		return nil, errors.New("PostgreSQL counter row exceeds bound")
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(raw, &fields); err != nil {
		return nil, err
	}
	if len(fields) == 0 || fields["stats_reset"] == nil {
		return nil, errors.New("incomplete PostgreSQL counter row")
	}
	return raw, nil
}

func TestPGSettingsPreserveImplicitUnitsAndCounters(t *testing.T) {
	s := pgtest.Shared(t)
	db := s.NewDatabase(t)
	conn, err := pgx.Connect(t.Context(), db.OwnerDSN)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close(context.Background())
	display, details, err := readPGSettings(t.Context(), conn)
	if err != nil {
		t.Fatal(err)
	}
	v := details["shared_buffers"]
	if v.Unit == "" || display["shared_buffers"] == v.Value+v.Unit || !strings.Contains(display["shared_buffers"], " * ") {
		t.Fatalf("ambiguous block units: %+v %q", v, display["shared_buffers"])
	}
	for _, name := range []string{"fsync", "synchronous_commit", "full_page_writes"} {
		if display[name] != "on" {
			t.Fatalf("durability %s=%s", name, display[name])
		}
	}
	for _, kind := range []string{"checkpointer", "wal", "bgwriter"} {
		if raw, err := readPGCumulative(t.Context(), conn, kind); err != nil || len(raw) == 0 {
			t.Fatalf("%s counters: %s %v", kind, raw, err)
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if d, x, err := readPGSettings(ctx, conn); err == nil || d != nil || x != nil {
		t.Fatal("failed settings read returned a partial inventory")
	}
	if raw, err := readPGCumulative(t.Context(), conn, "arbitrary"); err == nil || raw != nil {
		t.Fatal("unbounded counter query allowed")
	}
}
func TestPGSettingBlockDisplay(t *testing.T) {
	if got := (pgSetting{Value: "16384", Unit: "8kB"}).display(); got != "16384 * 8kB" {
		t.Fatal(got)
	}
	if got := (pgSetting{Value: "on"}).display(); got != "on" {
		t.Fatal(got)
	}
}
