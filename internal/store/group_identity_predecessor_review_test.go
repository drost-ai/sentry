package store

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"
)

func TestReviewActualSchema27RefusalPreservesBeforeOwnerState(t *testing.T) {
	reviewActualPredecessorRefusal(t, 27)
}

func TestReviewActualSchema28RefusalPreservesBeforeOwnerState(t *testing.T) {
	reviewActualPredecessorRefusal(t, 28)
}

func reviewActualPredecessorRefusal(t *testing.T, version int) {
	t.Helper()
	probe := os.Getenv(fmt.Sprintf("SENTRY_SCHEMA%d_WRITER_PROBE", version))
	if probe == "" {
		t.Skip("actual predecessor helper required")
	}
	e := newEnv(t)
	s := e.open(t, nil)
	if err := s.ConfigureEvidenceGroups(testGroupRetention()); err != nil {
		t.Fatal(err)
	}
	_ = commitSensor(t, s, 1)
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	input, _ := json.Marshal(struct{ Dir, KeyFile, Installation, DSN, Schema string }{e.dir, e.keyFile, testInstallation, e.runtimeDSN, pgSchema})
	file := filepath.Join(t.TempDir(), "old-probe.json")
	if err := os.WriteFile(file, input, 0600); err != nil {
		t.Fatal(err)
	}
	snapshot := func() []byte {
		t.Helper()
		if e.runtimeDSN == "" {
			b, err := os.ReadFile(filepath.Join(e.dir, "catalog.db"))
			if err != nil {
				t.Fatal(err)
			}
			return b
		}
		c, err := pgx.Connect(t.Context(), e.runtimeDSN)
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close(context.Background())
		var owner, ordinary, native, counters string
		for _, q := range []struct {
			sql string
			out *string
		}{
			{"SELECT row_to_json(o)::text FROM " + pgSchema + ".catalog_owner o WHERE id=1", &owner},
			{"SELECT md5(coalesce(string_agg(bucket||encode(key,'hex')||encode(value,'hex'),'' ORDER BY bucket,key),'')) FROM " + pgSchema + ".catalog_entries", &ordinary},
			{"SELECT md5(coalesce(string_agg(slot::text||bucket||encode(key,'hex')||encode(value,'hex'),'' ORDER BY slot,bucket,key),'')) FROM " + pgSchema + ".catalog_group_entries", &native},
			{"SELECT md5(coalesce(string_agg(bucket||value::text,'' ORDER BY bucket),'')) FROM " + pgSchema + ".catalog_counters", &counters},
		} {
			if err := c.QueryRow(t.Context(), q.sql).Scan(q.out); err != nil {
				t.Fatal(err)
			}
		}
		b, _ := json.Marshal([]string{owner, ordinary, native, counters})
		return b
	}
	before := sha256.Sum256(snapshot())
	out, err := exec.CommandContext(t.Context(), probe, file).CombinedOutput()
	var exit *exec.ExitError
	if !errors.As(err, &exit) || exit.ExitCode() != 42 || !strings.Contains(string(out), fmt.Sprintf("schema=%d:", version)) || (!strings.Contains(string(out), "newer") && !strings.Contains(string(out), fmt.Sprintf("unsupported catalog schema version %d", SchemaVersion))) {
		t.Fatal("predecessor failed for unrelated reason", string(out), err)
	}
	after := sha256.Sum256(snapshot())
	if before != after {
		t.Fatal("old writer refusal changed owner generation or catalog data before returning", version)
	}
}
