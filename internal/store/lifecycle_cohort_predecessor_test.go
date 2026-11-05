package store

import (
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestLifecycleRecordLayoutRefusesRealSchema10Writer(t *testing.T) {
	probe := os.Getenv("SENTRY_SCHEMA10_WRITER_PROBE")
	if probe == "" {
		t.Skip("requires actual schema-10 predecessor probe")
	}
	e := newEnv(t)
	s := e.open(t, nil)
	ids := []string{commitSensor(t, s, 1), commitSensor(t, s, 2)}
	installRecordCohort(t, s, ids)
	input := struct{ Dir, KeyFile, Installation, DSN, Schema string }{e.dir, e.keyFile, testInstallation, e.runtimeDSN, pgSchema}
	raw, _ := json.Marshal(input)
	path := filepath.Join(t.TempDir(), "probe.json")
	if err := os.WriteFile(path, raw, 0600); err != nil {
		t.Fatal(err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	out, err := exec.Command(probe, path).CombinedOutput()
	exit, ok := err.(*exec.ExitError)
	if !ok || exit.ExitCode() != 42 || !strings.Contains(string(out), fmt.Sprintf("schema=10: unsupported catalog schema version %d", SchemaVersion)) {
		t.Fatalf("predecessor barrier not proved: %s %v", out, err)
	}
	s = e.open(t, nil)
	defer s.Close()
	if err := s.View(func(tx *Tx) error {
		for _, id := range ids {
			r, err := tx.MetadataRecord(id)
			if err != nil || !r.Found {
				return fmt.Errorf("refusal changed cohort: %v", err)
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	noProblems(t, s)
}
