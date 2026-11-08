package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestAllocationCatalogRefusesActualSchema22Writer(t *testing.T) {
	actualGroupFormatWriterRefused(t, 22, os.Getenv("SENTRY_SCHEMA22_WRITER_PROBE"))
}
func TestMembershipCatalogRefusesActualSchema23Writer(t *testing.T) {
	actualGroupFormatWriterRefused(t, 23, os.Getenv("SENTRY_SCHEMA23_WRITER_PROBE"))
}
func TestIdentityMembershipCatalogRefusesActualSchema24Writer(t *testing.T) {
	actualGroupFormatWriterRefused(t, 24, os.Getenv("SENTRY_SCHEMA24_WRITER_PROBE"))
}

func TestPendingRangeCatalogRefusesActualSchema25Writer(t *testing.T) {
	actualGroupFormatWriterRefused(t, 25, os.Getenv("SENTRY_SCHEMA25_WRITER_PROBE"))
}
func actualGroupFormatWriterRefused(t *testing.T, version int, probe string) {
	t.Helper()
	if probe == "" {
		t.Skip("actual predecessor executable required")
	}
	e := newEnv(t)
	s := e.open(t, nil)
	if err := s.ConfigureEvidenceGroups(testGroupRetention()); err != nil {
		t.Fatal(err)
	}
	id := commitSensor(t, s, 1)
	raw, err := json.Marshal(struct{ Dir, KeyFile, Installation, DSN, Schema string }{e.dir, e.keyFile, testInstallation, e.runtimeDSN, pgSchema})
	if err != nil {
		t.Fatal(err)
	}
	input := filepath.Join(t.TempDir(), "predecessor.json")
	if err := os.WriteFile(input, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	out, err := exec.CommandContext(context.Background(), probe, input).CombinedOutput()
	var exit *exec.ExitError
	if !errors.As(err, &exit) || exit.ExitCode() != 42 || !strings.Contains(string(out), fmt.Sprintf("schema=%d:", version)) {
		t.Fatalf("predecessor was not refused: %s %v", out, err)
	}
	if !strings.Contains(string(out), fmt.Sprintf("unsupported catalog schema version %d", SchemaVersion)) && !strings.Contains(string(out), "newer") {
		t.Fatalf("predecessor failed for a reason other than the version fence: %s", out)
	}
	s = e.open(t, nil)
	defer s.Close()
	if _, _, err := s.RawSensorRecord(id); err != nil {
		t.Fatal("refusal changed evidence", err)
	}
	if err := s.View(func(tx *Tx) error {
		g, err := tx.nativeGroups()
		if err != nil {
			return err
		}
		count, err := g.AllocatedGroupCount()
		if count != 3 { // raw, derived and the current journal
			t.Fatal("refused writer changed native accounting", count)
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
}
