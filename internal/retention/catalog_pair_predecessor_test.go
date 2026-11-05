package retention_test

import (
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/drost-ai/sentry/internal/retention"
	"github.com/drost-ai/sentry/internal/store"
)

// The qualification supplies a probe built with the real schema-8 Store and
// PostgreSQL backend. A generic failure is not evidence of a version fence.
func TestCatalogPairRefusesRealSchema8Writer(t *testing.T) {
	probe := os.Getenv("SENTRY_SCHEMA8_WRITER_PROBE")
	if probe == "" {
		t.Skip("supply the qualification's real schema-8 writer probe")
	}
	e, ids := terminalFixture(t, 1, true)
	raw, err := e.ret.GetIntent(retention.KindRaw, ids[0])
	if err != nil {
		t.Fatal(err)
	}
	cfg := struct{ Dir, KeyFile, Installation, DSN, Schema string }{e.dir, e.keyFile, inst, e.dsn, "sentry_ret"}
	path := filepath.Join(t.TempDir(), "probe.json")
	data, _ := json.Marshal(cfg)
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := e.st.Close(); err != nil {
		t.Fatal(err)
	}
	out, err := exec.Command(probe, path).CombinedOutput()
	var exit *exec.ExitError
	if err == nil {
		t.Fatalf("schema-8 writer opened schema 9: %s", out)
	}
	if x, ok := err.(*exec.ExitError); ok {
		exit = x
	}
	if exit == nil || exit.ExitCode() != 42 || !strings.Contains(string(out), fmt.Sprintf("schema=8: unsupported catalog schema version %d", store.SchemaVersion)) {
		t.Fatalf("not a schema fence: output %s error %v", out, err)
	}
	e.open()
	got, err := e.ret.GetIntent(retention.KindRaw, ids[0])
	if err != nil || got == nil || got.ID != raw.ID {
		t.Fatalf("old writer refusal altered outcome: %+v %v", got, err)
	}
	if err := e.st.View(func(tx *store.Tx) error {
		if string(tx.GetRaw("meta", "schema_version")) != fmt.Sprint(store.SchemaVersion) {
			t.Fatal("schema marker changed")
		}
		return retention.CheckMetadata(tx)
	}); err != nil {
		t.Fatal(err)
	}
}
