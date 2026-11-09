package pgcat

import (
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"
)

func TestSealedSchemaRefusesActualPreviousWriterBeforeOwnerChange(t *testing.T) {
	probe := os.Getenv("SENTRY_SCHEMA27_WRITER_PROBE")
	if probe == "" {
		t.Skip("actual predecessor executable required")
	}
	_, db := setup(t)
	b := open(t, db)
	if err := b.Close(); err != nil {
		t.Fatal(err)
	}
	owner, err := pgx.Connect(ctx, db.OwnerDSN)
	if err != nil {
		t.Fatal(err)
	}
	defer owner.Close(ctx)
	generation := func() int64 {
		var n int64
		if err := owner.QueryRow(ctx, "SELECT generation FROM sentry_cat.catalog_owner WHERE id=1").Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	before := generation()
	input := filepath.Join(t.TempDir(), "previous.json")
	raw, _ := json.Marshal(struct{ Dir, KeyFile, Installation, DSN, Schema string }{DSN: db.RuntimeDSN, Schema: "sentry_cat"})
	if err := os.WriteFile(input, raw, 0600); err != nil {
		t.Fatal(err)
	}
	out, err := exec.CommandContext(ctx, probe, input).CombinedOutput()
	var exit *exec.ExitError
	if !errors.As(err, &exit) || exit.ExitCode() != 42 || !strings.Contains(string(out), "newer") {
		t.Fatalf("predecessor failed for wrong reason: %s %v", out, err)
	}
	if after := generation(); after != before {
		t.Fatalf("rejected predecessor changed owner generation: %d -> %d", before, after)
	}
	b = open(t, db)
	b.Close()
}
