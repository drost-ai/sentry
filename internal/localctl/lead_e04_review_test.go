package localctl

import (
	"bytes"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestLeadE04FailedAppChangeJournalCanRollback(t *testing.T) {
	path := writeCustomerProfile(t, nil)
	p, err := LoadProfile(path)
	if err != nil {
		t.Fatal(err)
	}
	old := ComposeConfigFunc
	defer func() { ComposeConfigFunc = old }()
	ComposeConfigFunc = func(_, _ string, files []string) (map[string]any, error) {
		data, err := os.ReadFile(files[0])
		if err != nil {
			return nil, err
		}
		svc := map[string]any{"image": "gitea"}
		if strings.Contains(string(data), "ports:") {
			svc["ports"] = []any{map[string]any{"target": float64(3000), "published": "3000", "host_ip": "127.0.0.1", "protocol": "tcp"}}
		}
		return map[string]any{"services": map[string]any{"gitea": svc}}, nil
	}
	approved, err := PlanAppChange(p)
	if err != nil {
		t.Fatal(err)
	}
	source := p.Customer.Application.ComposeFiles[0]
	before, err := os.ReadFile(source)
	if err != nil {
		t.Fatal(err)
	}
	// Force only the final journal write to fail in this temporary fixture.
	if err := os.MkdirAll(filepath.Join(p.Layout().appChangeDir(), "applied.json.tmp"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := ApplyAppChange(p, approved, io.Discard); err == nil {
		t.Fatal("expected journal write failure")
	}
	changed, err := os.ReadFile(source)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(changed, before) {
		t.Fatal("fixture did not reach application mutation")
	}
	if err := RevertAppChange(p, io.Discard); err != nil {
		t.Fatal(err)
	}
	after, err := os.ReadFile(source)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(after, before) {
		t.Fatal("rollback returned success but left application Compose file changed after failed journal write")
	}
}
