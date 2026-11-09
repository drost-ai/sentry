//go:build linux

package localctl

import (
	"encoding/json"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"github.com/drost-ai/sentry/internal/pgtest"
)

// Explicit real-binary integration: no stand-in process, catalog or migration.
// The test runs in an isolated Linux container with a private actual PostgreSQL.
func TestNativePostgresUpgradeRealBinaryBootstrapAndResume(t *testing.T) {
	bins := os.Getenv("SENTRY_UPGRADE_BIN_DIR")
	if bins == "" {
		t.Skip("explicit real Linux platform/gateway/fixture artifacts required")
	}
	s := pgtest.Shared(t)
	db := s.NewDatabase(t)
	root := t.TempDir()
	source := os.Getenv("SENTRY_UPGRADE_PROFILE")
	if source == "" {
		source = filepath.Join("..", "..", "deploy", "native", "profile.json")
	}
	data, err := os.ReadFile(source)
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if err := json.Unmarshal(data, &doc); err != nil {
		t.Fatal(err)
	}
	doc["installation"] = "upgrade-proof"
	doc["state_dir"] = "state"
	doc["bin_dir"] = bins
	address := func() string {
		l, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		a := l.Addr().String()
		l.Close()
		return a
	}
	doc["platform"].(map[string]any)["listen"] = address()
	doc["gateway"].(map[string]any)["listen"] = address()
	doc["fixture"].(map[string]any)["listen"] = address()
	doc["fixture"].(map[string]any)["introspection_listen"] = address()
	for name, dsn := range map[string]string{"owner.dsn": db.OwnerDSN, "runtime.dsn": db.RuntimeDSN} {
		if err := os.WriteFile(filepath.Join(root, name), []byte(dsn), 0600); err != nil {
			t.Fatal(err)
		}
	}
	doc["catalog"] = map[string]any{"backend": "postgresql", "postgresql": map[string]any{"schema": "sentry_upgrade", "runtime_role": "sentry_runtime", "owner_dsn_file": "owner.dsn", "runtime_dsn_file": "runtime.dsn", "allow_insecure_local": true}}
	path := filepath.Join(root, "profile.json")
	if err := os.WriteFile(path, renderJSON(doc), 0600); err != nil {
		t.Fatal(err)
	}
	p, err := LoadProfile(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := Stop(p, io.Discard); err != nil {
			t.Error("owned cleanup", err)
		}
	})
	plan, err := BuildPlan(p)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Apply(p, plan, io.Discard); err != nil {
		t.Fatal("fresh Apply", err)
	}
	before, err := loadCatalogUpgrade(p)
	if err != nil || before == nil || before.CatalogID != "" || before.Phase != "complete" {
		t.Fatal("fresh migration checkpoint", before, err)
	}
	// Initialize the actual Store, then fail the listener before a PID record
	// or bootstrap reply can be published. A repeat must use durable ID proof.
	hold, err := net.Listen("tcp", p.Platform.Listen)
	if err != nil {
		t.Fatal(err)
	}
	candidate, err := p.startPlatformArtifact()
	if err != nil {
		t.Fatal(err)
	}
	failed := exec.Command(candidate, "serve", "-config", filepath.Join(p.Layout().Config, "platform.json"))
	if output, err := failed.CombinedOutput(); err == nil {
		hold.Close()
		t.Fatal("initialization did not fail on occupied listener", string(output))
	}
	hold.Close()
	initialized, err := p.inspectNativeCatalog()
	if err != nil || initialized.CatalogID != before.BootstrapCatalogID {
		t.Fatal("atomic expected identity not initialized", initialized, err)
	}
	if _, err := Apply(p, plan, io.Discard); err != nil {
		t.Fatal("resume after initialized candidate exit", err)
	}
	if err := Start(p, io.Discard); err != nil {
		t.Fatal("first Start", err)
	}
	bound, err := loadCatalogUpgrade(p)
	if err != nil || bound.CatalogID == "" {
		t.Fatal("bootstrap not bound", bound, err)
	}
	rec, err := readPid(p.Layout(), "platform")
	if err != nil {
		t.Fatal(err)
	}
	if err := Start(p, io.Discard); err != nil {
		t.Fatal("second Start", err)
	}
	again, err := readPid(p.Layout(), "platform")
	if err != nil || again.PID != rec.PID {
		t.Fatal("same-schema Start disrupted owner", again, err)
	}
	// Reproduce response/checkpoint loss after authorized initialization. Only the
	// still-verifiable candidate can bind this empty checkpoint on the retry.
	bound.CatalogID = ""
	if err := bound.save(p); err != nil {
		t.Fatal(err)
	}
	if err := Start(p, io.Discard); err != nil {
		t.Fatal("interrupted bootstrap retry", err)
	}
	plan, err = BuildPlan(p)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Apply(p, plan, io.Discard); err != nil {
		t.Fatal("same-schema Apply", err)
	}
	again, err = readPid(p.Layout(), "platform")
	if err != nil || again.PID != rec.PID {
		t.Fatal("same-schema Apply stopped owner", again, err)
	}
	if err := Stop(p, io.Discard); err != nil {
		t.Fatal(err)
	}
	if err := Start(p, io.Discard); err != nil {
		t.Fatal("restart", err)
	}
	latest, err := loadCatalogUpgrade(p)
	if err != nil || latest.CatalogID == "" {
		t.Fatal(latest, err)
	}
	t.Log("actual native Apply, first bootstrap, repeated Start, interrupted binding recovery, same-schema Apply and restart passed")
}
