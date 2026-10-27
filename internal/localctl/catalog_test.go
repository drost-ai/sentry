package localctl

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// E03 SC-03: a PostgreSQL catalog is declared by secret references (never
// values); invalid declarations fail validation, unusable secret files fail
// before apply changes anything, and the plan and platform configuration
// carry the references only.
func TestCatalogProfile(t *testing.T) {
	dir := t.TempDir()
	runtimeDSN, ownerDSN := filepath.Join(dir, "runtime.dsn"), filepath.Join(dir, "owner.dsn")
	secret := "postgres://sentry_runtime:catalog-secret-value-91c2@127.0.0.1:5432/db?sslmode=disable"
	os.WriteFile(runtimeDSN, []byte(secret+"\n"), 0o600)
	os.WriteFile(ownerDSN, []byte("postgres://sentry_owner:owner-secret-value-91c2@127.0.0.1:5432/db?sslmode=disable\n"), 0o600)
	pg := func(mut func(map[string]any)) func(map[string]any) {
		return func(m map[string]any) {
			c := map[string]any{"schema": "sentry_x", "runtime_role": "sentry_runtime", "runtime_dsn_file": runtimeDSN, "owner_dsn_file": ownerDSN, "allow_insecure_local": true}
			if mut != nil {
				mut(c)
			}
			m["catalog"] = map[string]any{"backend": "postgresql", "postgresql": c}
		}
	}
	bad := map[string]func(map[string]any){
		"unknown backend": func(m map[string]any) { m["catalog"] = map[string]any{"backend": "sqlite"} },
		"missing section": func(m map[string]any) { m["catalog"] = map[string]any{"backend": "postgresql"} },
		"same file":       pg(func(c map[string]any) { c["owner_dsn_file"] = runtimeDSN }),
		"bad schema":      pg(func(c map[string]any) { c["schema"] = "Sentry-X" }),
		"compose mode": func(m map[string]any) {
			pg(nil)(m)
			m["mode"] = "compose"
		},
	}
	for name, mut := range bad {
		p := loadTracked(t, "deploy/native/profile.json", mut)
		if err := p.Validate(); err == nil || !strings.Contains(err.Error(), "catalog") {
			t.Errorf("%s: %v", name, err)
		}
	}
	p := loadTracked(t, "deploy/native/profile.json", pg(nil))
	if err := p.Validate(); err != nil {
		t.Fatal(err)
	}
	cfg := renderJSON(p.PlatformConfig())
	if !strings.Contains(string(cfg), runtimeDSN) || strings.Contains(string(cfg), "catalog-secret-value") || strings.Contains(string(cfg), ownerDSN) {
		t.Fatalf("platform config %s", cfg)
	}
	if c := p.catalogPlan(); c.Backend != "postgresql" || c.RuntimeDSNFile != runtimeDSN || c.OwnerDSNFile != ownerDSN {
		t.Fatalf("catalog plan %+v", c)
	}
	os.Chmod(runtimeDSN, 0o644)
	if err := p.catalogPreflight(); err == nil || !strings.Contains(err.Error(), "0600") || strings.Contains(err.Error(), "catalog-secret-value") {
		t.Fatalf("group-readable dsn file: %v", err)
	}
	os.Remove(ownerDSN)
	if err := p.catalogPreflight(); err == nil {
		t.Fatal("missing owner dsn file accepted")
	}
	if c := loadTracked(t, "deploy/native/profile.json", nil).catalogPlan(); c.Backend != "bbolt" {
		t.Fatalf("default catalog %+v", c)
	}
}
