package main

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/drost-ai/sentry/internal/pgtest"
)

// testCatalog adds a PostgreSQL catalog to a test profile when
// SENTRY_TEST_CATALOG=postgresql: a fresh database on the test process's
// real server, with the runtime and schema-owner connection strings in
// owner-only files next to the profile (the profile references them).
func testCatalog(t *testing.T, dir string, p map[string]any) {
	t.Helper()
	if os.Getenv("SENTRY_TEST_CATALOG") != "postgresql" {
		return
	}
	// A profile rewritten for the same foundation keeps its database (a
	// new one would rightly refuse the existing blob directory).
	secrets := filepath.Join(dir, "db-secrets")
	if _, err := os.Stat(filepath.Join(secrets, "runtime.dsn")); err != nil {
		db := pgtest.Shared(t).NewDatabase(t)
		os.MkdirAll(secrets, 0o700)
		for name, dsn := range map[string]string{"runtime.dsn": db.RuntimeDSN, "owner.dsn": db.OwnerDSN} {
			if err := os.WriteFile(filepath.Join(secrets, name), []byte(dsn+"\n"), 0o600); err != nil {
				t.Fatal(err)
			}
		}
	}
	p["catalog"] = map[string]any{"backend": "postgresql", "postgresql": map[string]any{
		"schema": "sentry_catalog", "runtime_role": "sentry_runtime", "allow_insecure_local": true,
		"runtime_dsn_file": filepath.Join(secrets, "runtime.dsn"), "owner_dsn_file": filepath.Join(secrets, "owner.dsn"),
	}}
}
