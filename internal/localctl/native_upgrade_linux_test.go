//go:build linux

package localctl

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"github.com/drost-ai/sentry/internal/pgtest"
	"github.com/jackc/pgx/v5"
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
	filesBefore := nativeBootstrapFiles(t, root)
	rowsBefore := nativeBootstrapRows(t, db, initialized.Schema)
	if _, err := Apply(p, plan, io.Discard); !errors.Is(err, ErrPlanDrift) {
		t.Fatalf("expected the completed plan to be stale, got %v", err)
	}
	if !maps.Equal(filesBefore, nativeBootstrapFiles(t, root)) {
		t.Fatal("refused reviewed plan changed owned filesystem state")
	}
	if !maps.Equal(rowsBefore, nativeBootstrapRows(t, db, initialized.Schema)) {
		t.Fatal("refused reviewed plan changed PostgreSQL catalog rows")
	}
	if after, err := p.inspectNativeCatalog(); err != nil || after != initialized {
		t.Fatal("refused reviewed plan changed catalog identity or schema status", after, err)
	}

	resume, err := BuildPlan(p)
	if err != nil {
		t.Fatal("plan for initialized catalog", err)
	}
	if resume.Digest == plan.Digest {
		t.Fatal("fresh plan did not reflect the state created by initial Apply")
	}
	if _, err := Apply(p, resume, io.Discard); err != nil {
		t.Fatal("resume with the fresh reviewed plan", err)
	}
	if err := Start(p, io.Discard); err != nil {
		t.Fatal("first Start", err)
	}
	bound, err := loadCatalogUpgrade(p)
	if err != nil || bound == nil || bound.CatalogID != initialized.CatalogID {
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
	if err != nil || latest == nil || latest.CatalogID != initialized.CatalogID {
		t.Fatal(latest, err)
	}
	t.Log("actual native Apply, first bootstrap, repeated Start, interrupted binding recovery, same-schema Apply and restart passed")
}

func nativeBootstrapFiles(t *testing.T, root string) map[string]string {
	t.Helper()
	files := make(map[string]string)
	err := filepath.WalkDir(root, func(path string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		info, err := entry.Info()
		if err != nil {
			return err
		}
		mode := info.Mode().String()
		if entry.IsDir() {
			files[path] = mode
			return nil
		}
		if !info.Mode().IsRegular() {
			return fmt.Errorf("unexpected file type in bootstrap state: %s", entry.Name())
		}
		digest, err := fileDigest(path)
		if err != nil {
			return err
		}
		files[path] = mode + ":" + digest
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return files
}

func nativeBootstrapRows(t *testing.T, db *pgtest.Database, schema string) map[string][sha256.Size]byte {
	t.Helper()
	ctx := t.Context()
	conn, err := pgx.Connect(ctx, db.OwnerDSN)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close(ctx)
	tx, err := conn.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly})
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(ctx)
	rows, err := tx.Query(ctx, "SELECT tablename FROM pg_catalog.pg_tables WHERE schemaname = $1 ORDER BY tablename", schema)
	if err != nil {
		t.Fatal(err)
	}
	tables, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil || len(tables) == 0 {
		t.Fatal("read initialized catalog tables", err)
	}
	digests := make(map[string][sha256.Size]byte, len(tables))
	for _, table := range tables {
		name := pgx.Identifier{schema, table}.Sanitize()
		var contents string
		query := "SELECT COALESCE(jsonb_agg(to_jsonb(r) ORDER BY to_jsonb(r)::text), '[]'::jsonb)::text FROM " + name + " AS r"
		if err := tx.QueryRow(ctx, query).Scan(&contents); err != nil {
			t.Fatalf("snapshot %s: %v", table, err)
		}
		digests[table] = sha256.Sum256([]byte(contents))
	}
	return digests
}
