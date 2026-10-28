package platform_test

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/drost-ai/sentry/internal/action"
	"github.com/drost-ai/sentry/internal/catalog"
	"github.com/drost-ai/sentry/internal/catalog/boltcat"
	"github.com/drost-ai/sentry/internal/catalog/pgcat"
	"github.com/drost-ai/sentry/internal/contract"
	"github.com/drost-ai/sentry/internal/migrate"
	"github.com/drost-ai/sentry/internal/pgtest"
	"github.com/drost-ai/sentry/internal/platform"
	"github.com/drost-ai/sentry/internal/testenv"
)

type catalogTx = catalog.Tx

var (
	scanAll = catalog.ScanOptions{}
	errStop = catalog.ErrStop
)

var client = &http.Client{Timeout: 30 * time.Second, Transport: &http.Transport{Proxy: nil}}

type resp struct {
	status int
	body   []byte
}

func (r resp) code() contract.ErrorCode {
	var e contract.ErrorBody
	json.Unmarshal(r.body, &e)
	return e.Error.Code
}

func do(t *testing.T, env *testenv.Env, token, method, path string, body any) resp {
	t.Helper()
	var rd io.Reader
	if body != nil {
		data, _ := json.Marshal(body)
		rd = bytes.NewReader(data)
	}
	req, _ := http.NewRequest(method, env.PlatformURL()+path, rd)
	req.Header.Set("Authorization", "Bearer "+token)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	r, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Body.Close()
	data, _ := io.ReadAll(r.Body)
	return resp{r.StatusCode, data}
}

func get(t *testing.T, env *testenv.Env, path string, headers ...string) {
	t.Helper()
	req, _ := http.NewRequest("GET", env.GatewayURL()+path, nil)
	for i := 0; i+1 < len(headers); i += 2 {
		req.Header.Set(headers[i], headers[i+1])
	}
	r, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	io.Copy(io.Discard, r.Body)
	r.Body.Close()
}

// world configures demo-web, a defender grant and baseline traffic, and
// returns the scanner probe's evidence ID.
func world(t *testing.T, env *testenv.Env) (contract.Grant, string) {
	t.Helper()
	cfg := contract.TargetConfig{Format: contract.FormatTargetConfig, Target: "demo-web",
		Routes:          []contract.RouteDef{{ID: "root", Op: "exact", Path: "/"}, {ID: "api", Op: "prefix", Path: "/api/"}, {ID: "search", Op: "exact", Path: "/api/search"}},
		ProtectedRoutes: []contract.RouteDef{{ID: "health", Op: "exact", Path: "/healthz"}},
		Limits:          contract.TargetLimits{MaxActiveControls: 4, MaxActionsPerHour: 50, MaxTotalImpactFraction: 0.5, MinBaselineSamples: 5, MaxBaselineAgeSeconds: 3600, BaselineWindowSeconds: 3600, MaxBaselineSamples: 5000},
		Samples:         []contract.CanarySample{}, CaptureFailure: contract.CaptureAvailabilityPreferred}
	if err := env.AdminClient().Do(context.Background(), "PUT", "/v1/admin/targets/demo-web", cfg, nil); err != nil {
		t.Fatal(err)
	}
	var g contract.Grant
	if err := env.AdminClient().Do(context.Background(), "POST", "/v1/admin/grants", contract.GrantSpec{Principal: env.Principals["defender"].PrincipalID, Targets: []string{"demo-web"},
		Capabilities: []string{contract.CapActionPreview, contract.CapRequestDeny}, Modes: []string{contract.ModeSimulate, contract.ModeEnforce},
		Constraints: contract.GrantConstraints{MaxDurationSeconds: 3600, MaxConcurrentActions: 4, MaxActionsPerHour: 30, MaxImpactFraction: 0.5, OnInsufficientBaseline: "deny",
			MinEvidenceDurability: contract.DurabilityLocalDurable, MaxEvidenceAgeSeconds: 3600, MaxPredicateConditions: 4}}, &g); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 8; i++ {
		get(t, env, fmt.Sprintf("/api/search?q=normal%d", i))
	}
	get(t, env, "/api/search?q=probe", "X-Synthetic-Scanner", "1")
	// One body larger than store.CatalogBodyMax, kept as a blob file, so
	// backups, restores and migrations carry files as well as catalog-held
	// bodies.
	get(t, env, "/download?size=20000")
	ids := env.WaitTransactions(10, 10*time.Second)
	return g, ids[8]
}

func act(t *testing.T, env *testenv.Env, g contract.Grant, evidence, header, key string) resp {
	t.Helper()
	deny := &contract.RequestPredicate{Route: &contract.RouteSelector{RouteID: "search"}, Headers: []contract.FieldCondition{{Name: header, Op: "present"}}}
	var preview contract.ImpactPreview
	pr := do(t, env, env.Tokens["defender"], "POST", "/v1/actions/preview", contract.PreviewRequest{Type: contract.ActionRequestDeny, Target: "demo-web", Deny: deny})
	json.Unmarshal(pr.body, &preview)
	return do(t, env, env.Tokens["defender"], "POST", "/v1/actions", contract.ActionRequest{Format: contract.FormatActionRequest, Type: contract.ActionRequestDeny, Target: "demo-web", Mode: contract.ModeEnforce,
		DurationSeconds: 1800, GrantID: g.GrantID, GrantRevision: g.Revision, PreviewID: preview.PreviewID, Citations: contract.Citations{EvidenceIDs: []string{evidence}},
		Reason: "recovery test", IdempotencyKey: key, Deny: deny, AgentName: "recovery-test", AgentVersion: "1"})
}

func events(t *testing.T, env *testenv.Env, cursor string) (contract.EventPage, resp) {
	t.Helper()
	r := do(t, env, env.Tokens["defender"], "GET", "/v1/events?limit=500&cursor="+cursor, nil)
	var page contract.EventPage
	json.Unmarshal(r.body, &page)
	return page, r
}

func drain(t *testing.T, env *testenv.Env) string {
	t.Helper()
	cursor := ""
	for {
		page, r := events(t, env, cursor)
		if r.status != 200 {
			t.Fatalf("events %d %s", r.status, r.body)
		}
		cursor = page.NextCursor
		if len(page.Events) == 0 {
			return cursor
		}
	}
}

// writeConfig writes cfg (with a new state directory) next to the
// environment's secrets and returns its path.
func writeConfig(t *testing.T, env *testenv.Env, name string, mutate func(*platform.Config)) string {
	t.Helper()
	cfg := *env.PlatformCfg
	cfg.Listen = env.PlatformAddr
	mutate(&cfg)
	data, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(env.Dir, name)
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// restoreConfig writes the configuration of new, empty state to restore
// into: a new state directory, and under PostgreSQL a fresh, migrated
// database.
func restoreConfig(t *testing.T, env *testenv.Env) string {
	t.Helper()
	pg := env.PlatformCfg.Catalog != nil && env.PlatformCfg.Catalog.Backend == "postgresql"
	if pg {
		db := pgtest.Shared(t).NewDatabase(t)
		if _, err := pgcat.Migrate(context.Background(), pgcat.MigrateOptions{OwnerDSN: db.OwnerDSN, Schema: "sentry_restored", RuntimeRole: "sentry_runtime", AllowInsecureLocal: true}); err != nil {
			t.Fatal(err)
		}
		os.WriteFile(filepath.Join(env.Dir, "secrets", "restored.dsn"), []byte(db.RuntimeDSN), 0o600)
	}
	return writeConfig(t, env, "restored-platform.json", func(c *platform.Config) {
		c.StateDir = "restored-state"
		if pg {
			c.Catalog = &platform.CatalogConfig{Backend: "postgresql", PostgreSQL: &platform.PostgreSQLConfig{DSNFile: "secrets/restored.dsn", Schema: "sentry_restored", AllowInsecureLocal: true}}
		}
	})
}

// E03-A32/A33 (SC-12): an online backup restored into new state after the
// node is lost serves the evidence, actions and audit up to the snapshot
// (the recovery point), loses what came after it explicitly, and fences
// stale authority: set revisions jump, executors register again, stored
// verifications are retired, new actions wait for an operator, and cursors
// past the restore point expire instead of continuing.
func TestOnlineBackupAndFencedRestore(t *testing.T) {
	env := testenv.Start(t, testenv.Options{Archive: "none"})
	g, probe := world(t, env)
	r1 := act(t, env, g, probe, "x-synthetic-scanner", "restore-key-0001")
	var a1 contract.Action
	json.Unmarshal(r1.body, &a1)
	if r1.status != 201 {
		t.Fatalf("first action %d %s", r1.status, r1.body)
	}
	env.WaitFor("first action applied", 20*time.Second, func() bool {
		a, _, _ := env.Platform.Actions.Lookup(a1.ActionID)
		return a.State == contract.StateApplied || a.State == contract.StateVerified
	})
	before := drain(t, env)
	auditBefore := 0
	var page contract.AuditPage
	env.AdminClient().Do(context.Background(), "GET", "/v1/admin/audit?limit=500", nil, &page)
	auditBefore = len(page.Entries)
	var m contract.BackupManifest
	if err := env.AdminClient().Do(context.Background(), "POST", "/v1/admin/backups", contract.BackupRequest{Reason: "nightly"}, &m); err != nil {
		t.Fatal(err)
	}
	if m.BackupID == "" || m.Directory == "" || m.BlobFiles == 0 || len(m.Responsibilities) == 0 {
		t.Fatalf("manifest %+v", m)
	}
	// After the snapshot: more evidence and a second control, then the
	// node is lost.
	get(t, env, "/api/search?q=after-snapshot")
	ids := env.WaitTransactions(11, 10*time.Second)
	lost := ids[10]
	r2 := act(t, env, g, probe, "x-other-scanner", "restore-key-0002")
	var a2 contract.Action
	json.Unmarshal(r2.body, &a2)
	if r2.status != 201 {
		t.Fatalf("second action %d %s", r2.status, r2.body)
	}
	after := drain(t, env)
	env.StopPlatform()
	path := restoreConfig(t, env)
	start := time.Now()
	rep, err := platform.Restore(context.Background(), m.Directory, path)
	if err != nil || rep.Result != "restored" {
		t.Fatalf("restore %+v %v", rep, err)
	}
	t.Logf("restore of %d entries and %d blob files took %d ms (recovery point %s, %s before the restore)", rep.Entries, rep.BlobFiles, rep.DurationMS, m.SnapshotAt.Format(time.RFC3339), start.Sub(m.SnapshotAt).Round(time.Millisecond))
	// Restoring again into the same state is refused.
	if _, err := platform.Restore(context.Background(), m.Directory, path); err == nil {
		t.Fatal("restore over existing state was accepted")
	}
	cfg, err := platform.LoadConfig(path)
	if err != nil {
		t.Fatal(err)
	}
	env.PlatformCfg = cfg
	env.StartPlatform()
	reader := env.Tokens["reader"]
	if err := env.AdminClient().Do(context.Background(), "POST", "/v1/admin/grants", contract.GrantSpec{Principal: env.Principals["reader"].PrincipalID, Targets: []string{"demo-web"}, Capabilities: []string{contract.CapRawRead},
		Constraints: contract.GrantConstraints{MaxDurationSeconds: 60, MaxEvidenceAgeSeconds: 60, MaxPredicateConditions: 1, OnInsufficientBaseline: "deny", MinEvidenceDurability: contract.DurabilityLocalDurable}}, nil); err != nil {
		t.Fatal(err)
	}
	// Evidence up to the snapshot, verified; after it, gone.
	if r := do(t, env, reader, "POST", "/v1/evidence/"+probe+"/access", contract.RawAccessRequest{Reason: "after restore"}); r.status != 200 {
		t.Fatalf("restored evidence %d %s", r.status, r.body)
	}
	if r := do(t, env, reader, "GET", "/v1/observations/"+lost, nil); r.status != 404 {
		t.Fatalf("evidence after the recovery point: %d", r.status)
	}
	// The first control survives with its verification retired; the
	// second never existed in the snapshot.
	a, found, _ := env.Platform.Actions.Lookup(a1.ActionID)
	if !found || !contract.IsActiveState(a.State) {
		t.Fatalf("restored control %+v", a)
	}
	if _, found, _ := env.Platform.Actions.Lookup(a2.ActionID); found {
		t.Fatal("a control created after the snapshot was restored")
	}
	if rev := env.Platform.Actions.SetRevision("demo-web"); rev < action.RestoreGap {
		t.Fatalf("set revision %d did not jump", rev)
	}
	// New actions wait for the operator.
	if r := act(t, env, g, probe, "x-third", "restore-key-0003"); r.code() != contract.ErrActionsSuspended {
		t.Fatalf("new action before confirmation: %d %s", r.status, r.body)
	}
	if err := env.AdminClient().Do(context.Background(), "POST", "/v1/admin/recovery/resume-actions", contract.RecoveryRequest{Target: "demo-web", Reason: "restore reviewed"}, nil); err != nil {
		t.Fatal(err)
	}
	// The gateway's executor registers again and acknowledges the
	// restored set; the control's verification is retired and redone.
	deadline := time.Now().Add(30 * time.Second)
	for {
		a, _, _ := env.Platform.Actions.Lookup(a1.ActionID)
		// The retired verification is kept; the new one is scoped to the
		// restored set the gateway acknowledged (this target has no probe
		// URL, so it stays pending rather than verified).
		if a.SupersededVerification != nil && a.Verification != nil && a.Verification.Scope != nil && a.Verification.Scope.SetRevision > action.RestoreGap {
			break
		}
		if time.Now().After(deadline) {
			data, _ := json.MarshalIndent(a, "", " ")
			t.Fatalf("re-verification: %s", data)
		}
		time.Sleep(200 * time.Millisecond)
	}
	if r := act(t, env, g, probe, "x-third", "restore-key-0004"); r.status != 201 {
		t.Fatalf("new action after confirmation: %d %s", r.status, r.body)
	}
	// The same idempotency key still names the restored control (a
	// different preview makes it a conflict that names the owner).
	if r := act(t, env, g, probe, "x-synthetic-scanner", "restore-key-0001"); !strings.Contains(string(r.body), a1.ActionID) {
		t.Fatalf("idempotent replay %d %s", r.status, r.body)
	}
	// Cursors: before the snapshot they continue; past it they expire.
	if _, r := events(t, env, before); r.status != 200 {
		t.Fatalf("pre-snapshot cursor %d %s", r.status, r.body)
	}
	if _, r := events(t, env, after); r.code() != contract.ErrCursorExpired {
		t.Fatalf("post-snapshot cursor %d %s", r.status, r.body)
	}
	restored := false
	for _, ev := range env.Events(contract.EventPlatformRestored) {
		restored = restored || ev.Target == "demo-web"
	}
	if !restored {
		t.Fatal("no platform.restored event")
	}
	env.AdminClient().Do(context.Background(), "GET", "/v1/admin/audit?limit=500", nil, &page)
	if len(page.Entries) < auditBefore {
		t.Fatalf("audit lost entries from before the snapshot: %d < %d", len(page.Entries), auditBefore)
	}
}

// E03-A32 (SC-12, SL-03): an online backup without an archive whose only
// copy of a body is missing or fails verification is refused, audited as
// failed and leaves no backup directory; it succeeds once the body is
// intact again.
func TestBackupRefusesMissingOrCorruptPayloads(t *testing.T) {
	env := testenv.Start(t, testenv.Options{Archive: "none"})
	world(t, env)
	var files []string
	filepath.WalkDir(filepath.Join(env.PlatformCfg.Path(env.PlatformCfg.StateDir), "blobs"), func(p string, d fs.DirEntry, err error) error {
		if err == nil && !d.IsDir() && strings.HasSuffix(p, ".ssb") {
			files = append(files, p)
		}
		return nil
	})
	if len(files) == 0 {
		t.Fatal("no blob files")
	}
	backup := func() error {
		var m contract.BackupManifest
		return env.AdminClient().Do(context.Background(), "POST", "/v1/admin/backups", contract.BackupRequest{Reason: "verification test"}, &m)
	}
	leftovers := func() []os.DirEntry {
		entries, _ := os.ReadDir(env.PlatformCfg.BackupDir())
		return entries
	}
	data, err := os.ReadFile(files[0])
	if err != nil {
		t.Fatal(err)
	}
	damaged := append([]byte(nil), data...)
	damaged[len(damaged)/2] ^= 1
	os.WriteFile(files[0], damaged, 0o600)
	if err := backup(); err == nil || !strings.Contains(err.Error(), "fail verification") {
		t.Fatalf("backup with a corrupt body: %v", err)
	}
	os.WriteFile(files[0], data, 0o600)
	moved := filepath.Join(t.TempDir(), "moved.ssb")
	os.Rename(files[0], moved)
	if err := backup(); err == nil || !strings.Contains(err.Error(), "1 of") || !strings.Contains(err.Error(), "missing") {
		t.Fatalf("backup with a missing body: %v", err)
	}
	if n := len(leftovers()); n != 0 {
		t.Fatalf("%d incomplete backup directories left", n)
	}
	var page contract.AuditPage
	env.AdminClient().Do(context.Background(), "GET", "/v1/admin/audit?limit=500", nil, &page)
	failed := 0
	for _, a := range page.Entries {
		if a.Operation == "platform.backup" && a.Outcome == "failed" {
			failed++
		}
	}
	if failed != 2 {
		t.Fatalf("%d failed backups audited", failed)
	}
	os.Rename(moved, files[0])
	if err := backup(); err != nil {
		t.Fatalf("backup with intact bodies: %v", err)
	}
	if n := len(leftovers()); n != 1 {
		t.Fatalf("%d backup directories", n)
	}
}

// E03-A32 (SC-12): a backup that does not match its manifest is refused
// and nothing is written.
func TestCorruptBackupIsRefused(t *testing.T) {
	env := testenv.Start(t, testenv.Options{Archive: "none"})
	world(t, env)
	var m contract.BackupManifest
	if err := env.AdminClient().Do(context.Background(), "POST", "/v1/admin/backups", contract.BackupRequest{Reason: "test"}, &m); err != nil {
		t.Fatal(err)
	}
	b, err := boltcat.Open(filepath.Join(m.Directory, "catalog.snapshot.db"))
	if err != nil {
		t.Fatal(err)
	}
	b.Update(context.Background(), func(tx catalogTx) error { return tx.Put("meta", []byte("tampered"), []byte("1")) })
	b.Close()
	path := restoreConfig(t, env)
	if _, err := platform.Restore(context.Background(), m.Directory, path); err == nil || !strings.Contains(err.Error(), "manifest") {
		t.Fatalf("tampered backup: %v", err)
	}
	if _, err := os.Stat(filepath.Join(env.Dir, "restored-state", "catalog.db")); err == nil {
		t.Fatal("a refused restore left a catalog")
	}
}

// E03-A31 (SC-12): a stopped bbolt installation is copied into a separate
// PostgreSQL destination with identical evidence IDs, actions,
// idempotency and audit; the source is unchanged; corrupt input is
// refused (structural problems at planning, unverifiable bytes when
// applying) with the destination left empty.
func TestCopyMigrationToPostgreSQL(t *testing.T) {
	db := pgtest.Shared(t).NewDatabase(t)
	env := testenv.Start(t, testenv.Options{Archive: "none", Catalog: "bbolt"})
	g, probe := world(t, env)
	r1 := act(t, env, g, probe, "x-synthetic-scanner", "migrate-key-0001")
	var a1 contract.Action
	json.Unmarshal(r1.body, &a1)
	if r1.status != 201 {
		t.Fatalf("action %d %s", r1.status, r1.body)
	}
	var page contract.AuditPage
	env.AdminClient().Do(context.Background(), "GET", "/v1/admin/audit?limit=500", nil, &page)
	audit := len(page.Entries)
	env.StopGateway()
	env.StopPlatform()
	srcPath := writeConfig(t, env, "source-platform.json", func(*platform.Config) {})
	srcCatalog := filepath.Join(env.Dir, "platform-state", "catalog.db")
	srcSum, _ := migrate.FileSHA256(srcCatalog)
	if _, err := pgcat.Migrate(context.Background(), pgcat.MigrateOptions{OwnerDSN: db.OwnerDSN, Schema: "sentry_mig", RuntimeRole: "sentry_runtime", AllowInsecureLocal: true}); err != nil {
		t.Fatal(err)
	}
	os.WriteFile(filepath.Join(env.Dir, "secrets", "pg.dsn"), []byte(db.RuntimeDSN), 0o600)
	dstPath := writeConfig(t, env, "pg-platform.json", func(c *platform.Config) {
		c.StateDir = "pg-state"
		c.Catalog = &platform.CatalogConfig{Backend: "postgresql", PostgreSQL: &platform.PostgreSQLConfig{DSNFile: "secrets/pg.dsn", Schema: "sentry_mig", AllowInsecureLocal: true}}
	})
	// A corrupt index is refused at planning, before anything is copied.
	corrupt := func(fn func(tx catalogTx) error) {
		b, err := boltcat.Open(srcCatalog)
		if err != nil {
			t.Fatal(err)
		}
		if err := b.Update(context.Background(), fn); err != nil {
			t.Fatal(err)
		}
		b.Close()
	}
	backupCatalog, _ := os.ReadFile(srcCatalog)
	corrupt(func(tx catalogTx) error {
		var victim []byte
		tx.Scan("obs_by_time", scanAll, func(k, _ []byte) error { victim = append([]byte(nil), k...); return errStop })
		return tx.Delete("obs_by_time", victim)
	})
	plan, err := platform.PlanMigration(context.Background(), srcPath, dstPath)
	if err != nil || plan.State != "refused" || !strings.Contains(strings.Join(plan.Problems, ";"), "time index") {
		t.Fatalf("plan over a corrupt index: %+v %v", plan.Problems, err)
	}
	os.WriteFile(srcCatalog, backupCatalog, 0o600)
	// Damaged bytes pass planning but fail verification when applying:
	// the destination is emptied again and the source is unchanged.
	var blob string
	filepath.Walk(filepath.Join(env.Dir, "platform-state", "blobs"), func(p string, info os.FileInfo, err error) error {
		if err == nil && !info.IsDir() && strings.HasSuffix(p, ".ssb") && blob == "" {
			blob = p
		}
		return nil
	})
	original, _ := os.ReadFile(blob)
	damaged := append([]byte(nil), original...)
	damaged[len(damaged)-20] ^= 0xff
	os.WriteFile(blob, damaged, 0o600)
	plan, err = platform.PlanMigration(context.Background(), srcPath, dstPath)
	if err != nil || plan.State != "applicable" {
		t.Fatalf("plan %+v %v", plan, err)
	}
	planPath := filepath.Join(env.Dir, "migration-plan.json")
	migrate.WritePlan(planPath, plan)
	rep, err := platform.ApplyMigration(context.Background(), planPath)
	if err == nil || rep.Result != "aborted" {
		t.Fatalf("apply over damaged bytes: %+v %v", rep, err)
	}
	pc, err := pgcat.Open(context.Background(), pgcat.Options{DSN: db.RuntimeDSN, Schema: "sentry_mig", AllowInsecureLocal: true})
	if err != nil {
		t.Fatal(err)
	}
	if n, _ := migrate.Entries(context.Background(), pc); n != 0 {
		t.Fatalf("aborted migration left %d entries", n)
	}
	pc.Close()
	os.WriteFile(blob, original, 0o600)
	// Drift between plan and apply is refused.
	plan, err = platform.PlanMigration(context.Background(), srcPath, dstPath)
	if err != nil || plan.State != "applicable" {
		t.Fatalf("plan %+v %v", plan, err)
	}
	migrate.WritePlan(planPath, plan)
	corrupt(func(tx catalogTx) error { return tx.Put("meta", []byte("drift"), []byte("1")) })
	if _, err := platform.ApplyMigration(context.Background(), planPath); err == nil || !strings.Contains(err.Error(), "drift") {
		t.Fatalf("apply after source drift: %v", err)
	}
	os.WriteFile(srcCatalog, backupCatalog, 0o600)
	if rep, err = platform.ApplyMigration(context.Background(), planPath); err != nil || rep.Result != "migrated" {
		t.Fatalf("apply %+v %v", rep, err)
	}
	t.Logf("migrated %d entries, %d blob files (%d bytes), %d records verified in %d ms", rep.Entries, rep.BlobFiles, rep.BlobBytes, rep.Records, rep.DurationMS)
	if sum, _ := migrate.FileSHA256(srcCatalog); sum != srcSum {
		t.Fatal("the source catalog changed")
	}
	// The platform on the destination serves the same state.
	cfg, err := platform.LoadConfig(dstPath)
	if err != nil {
		t.Fatal(err)
	}
	env.PlatformCfg = cfg
	env.StartPlatform()
	if env.Platform.Store.Catalog().Kind != "postgresql" {
		t.Fatal("not on the destination")
	}
	a, found, _ := env.Platform.Actions.Lookup(a1.ActionID)
	if !found || a.ActionID != a1.ActionID {
		t.Fatal("action missing after migration")
	}
	if r := act(t, env, g, probe, "x-synthetic-scanner", "migrate-key-0001"); !strings.Contains(string(r.body), a1.ActionID) {
		t.Fatalf("idempotency after migration: %d %s", r.status, r.body)
	}
	if err := env.Platform.Store.VerifyRecord(probe); err != nil {
		t.Fatal(err)
	}
	env.AdminClient().Do(context.Background(), "GET", "/v1/admin/audit?limit=500", nil, &page)
	if len(page.Entries) < audit {
		t.Fatalf("audit %d < %d", len(page.Entries), audit)
	}
}

// E03 SC-12: a restore pointed at existing state (the stopped platform's
// own catalog, bbolt or PostgreSQL) is refused before anything is written,
// and that state is left intact.
func TestRestoreNeverOverwritesExistingState(t *testing.T) {
	env := testenv.Start(t, testenv.Options{Archive: "none"})
	_, probe := world(t, env)
	var m contract.BackupManifest
	if err := env.AdminClient().Do(context.Background(), "POST", "/v1/admin/backups", contract.BackupRequest{Reason: "test"}, &m); err != nil {
		t.Fatal(err)
	}
	env.StopGateway()
	env.StopPlatform()
	own := writeConfig(t, env, "own-platform.json", func(*platform.Config) {})
	if _, err := platform.Restore(context.Background(), m.Directory, own); err == nil {
		t.Fatal("a restore over existing state was accepted")
	}
	env.StartPlatform()
	if err := env.Platform.Store.VerifyRecord(probe); err != nil {
		t.Fatalf("existing state after a refused restore: %v", err)
	}
}
