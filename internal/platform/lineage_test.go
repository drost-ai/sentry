package platform_test

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/drost-ai/sentry/internal/catalog/pgcat"
	"github.com/drost-ai/sentry/internal/contract"
	"github.com/drost-ai/sentry/internal/pgtest"
	"github.com/drost-ai/sentry/internal/platform"
	"github.com/drost-ai/sentry/internal/testenv"
)

// protect replaces demo-web's protected routes, which advances its set
// revision by one.
func protect(t *testing.T, env *testenv.Env, path string) {
	t.Helper()
	var cfg contract.TargetConfig
	if err := env.AdminClient().Do(context.Background(), "GET", "/v1/admin/targets/demo-web", nil, &cfg); err != nil {
		t.Fatal(err)
	}
	cfg.ProtectedRoutes = []contract.RouteDef{{ID: "health", Op: "exact", Path: "/healthz"}, {ID: "extra", Op: "exact", Path: path}}
	if err := env.AdminClient().Do(context.Background(), "PUT", "/v1/admin/targets/demo-web", cfg, nil); err != nil {
		t.Fatal(err)
	}
}

// E03-A33 (SC-12, SL-04): one backup restored twice gives two recovery
// histories with the same generation number. Each restore has its own
// incarnation: the second refuses the first's event cursors whatever
// their position, and a gateway holding the first history's policy set,
// at the very revision number the second reaches with other content,
// installs the second's set instead of keeping its own, and its pending
// acknowledgment of the first's set is not taken as one of the second's.
func TestRepeatedRestoreKeepsHistoriesApart(t *testing.T) {
	env := testenv.Start(t, testenv.Options{Archive: "none"})
	g, probe := world(t, env)
	if r := act(t, env, g, probe, "x-synthetic-scanner", "lineage-key-0001"); r.status != 201 {
		t.Fatalf("action %d %s", r.status, r.body)
	}
	var m contract.BackupManifest
	if err := env.AdminClient().Do(context.Background(), "POST", "/v1/admin/backups", contract.BackupRequest{Reason: "lineage test"}, &m); err != nil {
		t.Fatal(err)
	}
	env.StopPlatform()
	pg := env.PlatformCfg.Catalog != nil && env.PlatformCfg.Catalog.Backend == "postgresql"
	restore := func(n int) string {
		dsn := fmt.Sprintf("lineage-%d.dsn", n)
		if pg {
			db := pgtest.Shared(t).NewDatabase(t)
			if _, err := pgcat.Migrate(context.Background(), pgcat.MigrateOptions{OwnerDSN: db.OwnerDSN, Schema: "sentry_restored", RuntimeRole: "sentry_runtime", AllowInsecureLocal: true}); err != nil {
				t.Fatal(err)
			}
			os.WriteFile(filepath.Join(env.Dir, "secrets", dsn), []byte(db.RuntimeDSN), 0o600)
		}
		path := writeConfig(t, env, fmt.Sprintf("lineage-%d.json", n), func(c *platform.Config) {
			c.StateDir = filepath.Join(env.Dir, fmt.Sprintf("lineage-state-%d", n))
			if pg {
				c.Catalog = &platform.CatalogConfig{Backend: "postgresql", PostgreSQL: &platform.PostgreSQLConfig{DSNFile: "secrets/" + dsn, Schema: "sentry_restored", AllowInsecureLocal: true}}
			}
		})
		if rep, err := platform.Restore(context.Background(), m.Directory, path); err != nil {
			t.Fatalf("restore %d: %+v %v", n, rep, err)
		}
		cfg, err := platform.LoadConfig(path)
		if err != nil {
			t.Fatal(err)
		}
		env.PlatformCfg = cfg
		env.StartPlatform()
		return env.Platform.Store.Incarnation()
	}
	installed := func(what string, inc string, rev uint64) {
		t.Helper()
		env.WaitFor(what, 20*time.Second, func() bool {
			r, _ := env.Gateway.Executor.Installed()
			return env.Gateway.Executor.Incarnation() == inc && r == rev
		})
	}

	// History A: the gateway installs its set after three changes.
	incA := restore(1)
	for i := 0; i < 3; i++ {
		protect(t, env, fmt.Sprintf("/a-only-%d", i))
	}
	revA := env.Platform.Actions.SetRevision("demo-web")
	installed("history A's set", incA, revA)
	get(t, env, "/api/search?q=history-a")
	env.WaitTransactions(11, 10*time.Second)
	cursorA := drain(t, env)
	genA := env.Platform.Store.RestoreGeneration()
	env.StopGateway()
	env.StopPlatform()

	// History B, from the same backup: the same generation, another
	// incarnation, and three different changes reach revision revA.
	incB := restore(2)
	if incB == incA || incB == "" || env.Platform.Store.RestoreGeneration() != genA {
		t.Fatalf("incarnations %q and %q, generations %d and %d", incA, incB, genA, env.Platform.Store.RestoreGeneration())
	}
	for i := 0; i < 3; i++ {
		protect(t, env, fmt.Sprintf("/b-only-%d", i))
	}
	if rev := env.Platform.Actions.SetRevision("demo-web"); rev != revA {
		t.Fatalf("history B reached revision %d, not %d", rev, revA)
	}
	if _, r := events(t, env, cursorA); r.code() != contract.ErrCursorExpired {
		t.Fatalf("history A's cursor in history B: %d %s", r.status, r.body)
	}
	// An acknowledgment of history A's set at that revision (sent before
	// the executor fetched anything from history B) is stale here.
	now := time.Now()
	staleAck := contract.ExecutorAck{Format: contract.FormatExecutorAck, Target: "demo-web", SetRevision: revA, AppliedAt: now, GatewayClock: now, Results: []contract.PolicyApplyResult{}}
	if r := do(t, env, env.Tokens["gw-1-executor"], "POST", "/v1/executor/acks", staleAck); r.code() != contract.ErrStaleRevision {
		t.Fatalf("history A's acknowledgment in history B: %d %s", r.status, r.body)
	}
	// The gateway restarts with history A's set cached and its
	// acknowledgment pending.
	env.StartGateway()
	installed("history B's set", incB, revA)
	if _, r := events(t, env, ""); r.status != 200 {
		t.Fatalf("events from the beginning: %d %s", r.status, r.body)
	}
	// The gateway's own acknowledgment, executor-ack v2 naming history B,
	// was accepted.
	gw := env.Principals["gw-1-executor"].PrincipalID
	env.WaitFor("the gateway's acknowledgment of history B's set", 10*time.Second, func() bool {
		for _, st := range env.Platform.Actions.Executors() {
			if st.Principal == gw && st.AckedSet == revA && st.LastAck.After(env.Platform.Store.Now().Add(-time.Minute)) {
				return true
			}
		}
		return false
	})
	// SL2-01: delayed receipts that do not name history B are refused
	// although the executor has polled history B: polling binds nothing.
	inst := env.Gateway.Executor.Instance()
	receipt := func(format, incarnation string) contract.ExecutorAck {
		now := time.Now()
		a := contract.ExecutorAck{Format: format, Target: "demo-web", SetRevision: revA, AppliedAt: now, GatewayClock: now, Results: []contract.PolicyApplyResult{}}
		if format == contract.FormatExecutorAckV2 {
			a.Instance, a.TrustRule, a.TrustRevision, a.Incarnation = &inst, contract.DirectTrustRule, 1, incarnation
		}
		return a
	}
	for _, c := range []struct {
		name   string
		ack    contract.ExecutorAck
		reason string
	}{
		{"v1 (no history)", receipt(contract.FormatExecutorAck, ""), "restore_incarnation_required"},
		{"v2 without a history", receipt(contract.FormatExecutorAckV2, ""), "restore_incarnation_required"},
		{"v2 naming history A", receipt(contract.FormatExecutorAckV2, incA), "other_recovery_history"},
	} {
		r := do(t, env, env.Tokens["gw-1-executor"], "POST", "/v1/executor/acks", c.ack)
		var body contract.ErrorBody
		json.Unmarshal(r.body, &body)
		if r.code() != contract.ErrStaleRevision || body.Error.Details["reason"] != c.reason {
			t.Fatalf("delayed receipt %s after polling history B: %d %s", c.name, r.status, r.body)
		}
	}
	if r := do(t, env, env.Tokens["gw-1-executor"], "POST", "/v1/executor/acks", receipt(contract.FormatExecutorAckV2, incB)); r.status/100 != 2 {
		t.Fatalf("a receipt naming history B: %d %s", r.status, r.body)
	}
	// An executor that does not name incarnations (before E03), first
	// polling this history with history A's revision, is given a new
	// revision of this history's set, which it installs.
	var legacy contract.IssuedCredential
	if err := env.AdminClient().Do(context.Background(), "POST", "/v1/admin/principals", contract.CreatePrincipalRequest{Name: "legacy-executor", Role: contract.RoleExecutor, Target: "demo-web"}, &legacy); err != nil {
		t.Fatal(err)
	}
	r := do(t, env, legacy.Token, "GET", fmt.Sprintf("/v1/executor/policy-set?after=%d&wait=0", revA), nil)
	var set contract.PolicySet
	json.Unmarshal(r.body, &set)
	if r.status != 200 || set.SetRevision != revA+1 || set.Incarnation != incB {
		t.Fatalf("legacy executor's first poll: %d %s", r.status, r.body)
	}
	if r := do(t, env, legacy.Token, "GET", fmt.Sprintf("/v1/executor/policy-set?after=%d&wait=0", revA+1), nil); r.status != 200 || !strings.Contains(string(r.body), fmt.Sprintf(`"set_revision":%d`, revA+1)) {
		t.Fatalf("legacy executor's second poll: %d %s", r.status, r.body)
	}
	// Its acknowledgments cannot name the history, so a restored platform
	// refuses them and says the executor must be upgraded.
	at := time.Now()
	r = do(t, env, legacy.Token, "POST", "/v1/executor/acks", contract.ExecutorAck{Format: contract.FormatExecutorAck, Target: "demo-web", SetRevision: revA + 1, AppliedAt: at, GatewayClock: at, Results: []contract.PolicyApplyResult{}})
	if r.code() != contract.ErrStaleRevision || !strings.Contains(string(r.body), "upgraded") {
		t.Fatalf("legacy executor's acknowledgment: %d %s", r.status, r.body)
	}
}

// E03-A33 (SC-12, SL-04): rolling back to an older snapshot after a
// restore of a newer one. The newer history's cursors are refused whatever
// their position; the original history's cursors stay valid up to the
// older snapshot and are refused past it.
func TestOlderSnapshotRollbackRefusesNewerHistoryCursors(t *testing.T) {
	env := testenv.Start(t, testenv.Options{Archive: "none"})
	world(t, env)
	pg := env.PlatformCfg.Catalog != nil && env.PlatformCfg.Catalog.Backend == "postgresql"
	backup := func(reason string) contract.BackupManifest {
		var m contract.BackupManifest
		if err := env.AdminClient().Do(context.Background(), "POST", "/v1/admin/backups", contract.BackupRequest{Reason: reason}, &m); err != nil {
			t.Fatal(err)
		}
		return m
	}
	restore := func(n int, m contract.BackupManifest) {
		dsn := fmt.Sprintf("rollback-%d.dsn", n)
		if pg {
			db := pgtest.Shared(t).NewDatabase(t)
			if _, err := pgcat.Migrate(context.Background(), pgcat.MigrateOptions{OwnerDSN: db.OwnerDSN, Schema: "sentry_restored", RuntimeRole: "sentry_runtime", AllowInsecureLocal: true}); err != nil {
				t.Fatal(err)
			}
			os.WriteFile(filepath.Join(env.Dir, "secrets", dsn), []byte(db.RuntimeDSN), 0o600)
		}
		path := writeConfig(t, env, fmt.Sprintf("rollback-%d.json", n), func(c *platform.Config) {
			c.StateDir = filepath.Join(env.Dir, fmt.Sprintf("rollback-state-%d", n))
			if pg {
				c.Catalog = &platform.CatalogConfig{Backend: "postgresql", PostgreSQL: &platform.PostgreSQLConfig{DSNFile: "secrets/" + dsn, Schema: "sentry_restored", AllowInsecureLocal: true}}
			}
		})
		if rep, err := platform.Restore(context.Background(), m.Directory, path); err != nil {
			t.Fatalf("restore %d: %+v %v", n, rep, err)
		}
		cfg, err := platform.LoadConfig(path)
		if err != nil {
			t.Fatal(err)
		}
		env.PlatformCfg = cfg
		env.StartPlatform()
	}
	before := drain(t, env)
	older := backup("older")
	get(t, env, "/api/search?q=after-the-older-snapshot")
	env.WaitTransactions(11, 10*time.Second)
	original := drain(t, env)
	newer := backup("newer")
	env.StopPlatform()

	restore(1, newer)
	get(t, env, "/api/search?q=newer-history")
	env.WaitTransactions(12, 10*time.Second)
	newerHistory := drain(t, env)
	env.StopPlatform()

	restore(2, older)
	if _, r := events(t, env, newerHistory); r.code() != contract.ErrCursorExpired {
		t.Fatalf("the newer history's cursor after the rollback: %d %s", r.status, r.body)
	}
	if _, r := events(t, env, original); r.code() != contract.ErrCursorExpired {
		t.Fatalf("an original cursor past the older snapshot: %d %s", r.status, r.body)
	}
	if _, r := events(t, env, before); r.status != 200 {
		t.Fatalf("an original cursor before the older snapshot: %d %s", r.status, r.body)
	}
	if got := env.Platform.Store.RestoreGeneration(); got != 1 {
		t.Fatalf("restore generation after the rollback: %d", got)
	}
}
