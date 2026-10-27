package main

import (
	"bytes"
	"encoding/json"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"
)

// TestE03ScenarioAgainstCustodyFoundation runs the independent contract
// client (clients/python/conformance/e03_scenario.py) in phases against a
// freshly applied two-gateway direct-tls foundation of real processes with
// E03 custody: a local archive with separate preservation keys, a
// custodian, a standing local_durable grant (defender) and a committed-only
// grant (defender-b), on the catalog SENTRY_TEST_CATALOG selects (bbolt, or
// PostgreSQL as the reference profile). The operator steps between phases
// are faults and restarts only; every assertion is the client's, through
// public HTTP. SENTRY_E03_REPORT, when set, receives the sanitized phase
// reports.
func TestE03ScenarioAgainstCustodyFoundation(t *testing.T) {
	if testing.Short() {
		t.Skip("real processes")
	}
	python, err := exec.LookPath("python3")
	if err != nil {
		t.Skip("python3 not available; the contract client scenario was not run")
	}
	work := t.TempDir()
	bin := filepath.Join(work, "bin")
	buildBinaries(t, bin)
	dir := filepath.Join(work, "foundation")
	os.Mkdir(dir, 0o700)
	profile := writeEdgeProfile(t, dir, bin, "two-gateway", func(p map[string]any) {
		p["installation"] = "e03-scenario"
		p["archive"] = map[string]any{"adapter": "local", "keys": map[string]any{"provider": "local"}, "preservation_keys": map[string]any{"provider": "local"}}
		clients := p["clients"].([]any)
		var constraints map[string]any
		for _, c := range clients {
			c := c.(map[string]any)
			grant := c["grant"].(map[string]any)
			if c["name"] == "defender-b" {
				// The committed-only grant: it may act only on evidence
				// the archive has committed.
				cons := map[string]any{}
				for k, v := range grant["constraints"].(map[string]any) {
					cons[k] = v
				}
				cons["min_evidence_durability"] = "remote_committed"
				grant["constraints"] = cons
			}
			if c["name"] == "defender" {
				constraints = grant["constraints"].(map[string]any)
			}
		}
		p["clients"] = append(clients, map[string]any{"name": "custodian", "role": "custodian", "grant": map[string]any{
			"capabilities": []string{"retention.administer", "evidence.hold"}, "constraints": constraints}})
	})
	start := time.Now()
	if out, err := drostctl(t, bin, "apply", "-profile", profile, "-auto-approve"); err != nil {
		t.Fatalf("apply: %v %s", err, out)
	}
	t.Cleanup(func() { drostctl(t, bin, "stop", "-profile", profile) })
	if out, err := drostctl(t, bin, "start", "-profile", profile); err != nil {
		t.Fatalf("start: %v %s", err, out)
	}
	t.Logf("apply + start of the custody foundation: %v", time.Since(start).Round(time.Millisecond))
	state := filepath.Join(dir, ".state")

	root, _ := filepath.Abs(filepath.Join("..", ".."))
	scenarioState := filepath.Join(work, "scenario-state.json")
	var reports []phaseReport
	run := func(phase string) phaseReport {
		t.Helper()
		cmd := exec.Command(python, "-I", "-B", filepath.Join(root, "clients", "python", "conformance", "e03_scenario.py"),
			"--profile", profile, "--state-file", scenarioState, "--phase", phase)
		cmd.Env = append(os.Environ(), "NO_PROXY=*", "no_proxy=*")
		var stderr bytes.Buffer
		cmd.Stderr = &stderr
		out, err := cmd.Output()
		var rep phaseReport
		if jerr := json.Unmarshal(out, &rep); jerr != nil {
			t.Fatalf("phase %s output %q (%v): %v\n%s", phase, out, err, jerr, stderr.String())
		}
		for _, c := range rep.Checks {
			if !c.Passed {
				t.Errorf("phase %s check %s failed: %s", phase, c.ID, c.Detail)
			}
		}
		if !rep.Passed {
			t.Fatalf("phase %s failed\n%s", phase, stderr.String())
		}
		reports = append(reports, rep)
		return rep
	}

	run("custody")

	// Operator: the archive becomes unwritable (its directories read-only)
	// while traffic continues; then it is restored.
	archiveDir := filepath.Join(state, "platform-archive")
	var dirs []string
	filepath.WalkDir(archiveDir, func(p string, d fs.DirEntry, err error) error {
		if err == nil && d.IsDir() {
			dirs = append(dirs, p)
		}
		return nil
	})
	for _, d := range dirs {
		os.Chmod(d, 0o500)
	}
	restored := false
	restore := func() {
		if !restored {
			for _, d := range dirs {
				os.Chmod(d, 0o700)
			}
			restored = true
		}
	}
	t.Cleanup(restore)
	run("outage")
	restore()
	run("recovered")

	run("retention")

	// Operator: restart every component (catalog, platform, gateways).
	restart := time.Now()
	if out, err := drostctl(t, bin, "restart", "-profile", profile); err != nil {
		t.Fatalf("restart: %v %s", err, out)
	}
	t.Logf("drostctl restart: %v", time.Since(restart).Round(time.Millisecond))
	run("restarted")

	n := 0
	for _, r := range reports {
		n += len(r.Checks)
	}
	t.Logf("%d client checks passed across %d phases", n, len(reports))
	if dst := os.Getenv("SENTRY_E03_REPORT"); dst != "" {
		catalog := "bbolt"
		if os.Getenv("SENTRY_TEST_CATALOG") == "postgresql" {
			catalog = "postgresql"
		}
		out, _ := json.MarshalIndent(map[string]any{"format": "drost.sentry.e03-scenario-report.v1", "catalog": catalog, "archive": "local (engineering)", "phases": reports}, "", "  ")
		os.WriteFile(dst, append(out, '\n'), 0o600)
	}
}
