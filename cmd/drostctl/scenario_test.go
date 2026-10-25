package main

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

// TestE01ScenarioAgainstFreshNativeFoundation runs the independent
// deterministic contract client (clients/python/conformance/e01_scenario.py)
// against a freshly applied native foundation built from this tree. The
// client uses only the public HTTP API, its own token files and the
// fixture's introspection endpoint. SENTRY_E01_REPORT, when set, receives
// the sanitized JSON report.
func TestE01ScenarioAgainstFreshNativeFoundation(t *testing.T) {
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
	profile := writeProfile(t, dir, bin, func(p map[string]any) { p["installation"] = "e01-scenario" })
	if out, err := drostctl(t, bin, "apply", "-profile", profile, "-auto-approve"); err != nil {
		t.Fatalf("apply: %v %s", err, out)
	}
	t.Cleanup(func() { drostctl(t, bin, "stop", "-profile", profile) })
	if out, err := drostctl(t, bin, "start", "-profile", profile); err != nil {
		t.Fatalf("start: %v %s", err, out)
	}
	report := filepath.Join(work, "e01-report.json")
	root, _ := filepath.Abs(filepath.Join("..", ".."))
	cmd := exec.Command(python, "-I", "-B", filepath.Join(root, "clients", "python", "conformance", "e01_scenario.py"),
		"--profile", profile, "--drostctl", filepath.Join(bin, "drostctl"), "--report", report)
	out, err := cmd.CombinedOutput()
	var rep struct {
		Passed bool `json:"passed"`
		Checks []struct {
			ID     string `json:"id"`
			Passed bool   `json:"passed"`
			Detail string `json:"detail"`
		} `json:"checks"`
		Timings     map[string]any `json:"timings"`
		Identifiers map[string]any `json:"identifiers"`
	}
	data, rerr := os.ReadFile(report)
	if rerr == nil {
		json.Unmarshal(data, &rep)
	}
	for _, c := range rep.Checks {
		if !c.Passed {
			t.Errorf("check %s failed: %s", c.ID, c.Detail)
		}
	}
	if err != nil || !rep.Passed {
		t.Fatalf("scenario: %v\n%s", err, out)
	}
	if rep.Identifiers["escalation_reason"] != "new_incident" {
		t.Errorf("fresh foundation should raise a new-incident escalation, got %v", rep.Identifiers["escalation_reason"])
	}
	t.Logf("%d checks passed; timings %v", len(rep.Checks), rep.Timings)
	if dst := os.Getenv("SENTRY_E01_REPORT"); dst != "" {
		os.WriteFile(dst, data, 0o600)
	}
}
