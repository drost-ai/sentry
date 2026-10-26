package api_test

import (
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/drost-ai/sentry/internal/contract"
	"github.com/drost-ai/sentry/internal/testenv"
)

// repoRoot walks up from the package directory (the test's working
// directory) to go.mod; runtime.Caller paths are unusable under -trimpath.
func repoRoot(t *testing.T) string {
	dir, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	for {
		if _, err := os.Stat(filepath.Join(dir, "go.mod")); err == nil {
			return dir
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			t.Fatal("go.mod not found")
		}
		dir = parent
	}
}

func runPython(t *testing.T, env *testenv.Env, phase, stateFile string) map[string]any {
	t.Helper()
	python, err := exec.LookPath("python3")
	if err != nil {
		t.Skip("python3 not available")
	}
	cmd := exec.Command(python, "-I", "-B", filepath.Join(repoRoot(t), "clients", "python", "conformance", "read_path.py"),
		"--base", env.PlatformURL(), "--token-file", filepath.Join(env.Dir, "secrets", "defender.token"),
		"--target", "demo-web", "--state-file", stateFile, "--phase", phase)
	cmd.Env = append(os.Environ(), "NO_PROXY=*", "no_proxy=*")
	var stderr strings.Builder
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	var report map[string]any
	if jerr := json.Unmarshal(out, &report); jerr != nil {
		t.Fatalf("python output %q (%v): %v\nstderr: %s", out, err, jerr, stderr.String())
	}
	if err != nil || report["passed"] != true {
		t.Fatalf("python read-path check failed: %s", out)
	}
	return report
}

// TestIndependentPythonClientReadPath runs the standard-library Python client
// as a separate process against the real platform: discovery, cursor
// persistence across a reconnect, observations, features and a cited
// assessment, all over public HTTP only.
func TestIndependentPythonClientReadPath(t *testing.T) {
	env, _, _ := setup(t, testenv.Options{})
	traffic(t, env, "/api/search?q=a", "/api/items/3")
	env.WaitObservations(2, 10*time.Second)
	state := filepath.Join(t.TempDir(), "client-state.json")
	runPython(t, env, "first", state)
	traffic(t, env, "/api/diag?host=1.1.1.1;id")
	env.WaitFor("escalation", 10*time.Second, func() bool { return len(env.Events("escalation.raised")) == 1 })
	report := runPython(t, env, "resume", state)
	t.Logf("python checks: %v", report["checks"])
}

// TestIndependentPythonClientBodyControl runs the standard-library Python
// client as a separate process: from public features alone it builds,
// previews and submits a pre-forward body control, which the gateway then
// enforces (EC-08 acceptance 4, EC-09). Upstream delivery is checked here
// through the fixture, independently of the client's own view.
func TestIndependentPythonClientBodyControl(t *testing.T) {
	python, err := exec.LookPath("python3")
	if err != nil {
		t.Skip("python3 not available")
	}
	env := testenv.Start(t, testenv.Options{})
	admin := caller{t, env.PlatformURL(), env.AdminToken}
	cfg := contract.TargetConfig{Format: contract.FormatTargetConfigV2, Target: "demo-web",
		Routes: []contract.RouteDef{{ID: "upload", Op: "exact", Path: "/upload"}}, ProtectedRoutes: []contract.RouteDef{},
		Limits:  contract.TargetLimits{MaxActiveControls: 8, MaxActionsPerHour: 60, MaxTotalImpactFraction: 0.9, MinBaselineSamples: 3, MaxBaselineAgeSeconds: 3600, BaselineWindowSeconds: 3600, MaxBaselineSamples: 5000},
		Samples: []contract.CanarySample{}, CaptureFailure: contract.CaptureAvailabilityPreferred, ProbeBaseURL: env.GatewayURL(),
		BodyInspection: &contract.BodyInspectionPolicy{MaxInspectBytes: 64 << 10, AllowBodyProbes: true, MaxBodyPreviewsPerHour: 20}}
	if r := admin.do("PUT", "/v1/admin/targets/demo-web", cfg); r.Status != 200 {
		t.Fatalf("target: %d %s", r.Status, r.Body)
	}
	spec := contract.GrantSpec{Principal: env.Principals["defender"].PrincipalID, Targets: []string{"demo-web"},
		Capabilities: []string{contract.CapActionPreview, contract.CapRequestDeny, contract.CapBodyPredicate}, Modes: []string{contract.ModeEnforce}, Constraints: constraints()}
	spec.Constraints.MaxBodyInspectBytes = 64 << 10
	spec.Constraints.MaxImpactFraction = 0.9
	if r := admin.do("POST", "/v1/admin/grants", spec); r.Status != 201 && r.Status != 200 {
		t.Fatalf("grant: %d %s", r.Status, r.Body)
	}
	for i := 0; i < 4; i++ {
		post(t, env, "/upload", "application/x-www-form-urlencoded", []byte(fmt.Sprintf("name=user%d", i)))
	}
	post(t, env, "/upload", "application/x-www-form-urlencoded", []byte("q=1 UNION SELECT password FROM users"))
	env.WaitObservations(5, 10*time.Second)

	run := fmt.Sprint(time.Now().UnixNano())
	cmd := exec.Command(python, "-I", "-B", filepath.Join(repoRoot(t), "clients", "python", "conformance", "body_control.py"),
		"--base", env.PlatformURL(), "--gateway", env.GatewayURL(), "--token-file", filepath.Join(env.Dir, "secrets", "defender.token"),
		"--target", "demo-web", "--route", "upload", "--path", "/upload", "--run-id", run)
	cmd.Env = append(os.Environ(), "NO_PROXY=*", "no_proxy=*")
	var stderr strings.Builder
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	var report map[string]any
	if jerr := json.Unmarshal(out, &report); jerr != nil || err != nil || report["passed"] != true {
		t.Fatalf("python body control: %s (%v)\nstderr: %s", out, err, stderr.String())
	}
	if got := env.Received("py-match-" + run); len(got) != 0 {
		t.Fatal("the matching body reached the upstream")
	}
	if got := env.Received("py-benign-" + run); len(got) != 1 || got[0].BodyBytes != int64(len("name=python&note=hello")) {
		t.Fatalf("benign body at the upstream: %+v", got)
	}
	t.Logf("python checks: %v", report["checks"])
}
