package api_test

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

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
