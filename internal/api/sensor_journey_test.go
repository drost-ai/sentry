package api_test

import (
	"context"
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

// TestIndependentSensorJourney runs the standard-library Python journey
// client (clients/python/conformance/e05_sensor_journey.py) as a separate
// process against the real platform, over public HTTP only: from a shell
// exec's incident to its relationships, paging, an audited raw read (and
// its refusal without the grant) and a cited assessment (and the refusal of
// an invalid citation and a cross-target query).
func TestIndependentSensorJourney(t *testing.T) {
	python, err := exec.LookPath("python3")
	if err != nil {
		t.Skip("python3 not available")
	}
	f := newSensorFixture(t)
	env := f.env
	ctx := context.Background()
	since := f.now().Add(-time.Second).Format(time.RFC3339Nano)
	f.commit(f.heartbeat(contract.SourceAvailable, true, 0))
	shell := f.exec("exec-journey-shell", []byte("-c id"))
	shell.Exec.Process.Binary = "/bin/sh"
	recs := []contract.SensorRecord{shell}
	for i := 0; i < 9; i++ {
		recs = append(recs, f.exec(fmt.Sprintf("exec-journey-%d", i), []byte("x")))
	}
	f.commit(recs...)
	admin := env.AdminClient()
	spec := contract.GrantSpec{Principal: env.Principals["defender"].PrincipalID, Targets: []string{testenv.Target}, Capabilities: []string{contract.CapRawRead, contract.CapAssessmentSubmit},
		Modes: []string{}, Constraints: contract.GrantConstraints{MaxDurationSeconds: 900, MaxConcurrentActions: 1, MaxActionsPerHour: 5, MaxImpactFraction: 0.5,
			OnInsufficientBaseline: "deny", MinEvidenceDurability: contract.DurabilityLocalDurable, MaxEvidenceAgeSeconds: 600, MaxPredicateConditions: 4}}
	if err := admin.Do(ctx, "POST", "/v1/admin/grants", spec, nil); err != nil {
		t.Fatal(err)
	}
	readerSpec := spec
	readerSpec.Principal, readerSpec.Capabilities = env.Principals["reader"].PrincipalID, []string{}
	if err := admin.Do(ctx, "POST", "/v1/admin/grants", readerSpec, nil); err != nil {
		t.Fatal(err)
	}
	env.WaitFor("escalation", 10*time.Second, func() bool { return len(env.Events("escalation.raised")) >= 1 })

	report := filepath.Join(t.TempDir(), "journey.json")
	cmd := exec.Command(python, "-I", "-B", filepath.Join(repoRoot(t), "clients", "python", "conformance", "e05_sensor_journey.py"),
		"--platform", env.PlatformURL(), "--investigator-token", filepath.Join(env.Dir, "secrets", "defender.token"), "--reader-token", filepath.Join(env.Dir, "secrets", "reader.token"),
		"--target", testenv.Target, "--pod", sensorPod, "--pod-name", "e05-client", "--since", since, "--planes", "process", "--report", report)
	cmd.Env = append(os.Environ(), "NO_PROXY=*", "no_proxy=*")
	out, err := cmd.CombinedOutput()
	if err != nil || !strings.Contains(string(out), "RESULT pass") {
		t.Fatalf("journey client: %v\n%s", err, out)
	}
	var r struct {
		Checks []map[string]any `json:"checks"`
	}
	data, _ := os.ReadFile(report)
	if json.Unmarshal(data, &r) != nil || len(r.Checks) < 10 {
		t.Fatalf("journey report: %s", data)
	}
	if strings.Contains(string(data), "-c id") {
		t.Fatal("the journey report holds source bytes")
	}
}
