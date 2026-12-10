package gateway_test

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/drost-ai/sentry/internal/contract"
	"github.com/drost-ai/sentry/internal/gatewayconfig"
	"github.com/drost-ai/sentry/internal/testenv"
)

// TestDrostLoopHarness is not a test of Sentry. It is how Drost Loop's own
// suite gets a real platform and a real hit_only gateway to run against.
//
// With DROST_LOOP_HARNESS_FILE set, it starts both in front of a small
// application, configures a target with body inspection, and gives the
// "defender" principal the grant a synthesizer holds. It writes where they
// are, and the principal's token, to that file, and then waits for the file
// "<name>.done" to appear: whoever started it runs against the environment
// meanwhile and creates that file when finished. Without the variable it is
// skipped.
func TestDrostLoopHarness(t *testing.T) {
	out := os.Getenv("DROST_LOOP_HARNESS_FILE")
	if out == "" {
		t.Skip("DROST_LOOP_HARNESS_FILE is not set: this harness is started by Drost Loop's tests")
	}
	app := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		w.Header().Set("Content-Type", "application/json")
		if strings.Contains(strings.ToUpper(r.URL.RawQuery), "UNION") {
			_, _ = w.Write([]byte(`{"rows":["3.45.1"]}`))
			return
		}
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer app.Close()

	env := testenv.Start(t, testenv.Options{
		FailurePolicy:    contract.CaptureAvailabilityPreferred,
		CaptureMode:      gatewayconfig.CaptureModeHitOnly,
		UpstreamOverride: app.URL,
	})
	cfg := contract.TargetConfig{
		Format:          contract.FormatTargetConfigV2,
		Target:          "demo-web",
		Routes:          []contract.RouteDef{{ID: "api", Op: "prefix", Path: "/api/"}},
		ProtectedRoutes: []contract.RouteDef{{ID: "status", Op: "exact", Path: "/api/status"}},
		Limits: contract.TargetLimits{
			MaxActiveControls: 8, MaxActionsPerHour: 100, MaxTotalImpactFraction: 0.9, MaxUnknownImpactControls: 4,
			MinBaselineSamples: 3, MaxBaselineAgeSeconds: 3600, BaselineWindowSeconds: 3600, MaxBaselineSamples: 5000,
		},
		BodyInspection: &contract.BodyInspectionPolicy{MaxInspectBytes: 64 << 10, AllowIndeterminatePass: true, AllowBodyProbes: true, MaxBodyPreviewsPerHour: 100},
		Samples:        []contract.CanarySample{},
		ProbeBaseURL:   env.GatewayURL(),
		CaptureFailure: contract.CaptureAvailabilityPreferred,
	}
	if err := env.AdminClient().Do(context.Background(), "PUT", "/v1/admin/targets/demo-web", cfg, nil); err != nil {
		t.Fatalf("put target config: %v", err)
	}
	var grant contract.Grant
	if err := env.AdminClient().Do(context.Background(), "POST", "/v1/admin/grants", contract.GrantSpec{
		Principal: env.Principals["defender"].PrincipalID,
		Targets:   []string{"demo-web"},
		Capabilities: []string{contract.CapActionPreview, contract.CapRequestDeny, contract.CapBodyPredicate,
			contract.CapDetectionRuleManage, contract.CapExternalProofCitation},
		Modes: []string{contract.ModeSimulate, contract.ModeEnforce},
		Constraints: contract.GrantConstraints{
			MaxDurationSeconds: 3600, MaxConcurrentActions: 4, MaxActionsPerHour: 50, MaxImpactFraction: 0.5,
			OnInsufficientBaseline: "allow", MinEvidenceDurability: contract.DurabilityLocalDurable, MaxEvidenceAgeSeconds: 3600,
			MaxPredicateConditions: 8, MaxBodyInspectBytes: 64 << 10,
		},
	}, &grant); err != nil {
		t.Fatalf("create grant: %v", err)
	}

	raw, err := json.Marshal(map[string]any{
		"platform_url": env.PlatformURL(), "gateway_url": env.GatewayURL(), "token": env.Tokens["defender"],
		"grant_id": grant.GrantID, "grant_revision": grant.Revision, "target": "demo-web",
	})
	if err != nil {
		t.Fatal(err)
	}
	// Written whole or not at all: the reader waits for the name to appear.
	if err := os.WriteFile(out+".part", raw, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(out+".part", out); err != nil {
		t.Fatal(err)
	}
	wait := 5 * time.Minute
	if given, err := time.ParseDuration(os.Getenv("DROST_LOOP_HARNESS_WAIT")); err == nil && given > 0 {
		wait = given
	}
	for deadline := time.Now().Add(wait); time.Now().Before(deadline); time.Sleep(100 * time.Millisecond) {
		if _, err := os.Stat(out + ".done"); err == nil {
			return
		}
	}
	t.Fatalf("nothing created %s.done within %s", out, wait)
}
