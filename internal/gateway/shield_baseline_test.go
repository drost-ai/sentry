package gateway_test

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/drost-ai/sentry/internal/contract"
	"github.com/drost-ai/sentry/internal/gatewayconfig"
	"github.com/drost-ai/sentry/internal/testenv"
)

// A gateway in hit_only capture records a request only when a policy or a
// detector matched it. Those records are not a sample of the target's
// traffic, so an impact preview leaves them out of its baseline. Counted in,
// a well-aimed deny of an attack that was just recorded would match nearly
// all "recent traffic" and be refused for touching too much of it, and a
// broad deny of a route nothing had matched yet would look harmless.
func TestHitOnlyRecordsAreNotAnImpactBaseline(t *testing.T) {
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer up.Close()
	env := testenv.Start(t, testenv.Options{
		FailurePolicy:    contract.CaptureAvailabilityPreferred,
		CaptureMode:      gatewayconfig.CaptureModeHitOnly,
		UpstreamOverride: up.URL,
	})
	cfg := contract.TargetConfig{
		Format:          contract.FormatTargetConfigV2,
		Target:          "demo-web",
		Routes:          []contract.RouteDef{{ID: "api", Op: "prefix", Path: "/api/"}},
		ProtectedRoutes: []contract.RouteDef{{ID: "status", Op: "exact", Path: "/api/status"}},
		Limits: contract.TargetLimits{
			MaxActiveControls: 8, MaxActionsPerHour: 100, MaxTotalImpactFraction: 0.9, MaxUnknownImpactControls: 4,
			MinBaselineSamples: 2, MaxBaselineAgeSeconds: 3600, BaselineWindowSeconds: 3600, MaxBaselineSamples: 5000,
		},
		Samples:        []contract.CanarySample{},
		ProbeBaseURL:   env.GatewayURL(),
		CaptureFailure: contract.CaptureAvailabilityPreferred,
	}
	if err := env.AdminClient().Do(context.Background(), "PUT", "/v1/admin/targets/demo-web", cfg, nil); err != nil {
		t.Fatalf("put target config: %v", err)
	}
	grant := func(onInsufficient string) contract.Grant {
		t.Helper()
		var g contract.Grant
		if err := env.AdminClient().Do(context.Background(), "POST", "/v1/admin/grants", contract.GrantSpec{
			Principal:    env.Principals["defender"].PrincipalID,
			Targets:      []string{"demo-web"},
			Capabilities: []string{contract.CapActionPreview, contract.CapRequestDeny, contract.CapDetectionRuleManage, contract.CapExternalProofCitation},
			Modes:        []string{contract.ModeSimulate, contract.ModeEnforce},
			Constraints: contract.GrantConstraints{
				MaxDurationSeconds: 3600, MaxConcurrentActions: 4, MaxActionsPerHour: 50, MaxImpactFraction: 0.5,
				OnInsufficientBaseline: onInsufficient, MinEvidenceDurability: contract.DurabilityLocalDurable,
				MaxEvidenceAgeSeconds: 3600, MaxPredicateConditions: 8,
			},
		}, &g); err != nil {
			t.Fatalf("create grant: %v", err)
		}
		return g
	}
	allowing, strict := grant("allow"), grant("deny")

	marker := &contract.RequestPredicate{
		Methods: []string{"GET"},
		Route:   &contract.RouteSelector{Path: &contract.PathMatch{Op: "exact", Value: "/api/items"}},
		Query:   []contract.FieldCondition{{Name: "filter", Op: "regex", Value: `magic_vuln_marker_[0-9]+`, CaseInsensitive: true}},
	}
	sum := sha256.Sum256([]byte("drost.loop.exploit-proof.v1:baseline"))
	digest := hex.EncodeToString(sum[:])
	if status := doStatus(t, env.Client("defender"), "POST", "/v1/detection-rules", contract.DetectionRuleRequest{
		Format: contract.FormatDetectionRuleRequest, Target: "demo-web", GrantID: allowing.GrantID, GrantRevision: allowing.Revision,
		RuleName: "loop_baseline_marker", ExternalFindingID: "fn_baseline_001", ProofDigest: digest, Severity: "high",
		Class: contract.ClassAttempt, Predicate: *marker, Reason: "detects the marker", IdempotencyKey: "det-rule-baseline-001",
		AgentName: "drost-synthesizer", AgentVersion: "0.3.0",
	}, nil); status != http.StatusCreated {
		t.Fatalf("create detection rule: want 201, got %d", status)
	}

	// The rule reaches the gateway a moment after it is created, behind the
	// revisions the target and the grants above produced: counting revisions
	// would guess which of them carries it. So a marker request is sent until
	// one is recorded, which only the rule at the gateway can cause.
	recorded := func() int { return len(env.WaitTransactions(0, time.Second)) }
	primed := 0
	env.WaitFor("the detection rule at the gateway", 60*time.Second, func() bool {
		primed++
		if resp := send(t, env, "GET", fmt.Sprintf("/api/items?filter=magic_vuln_marker_9%d", primed), ""); resp.StatusCode != http.StatusOK {
			t.Fatalf("a detected request is still forwarded: got %d", resp.StatusCode)
		}
		return recorded() > 0
	})
	// Every marker request from the first recorded one on is recorded. Let
	// those already sent arrive, then count from there.
	before := recorded()
	for settled := time.Now(); time.Since(settled) < 2*time.Second; time.Sleep(100 * time.Millisecond) {
		if n := recorded(); n != before {
			before, settled = n, time.Now()
		}
	}

	// Four requests the detector matches are recorded. Four it does not match are not.
	for i := 0; i < 4; i++ {
		if resp := send(t, env, "GET", fmt.Sprintf("/api/items?filter=magic_vuln_marker_%d", i), ""); resp.StatusCode != http.StatusOK {
			t.Fatalf("a detected request is still forwarded: got %d", resp.StatusCode)
		}
		if resp := send(t, env, "GET", fmt.Sprintf("/api/items?filter=legitimate_%d", i), ""); resp.StatusCode != http.StatusOK {
			t.Fatalf("a legitimate request returned %d", resp.StatusCode)
		}
	}
	env.WaitTransactions(before+4, 60*time.Second)
	if n := recorded(); n != before+4 {
		t.Fatalf("%d requests are recorded; the %d the detector matched before and the 4 it matched now make %d", n, before, before+4)
	}
	leftOut := fmt.Sprintf("%d observations recorded in hit_only capture were left out", before+4)

	// The deny matches every recorded request, and none of them counts: what was
	// recorded is what was matched, and says nothing of the traffic that was not.
	var preview contract.ImpactPreview
	if status := doStatus(t, env.Client("defender"), "POST", "/v1/actions/preview",
		contract.PreviewRequest{Type: contract.ActionRequestDeny, Target: "demo-web", Deny: marker}, &preview); status != http.StatusOK {
		t.Fatalf("preview: want 200, got %d", status)
	}
	if preview.State != "insufficient" || preview.Baseline.Considered != 0 || preview.Baseline.Matched != 0 || preview.Baseline.MatchedFraction != 0 {
		t.Fatalf("hit_only records must not be the baseline: state %s, baseline %+v", preview.State, preview.Baseline)
	}
	said := false
	for _, reason := range preview.Reasons {
		if len(reason) > 128 {
			t.Fatalf("a reason is longer than the contract allows: %q", reason)
		}
		said = said || strings.HasPrefix(reason, leftOut)
	}
	if !said {
		t.Fatalf("the preview must say what it left out: %q", preview.Reasons)
	}

	request := func(g contract.Grant, key string) contract.ActionRequest {
		return contract.ActionRequest{
			Format: contract.FormatActionRequestV2, Type: contract.ActionRequestDeny, Target: "demo-web", Mode: contract.ModeEnforce,
			DurationSeconds: 600, GrantID: g.GrantID, GrantRevision: g.Revision, PreviewID: preview.PreviewID,
			Citations: contract.Citations{ExternalFindingID: "fn_baseline_001", ProofDigest: digest}, Reason: "denies the marker",
			IdempotencyKey: key, Deny: marker, AgentName: "drost-synthesizer", AgentVersion: "0.3.0", ExternalFindingID: "fn_baseline_001",
		}
	}
	// Without a baseline the grant decides. One that requires a baseline refuses the deny; one that
	// allows acting without it admits the deny, whose impact is then unknown, not measured as small.
	if status := doStatus(t, env.Client("defender"), "POST", "/v1/actions", request(strict, "baseline-strict-001"), nil); status != http.StatusForbidden {
		t.Fatalf("a grant that requires a baseline: want 403, got %d", status)
	}
	var action contract.Action
	if status := doStatus(t, env.Client("defender"), "POST", "/v1/actions", request(allowing, "baseline-allow-001"), &action); status != http.StatusCreated {
		t.Fatalf("a grant that allows acting without a baseline: want 201, got %d", status)
	}
	if action.Impact == nil || action.Impact.State != "insufficient" {
		t.Fatalf("the action must record that its impact was not measured: %+v", action.Impact)
	}
}
