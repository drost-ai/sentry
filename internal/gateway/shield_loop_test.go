package gateway_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/drost-ai/sentry/internal/apiclient"
	"github.com/drost-ai/sentry/internal/contract"
	"github.com/drost-ai/sentry/internal/gateway"
	"github.com/drost-ai/sentry/internal/gatewayconfig"
	"github.com/drost-ai/sentry/internal/testenv"
)

func TestShieldHitOnlyModeAndCustomDetectionLoop(t *testing.T) {
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"ok":true,"path":"` + r.URL.Path + `","body_len":` + string(rune('0'+len(body)%10)) + `}`))
	}))
	defer up.Close()

	env := testenv.Start(t, testenv.Options{
		FailurePolicy:    contract.CaptureAvailabilityPreferred,
		CaptureMode:      gatewayconfig.CaptureModeHitOnly,
		UpstreamOverride: up.URL,
	})
	cfg := contract.TargetConfig{
		Format: contract.FormatTargetConfigV2,
		Target: "demo-web",
		Routes: []contract.RouteDef{
			{ID: "api", Op: "prefix", Path: "/api/"},
			{ID: "search", Op: "exact", Path: "/api/search"},
		},
		ProtectedRoutes: []contract.RouteDef{
			{ID: "status", Op: "exact", Path: "/api/status"},
		},
		Limits: contract.TargetLimits{
			MaxActiveControls:        8,
			MaxActionsPerHour:        100,
			MaxTotalImpactFraction:   0.9,
			MaxUnknownImpactControls: 4,
			MinBaselineSamples:       3,
			MaxBaselineAgeSeconds:    3600,
			BaselineWindowSeconds:    3600,
			MaxBaselineSamples:       5000,
		},
		BodyInspection: &contract.BodyInspectionPolicy{
			MaxInspectBytes:        64 << 10,
			AllowIndeterminatePass: true,
			AllowBodyProbes:        true,
			MaxBodyPreviewsPerHour: 100,
		},
		Samples:        []contract.CanarySample{},
		ProbeBaseURL:   env.GatewayURL(),
		CaptureFailure: contract.CaptureAvailabilityPreferred,
	}
	if err := env.AdminClient().Do(context.Background(), "PUT", "/v1/admin/targets/demo-web", cfg, nil); err != nil {
		t.Fatalf("put target config: %v", err)
	}

	// 1. Benign traffic in hit_only mode forwards cleanly with ZERO spool/DB writes
	// and populates only sanitized in-memory route shapes.
	for i := 0; i < 3; i++ {
		resp := send(t, env, "GET", "/api/search?q=clean-widget", "")
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("benign request %d returned %d", i, resp.StatusCode)
		}
	}
	if got := env.Gateway.Capture.Stats.PassedUncaptured.Load(); got != 3 {
		t.Fatalf("expected 3 passed uncaptured benign requests, got %d", got)
	}
	if got := env.Gateway.Capture.Stats.Captured.Load(); got != 0 {
		t.Fatalf("expected 0 captured requests for benign traffic in hit_only mode, got %d", got)
	}
	shapes := env.Gateway.Capture.RecentShapes(10)
	if len(shapes) != 3 {
		t.Fatalf("expected 3 in-memory shapes, got %d", len(shapes))
	}
	if shapes[0].CanonicalPath != "/api/search" || len(shapes[0].QueryKeys) != 1 || shapes[0].QueryKeys[0] != "q" {
		t.Fatalf("unexpected shape: %+v", shapes[0])
	}

	// 2. Trust boundary: reader and ungranted defender cannot install custom detection rules.
	var ungrantedGrant contract.Grant
	if err := env.AdminClient().Do(context.Background(), "POST", "/v1/admin/grants", contract.GrantSpec{
		Principal:    env.Principals["defender"].PrincipalID,
		Targets:      []string{"demo-web"},
		Capabilities: []string{contract.CapActionPreview, contract.CapRequestDeny},
		Modes:        []string{contract.ModeSimulate, contract.ModeEnforce},
		Constraints: contract.GrantConstraints{
			MaxDurationSeconds:     3600,
			MaxConcurrentActions:   4,
			MaxActionsPerHour:      50,
			MaxImpactFraction:      0.5,
			OnInsufficientBaseline: "allow",
			MinEvidenceDurability:  contract.DurabilityLocalDurable,
			MaxEvidenceAgeSeconds:  3600,
			MaxPredicateConditions: 8,
		},
	}, &ungrantedGrant); err != nil {
		t.Fatalf("create ungranted grant: %v", err)
	}
	aggSnap := gateway.AggregateRouteShapes("demo-web", shapes)
	if err := env.Gateway.Executor.ReportRouteShapes(context.Background(), aggSnap); err != nil {
		t.Fatalf("report route shapes: %v", err)
	}
	var gotSnap contract.RouteShapeSnapshot
	if err := env.Client("defender").Do(context.Background(), "GET", "/v1/targets/demo-web/route-shapes", nil, &gotSnap); err != nil {
		t.Fatalf("get route shapes: %v", err)
	}
	if len(gotSnap.Routes) != 1 || gotSnap.Routes[0].CanonicalPath != "/api/search" || gotSnap.Routes[0].TotalSeen != 3 {
		t.Fatalf("unexpected reported route shapes: %+v", gotSnap)
	}
	sum := sha256.Sum256([]byte("drost.loop.exploit-proof.v1:sqli-demo"))
	proofDigest := hex.EncodeToString(sum[:])

	sum2 := sha256.Sum256([]byte("drost.loop.exploit-proof.v1:F-001b"))
	proofDigest2 := hex.EncodeToString(sum2[:])
	multiCitations := []contract.ExternalFindingCitation{
		{ExternalFindingID: "fn_sqli_demo_001", ProofDigest: proofDigest},
		{ExternalFindingID: "fn_sqli_demo_001b", ProofDigest: proofDigest2},
	}

	ruleReq := contract.DetectionRuleRequest{
		Format:            contract.FormatDetectionRuleRequest,
		Target:            "demo-web",
		GrantID:           ungrantedGrant.GrantID,
		GrantRevision:     ungrantedGrant.Revision,
		RuleName:          "loop_sqli_filter",
		ExternalFindingID: "fn_sqli_demo_001",
		ProofDigest:       proofDigest,
		ExternalFindings:  multiCitations,
		Severity:          "high",
		Class:             contract.ClassAttempt,
		Predicate: contract.RequestPredicate{
			Methods: []string{"GET"},
			Route:   &contract.RouteSelector{Path: &contract.PathMatch{Op: "exact", Value: "/api/items"}},
			Query: []contract.FieldCondition{
				{Name: "filter", Op: "regex", Value: `magic_vuln_marker_[0-9]+`, CaseInsensitive: true},
			},
		},
		Reason:         "Synthesized detector for confirmed finding fn_sqli_demo_001",
		IdempotencyKey: "det-rule-denied-001",
		AgentName:      "drost-synthesizer",
		AgentVersion:   "0.1.0",
	}
	if status := doStatus(t, env.Client("reader"), "POST", "/v1/detection-rules", ruleReq, nil); status != http.StatusForbidden {
		t.Fatalf("reader creating detection rule: want 403, got %d", status)
	}
	if status := doStatus(t, env.Client("defender"), "POST", "/v1/detection-rules", ruleReq, nil); status != http.StatusForbidden {
		t.Fatalf("defender without detection.rule_manage: want 403, got %d", status)
	}

	// 3. Grant synthesizer capabilities to defender principal and install the custom detection rule.
	var synthGrant contract.Grant
	if err := env.AdminClient().Do(context.Background(), "POST", "/v1/admin/grants", contract.GrantSpec{
		Principal: env.Principals["defender"].PrincipalID,
		Targets:   []string{"demo-web"},
		Capabilities: []string{
			contract.CapActionPreview,
			contract.CapRequestDeny,
			contract.CapBodyPredicate,
			contract.CapDetectionRuleManage,
			contract.CapExternalProofCitation,
		},
		Modes: []string{contract.ModeSimulate, contract.ModeEnforce},
		Constraints: contract.GrantConstraints{
			MaxDurationSeconds:     3600,
			MaxConcurrentActions:   4,
			MaxActionsPerHour:      50,
			MaxImpactFraction:      0.5,
			OnInsufficientBaseline: "allow",
			MinEvidenceDurability:  contract.DurabilityLocalDurable,
			MaxEvidenceAgeSeconds:  3600,
			MaxPredicateConditions: 8,
			MaxBodyInspectBytes:    64 << 10,
		},
	}, &synthGrant); err != nil {
		t.Fatalf("create synth grant: %v", err)
	}

	revBeforeRule := env.Gateway.Executor.Stats.LastAppliedRev.Load()
	ruleReq.GrantID = synthGrant.GrantID
	ruleReq.GrantRevision = synthGrant.Revision
	ruleReq.IdempotencyKey = "det-rule-allow-001"
	var rule contract.DetectionRule
	if status := doStatus(t, env.Client("defender"), "POST", "/v1/detection-rules", ruleReq, &rule); status != http.StatusCreated {
		t.Fatalf("create detection rule: want 201, got %d", status)
	}
	if rule.Status != "active" || rule.ExternalFindingID != "fn_sqli_demo_001" || len(rule.ExternalFindings) != 2 || rule.ExternalFindings[1].ExternalFindingID != "fn_sqli_demo_001b" {
		t.Fatalf("unexpected detection rule: %+v", rule)
	}

	// Wait until gateway applies the updated policy set containing the detection rule.
	waitPolicyRev(t, env, revBeforeRule+1)

	// Benign request to /api/items stays uncaptured in hit_only mode.
	resp := send(t, env, "GET", "/api/items?filter=normal_value", "")
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("benign /api/items status = %d", resp.StatusCode)
	}
	if got := env.Gateway.Capture.Stats.Captured.Load(); got != 0 {
		t.Fatalf("benign /api/items should not be captured, got %d", got)
	}

	// Exploit matching the custom detection rule (not a built-in SQLi pattern!)
	// is forwarded (not blocked), captured in full, and escalated with external_finding_id!
	resp = send(t, env, "GET", "/api/items?filter=MAGIC_VULN_MARKER_42", "")
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("custom-detected request should still forward (200), got %d", resp.StatusCode)
	}
	env.WaitTransactions(1, 30*time.Second)

	// Wait for detector to process and raise an incident citing custom.loop-sqli-filter.
	deadline := time.Now().Add(10 * time.Second)
	var foundF1, foundF2 bool
	for time.Now().Before(deadline) {
		var list contract.IncidentList
		if err := env.Client("defender").Do(context.Background(), "GET", "/v1/incidents?target=demo-web", nil, &list); err == nil && len(list.Incidents) > 0 {
			var inc contract.IncidentRevision
			if err := env.Client("defender").Do(context.Background(), "GET", "/v1/incidents/"+list.Incidents[0].IncidentID, nil, &inc); err == nil {
				for _, sig := range inc.Signals {
					if sig.RuleID == "custom.loop_sqli_filter" {
						for _, f := range sig.Facts {
							if f.Name == "external_finding_id" && f.Value == "fn_sqli_demo_001" {
								foundF1 = true
							}
							if f.Name == "external_finding_id" && f.Value == "fn_sqli_demo_001b" {
								foundF2 = true
							}
						}
					}
				}
			}
		}
		if foundF1 && foundF2 {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if !foundF1 || !foundF2 {
		t.Fatalf("expected incident with custom.loop_sqli_filter and both external_finding_id facts (got f1=%v f2=%v)", foundF1, foundF2)
	}

	// 4. Virtual patch with Route.Path + query.regex + ExternalProofCitation (simulate -> enforce).
	patchPred := &contract.RequestPredicate{
		Methods: []string{"GET"},
		Route:   &contract.RouteSelector{Path: &contract.PathMatch{Op: "exact", Value: "/api/items"}},
		Query: []contract.FieldCondition{
			{Name: "filter", Op: "regex", Value: `magic_vuln_marker_[0-9]+`, CaseInsensitive: true},
		},
	}
	var preview contract.ImpactPreview
	if status := doStatus(t, env.Client("defender"), "POST", "/v1/actions/preview", contract.PreviewRequest{
		Type:   contract.ActionRequestDeny,
		Target: "demo-web",
		Deny:   patchPred,
	}, &preview); status != http.StatusOK {
		t.Fatalf("preview virtual patch: want 200, got %d", status)
	}

	// Negative check: defender using ungrantedGrant (lacking action.citation.external_proof) is denied.
	denyWithoutCap := contract.ActionRequest{
		Format:             contract.FormatActionRequestV2,
		Type:               contract.ActionRequestDeny,
		Target:             "demo-web",
		Mode:               contract.ModeEnforce,
		DurationSeconds:    600,
		GrantID:            ungrantedGrant.GrantID,
		GrantRevision:      ungrantedGrant.Revision,
		PreviewID:          preview.PreviewID,
		Citations:          contract.Citations{ExternalFindings: multiCitations},
		Reason:             "Attempt external citation without capability",
		IdempotencyKey:     "loop-patch-denied-cap-001",
		Deny:               patchPred,
		AgentName:          "drost-synthesizer",
		AgentVersion:       "0.1.0",
		ExternalFindingIDs: []string{"fn_sqli_demo_001", "fn_sqli_demo_001b"},
		LoopRunID:          "loop_run_001",
	}
	if status := doStatus(t, env.Client("defender"), "POST", "/v1/actions", denyWithoutCap, nil); status != http.StatusForbidden {
		t.Fatalf("external proof citation without capability: want 403, got %d", status)
	}

	// Protected route check: targeting /api/status must still be rejected mechanically.
	protPred := &contract.RequestPredicate{
		Methods: []string{"GET"},
		Route:   &contract.RouteSelector{Path: &contract.PathMatch{Op: "exact", Value: "/api/status"}},
	}
	var protPreview contract.ImpactPreview
	if status := doStatus(t, env.Client("defender"), "POST", "/v1/actions/preview", contract.PreviewRequest{
		Type:   contract.ActionRequestDeny,
		Target: "demo-web",
		Deny:   protPred,
	}, &protPreview); status != http.StatusOK {
		t.Fatalf("preview protected route: want 200, got %d", status)
	}
	if len(protPreview.Protected) == 0 {
		t.Fatal("expected protected violation for /api/status")
	}

	// Install virtual patch in enforce mode with synthGrant.
	revBeforeEnforce := env.Gateway.Executor.Stats.LastAppliedRev.Load()
	var enforced contract.Action
	enforceReq := denyWithoutCap
	enforceReq.GrantID = synthGrant.GrantID
	enforceReq.GrantRevision = synthGrant.Revision
	enforceReq.IdempotencyKey = "loop-patch-enforce-001"
	if status := doStatus(t, env.Client("defender"), "POST", "/v1/actions", enforceReq, &enforced); status != http.StatusCreated {
		t.Fatalf("create enforce virtual patch: want 201, got %d", status)
	}
	if enforced.ExternalFindingID != "fn_sqli_demo_001" || len(enforced.ExternalFindings) != 2 || len(enforced.ExternalFindingIDs) != 2 || enforced.LoopRunID != "loop_run_001" {
		t.Fatalf("expected multi-finding/loop metadata on action, got %+v", enforced)
	}
	waitPolicyRev(t, env, revBeforeEnforce+1)

	// Exploit is now BLOCKED (403, Sentry-Origin: sentry), while benign traffic still passes UNCAPTURED!
	capturedBefore := env.Gateway.Capture.Stats.Captured.Load()
	passedBefore := env.Gateway.Capture.Stats.PassedUncaptured.Load()

	blockedResp := send(t, env, "GET", "/api/items?filter=magic_vuln_marker_99", "")
	if blockedResp.StatusCode != http.StatusForbidden || blockedResp.Header.Get("Sentry-Origin") != "sentry" {
		t.Fatalf("expected 403 from sentry, got %d origin=%q", blockedResp.StatusCode, blockedResp.Header.Get("Sentry-Origin"))
	}
	if env.Gateway.Capture.Stats.Captured.Load() <= capturedBefore {
		t.Fatal("expected blocked request to be captured in hit_only mode")
	}

	benignAfter := send(t, env, "GET", "/api/items?filter=completely_legit", "")
	if benignAfter.StatusCode != http.StatusOK {
		t.Fatalf("benign request after shield enforce returned %d", benignAfter.StatusCode)
	}
	if env.Gateway.Capture.Stats.PassedUncaptured.Load() != passedBefore+1 {
		t.Fatalf("expected benign request after enforce to bypass spool")
	}

	// 5. Body-clause virtual patch in hit_only mode: benign POST forwards body intact uncaptured,
	// attack POST blocks & captures intact!
	bodyPred := &contract.RequestPredicate{
		Methods: []string{"POST"},
		Route:   &contract.RouteSelector{Path: &contract.PathMatch{Op: "exact", Value: "/api/render"}},
		Body: &contract.BodyClause{
			Representation:         contract.RepresentationPayloadBytes,
			Pattern:                `\{\{.*7\*7.*\}\}`,
			PatternCaseInsensitive: true,
			MaxInspectBytes:        4096,
			OnIndeterminate:        contract.BodyIndeterminatePass,
		},
	}
	var bodyPrev contract.ImpactPreview
	if status := doStatus(t, env.Client("defender"), "POST", "/v1/actions/preview", contract.PreviewRequest{
		Type:   contract.ActionRequestDeny,
		Target: "demo-web",
		Deny:   bodyPred,
	}, &bodyPrev); status != http.StatusOK {
		t.Fatalf("preview body patch: want 200, got %d", status)
	}
	revBeforeBody := env.Gateway.Executor.Stats.LastAppliedRev.Load()
	var bodyAction contract.Action
	if status := doStatus(t, env.Client("defender"), "POST", "/v1/actions", contract.ActionRequest{
		Format:            contract.FormatActionRequestV2,
		Type:              contract.ActionRequestDeny,
		Target:            "demo-web",
		Mode:              contract.ModeEnforce,
		DurationSeconds:   600,
		GrantID:           synthGrant.GrantID,
		GrantRevision:     synthGrant.Revision,
		PreviewID:         bodyPrev.PreviewID,
		Citations:         contract.Citations{ExternalFindingID: "fn_ssti_002", ProofDigest: proofDigest},
		Reason:            "Virtual patch for SSTI on /api/render",
		IdempotencyKey:    "loop-body-patch-001",
		Deny:              bodyPred,
		AgentName:         "drost-synthesizer",
		AgentVersion:      "0.1.0",
		ExternalFindingID: "fn_ssti_002",
	}, &bodyAction); status != http.StatusCreated {
		t.Fatalf("create body patch: want 201, got %d", status)
	}
	waitPolicyRev(t, env, revBeforeBody+1)

	passedBeforeBody := env.Gateway.Capture.Stats.PassedUncaptured.Load()
	benignPost, err := client.Post(env.GatewayURL()+"/api/render", "application/json", strings.NewReader(`{"template":"hello world"}`))
	if err != nil {
		t.Fatal(err)
	}
	io.Copy(io.Discard, benignPost.Body)
	benignPost.Body.Close()
	if benignPost.StatusCode != http.StatusOK {
		t.Fatalf("benign POST /api/render returned %d", benignPost.StatusCode)
	}
	if env.Gateway.Capture.Stats.PassedUncaptured.Load() != passedBeforeBody+1 {
		t.Fatal("benign POST with body inspection should still bypass spool in hit_only mode")
	}

	attackPost, err := client.Post(env.GatewayURL()+"/api/render", "application/json", bytes.NewReader([]byte(`{"template":"{{7*7}}"}`)))
	if err != nil {
		t.Fatal(err)
	}
	io.Copy(io.Discard, attackPost.Body)
	attackPost.Body.Close()
	if attackPost.StatusCode != http.StatusForbidden || attackPost.Header.Get("Sentry-Origin") != "sentry" {
		t.Fatalf("attack POST /api/render: want 403 from sentry, got %d", attackPost.StatusCode)
	}

	// 6. Clean revocation of both virtual patch and custom detection rule.
	revBeforeRevoke := env.Gateway.Executor.Stats.LastAppliedRev.Load()
	if status := doStatus(t, env.Client("defender"), "POST", "/v1/actions/"+enforced.ActionID+"/revoke", contract.RevokeRequest{Reason: "fix verified"}, nil); status != http.StatusOK {
		t.Fatalf("revoke virtual patch: want 200, got %d", status)
	}
	if status := doStatus(t, env.Client("defender"), "POST", "/v1/detection-rules/"+rule.RuleID+"/revoke", contract.RevokeRequest{Reason: "fix verified"}, nil); status != http.StatusOK {
		t.Fatalf("revoke detection rule: want 200, got %d", status)
	}
	waitPolicyRev(t, env, revBeforeRevoke+2)
	unblockedResp := send(t, env, "GET", "/api/items?filter=magic_vuln_marker_99", "")
	if unblockedResp.StatusCode != http.StatusOK {
		t.Fatalf("after revoke, request should pass (200), got %d", unblockedResp.StatusCode)
	}
}

func waitPolicyRev(t *testing.T, env *testenv.Env, want uint64) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if env.Gateway.Executor.Stats.LastAppliedRev.Load() >= want {
			return
		}
		time.Sleep(25 * time.Millisecond)
	}
	t.Fatalf("gateway did not reach policy set revision %d (at %d)", want, env.Gateway.Executor.Stats.LastAppliedRev.Load())
}

func doStatus(t *testing.T, c *apiclient.Client, method, path string, body, out any) int {
	t.Helper()
	err := c.Do(context.Background(), method, path, body, out)
	if err == nil {
		if method == "POST" && (path == "/v1/detection-rules" || path == "/v1/actions") {
			return http.StatusCreated
		}
		return http.StatusOK
	}
	var ae *apiclient.Error
	if errors.As(err, &ae) {
		return ae.Status
	}
	t.Fatalf("%s %s transport error: %v", method, path, err)
	return 0
}
