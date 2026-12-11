package gateway_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/drost-ai/sentry/internal/contract"
	"github.com/drost-ai/sentry/internal/gatewayconfig"
	"github.com/drost-ai/sentry/internal/testenv"
)

// shieldedTarget starts a hit_only gateway in front of an upstream that
// answers everything, with body inspection configured on the target and a
// grant for the defender, and returns it with a function that enforces a
// body clause on a route and waits for Sentry's own probes to verify it.
func shieldedTarget(t *testing.T) (*testenv.Env, func(key, path string, body *contract.BodyClause)) {
	t.Helper()
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(up.Close)
	env := testenv.Start(t, testenv.Options{
		FailurePolicy: contract.CaptureAvailabilityPreferred, CaptureMode: gatewayconfig.CaptureModeHitOnly, UpstreamOverride: up.URL,
	})
	cfg := contract.TargetConfig{
		Format:          contract.FormatTargetConfigV2,
		Target:          "demo-web",
		Routes:          []contract.RouteDef{{ID: "api", Op: "prefix", Path: "/api/"}},
		ProtectedRoutes: []contract.RouteDef{{ID: "status", Op: "exact", Path: "/api/status"}},
		BodyInspection:  &contract.BodyInspectionPolicy{MaxInspectBytes: 64 << 10, AllowIndeterminatePass: true, AllowBodyProbes: true, MaxBodyPreviewsPerHour: 100},
		Samples:         []contract.CanarySample{},
		ProbeBaseURL:    env.GatewayURL(),
		Limits: contract.TargetLimits{
			MaxActiveControls: 16, MaxActionsPerHour: 100, MaxTotalImpactFraction: 1.0, MaxUnknownImpactControls: 16,
			MinBaselineSamples: 5, MaxBaselineAgeSeconds: 3600, BaselineWindowSeconds: 900, MaxBaselineSamples: 1000,
		},
		CaptureFailure: contract.CaptureAvailabilityPreferred,
	}
	if err := env.AdminClient().Do(context.Background(), "PUT", "/v1/admin/targets/demo-web", cfg, nil); err != nil {
		t.Fatalf("put target config: %v", err)
	}
	var grant contract.Grant
	if err := env.AdminClient().Do(context.Background(), "POST", "/v1/admin/grants", contract.GrantSpec{
		Principal:    env.Principals["defender"].PrincipalID,
		Targets:      []string{"demo-web"},
		Capabilities: []string{contract.CapActionPreview, contract.CapRequestDeny, contract.CapBodyPredicate, contract.CapExternalProofCitation},
		Modes:        []string{contract.ModeSimulate, contract.ModeEnforce},
		Constraints: contract.GrantConstraints{
			MaxDurationSeconds: 3600, MaxConcurrentActions: 8, MaxActionsPerHour: 50, MaxImpactFraction: 1.0, OnInsufficientBaseline: "allow",
			MinEvidenceDurability: contract.DurabilityLocalDurable, MaxEvidenceAgeSeconds: 3600, MaxPredicateConditions: 8, MaxBodyInspectBytes: 64 << 10,
		},
	}, &grant); err != nil {
		t.Fatalf("create grant: %v", err)
	}
	sum := sha256.Sum256([]byte("proof"))
	digest := hex.EncodeToString(sum[:])
	return env, func(key, path string, body *contract.BodyClause) {
		t.Helper()
		pred := &contract.RequestPredicate{Methods: []string{"POST"}, Route: &contract.RouteSelector{Path: &contract.PathMatch{Op: "exact", Value: path}}, Body: body}
		var prev contract.ImpactPreview
		if status := doStatus(t, env.Client("defender"), "POST", "/v1/actions/preview", contract.PreviewRequest{Type: contract.ActionRequestDeny, Target: "demo-web", Deny: pred}, &prev); status != http.StatusOK {
			t.Fatalf("preview %s: %d", key, status)
		}
		var act contract.Action
		if status := doStatus(t, env.Client("defender"), "POST", "/v1/actions", contract.ActionRequest{
			Format: contract.FormatActionRequestV2, Type: contract.ActionRequestDeny, Target: "demo-web", Mode: contract.ModeEnforce, DurationSeconds: 600,
			GrantID: grant.GrantID, GrantRevision: grant.Revision, PreviewID: prev.PreviewID,
			Citations: contract.Citations{ExternalFindings: []contract.ExternalFindingCitation{{ExternalFindingID: "F-001", ProofDigest: digest}}},
			Reason:    "shield " + key, IdempotencyKey: "shield-" + key, Deny: pred, AgentName: "drost-synthesizer", AgentVersion: "0.4.0",
		}, &act); status != http.StatusCreated {
			t.Fatalf("create action %s: %d", key, status)
		}
		var got contract.Action
		env.WaitFor("Sentry verified "+key+" with its own probes", 30*time.Second, func() bool {
			return env.Client("defender").Do(context.Background(), "GET", "/v1/actions/"+act.ActionID, nil, &got) == nil &&
				(got.State == contract.StateVerified || got.State == contract.StateVerificationFailed)
		})
		if got.State != contract.StateVerified {
			t.Fatalf("%s: state %s, verification %+v", key, got.State, got.Verification)
		}
	}
}

// unsized hides a body's length, so that it is sent chunked.
type unsized struct{ io.Reader }

// A patch that fails closed must not be a switch an attacker can throw. A
// burst of denied requests is the ordinary case of a patch under attack: while
// it lasts, and after it, a legitimate request to the same route is decided on
// its own body, and passes.
func TestALegitimateRequestPassesWhileAPatchedRouteIsFlooded(t *testing.T) {
	env, install := shieldedTarget(t)
	install("json", "/api/documents/confirm", &contract.BodyClause{Representation: contract.RepresentationPayloadBytes, MaxInspectBytes: 64 << 10, OnIndeterminate: contract.BodyIndeterminateDeny,
		JSON: []contract.JSONCondition{{Path: "document_key", Op: "not_regex", Value: `docs/[A-Za-z0-9._-]{1,64}`}}})

	client := &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{MaxIdleConnsPerHost: 64}}
	post := func(body string, chunked bool) (int, error) {
		var reader io.Reader = bytes.NewReader([]byte(body))
		if chunked {
			reader = unsized{reader}
		}
		req, err := http.NewRequest("POST", env.GatewayURL()+"/api/documents/confirm", reader)
		if err != nil {
			return 0, err
		}
		req.Header.Set("Content-Type", "application/json")
		resp, err := client.Do(req)
		if err != nil {
			return 0, err
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
		return resp.StatusCode, nil
	}

	const attackers, each = 24, 25 // 600 denials, most of them at once
	var wrong sync.Map
	var denied, passed atomic.Int64
	stop := make(chan struct{})
	var users sync.WaitGroup
	for u := 0; u < 4; u++ {
		users.Add(1)
		go func(u int) {
			defer users.Done()
			for i := 0; ; i++ {
				select {
				case <-stop:
					return
				default:
				}
				status, err := post(fmt.Sprintf(`{"document_key":"docs/invoice_%d_%d.pdf"}`, u, i), i%2 == 1)
				if err != nil || status != http.StatusOK {
					wrong.Store(fmt.Sprintf("legitimate request %d of user %d: %d %v", i, u, status, err), true)
					return
				}
				passed.Add(1)
			}
		}(u)
	}
	var flood sync.WaitGroup
	for a := 0; a < attackers; a++ {
		flood.Add(1)
		go func(a int) {
			defer flood.Done()
			for i := 0; i < each; i++ {
				status, err := post(fmt.Sprintf(`{"document_key":"docs/../../etc/passwd%d"}`, i), (a+i)%2 == 1)
				if err != nil || status != http.StatusForbidden {
					wrong.Store(fmt.Sprintf("attack %d of attacker %d: %d %v", i, a, status, err), true)
					return
				}
				denied.Add(1)
			}
		}(a)
	}
	flood.Wait()
	// And for a while after the flood, while its records are still being sealed and delivered.
	time.Sleep(500 * time.Millisecond)
	close(stop)
	users.Wait()
	wrong.Range(func(key, _ any) bool {
		t.Error(key)
		return true
	})
	if denied.Load() != attackers*each || passed.Load() < 20 {
		t.Fatalf("denied %d of %d attacks; %d legitimate requests passed", denied.Load(), attackers*each, passed.Load())
	}
	if refused := env.Gateway.Capture.Stats.InspectionsRefused.Load(); refused != 0 {
		t.Fatalf("%d inspection(s) were refused for want of memory", refused)
	}
	for i := 0; i < 20; i++ {
		if status, err := post(`{"document_key":"docs/after.pdf"}`, i%2 == 1); err != nil || status != http.StatusOK {
			t.Fatalf("legitimate request after the flood: %d %v", status, err)
		}
	}
}
