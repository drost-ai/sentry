package gateway_test

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/drost-ai/sentry/internal/action"
	"github.com/drost-ai/sentry/internal/contract"
	"github.com/drost-ai/sentry/internal/testenv"
)

// keySeq makes idempotency keys unique even for concurrent attempts.
var keySeq atomic.Int64

// enforcement is a configured target with a granted defender.
type enforcement struct {
	env   *testenv.Env
	grant contract.Grant
	cite  string
}

func enforcementEnv(t *testing.T, opts testenv.Options) *enforcement {
	env := testenv.Start(t, opts)
	cfg := contract.TargetConfig{
		Format: contract.FormatTargetConfig, Target: "demo-web",
		Routes:          []contract.RouteDef{{ID: "api", Op: "prefix", Path: "/api/"}, {ID: "search", Op: "exact", Path: "/api/search"}},
		ProtectedRoutes: []contract.RouteDef{{ID: "status", Op: "exact", Path: "/api/status"}},
		Limits:          contract.TargetLimits{MaxActiveControls: 8, MaxActionsPerHour: 100, MaxTotalImpactFraction: 0.9, MinBaselineSamples: 3, MaxBaselineAgeSeconds: 3600, BaselineWindowSeconds: 3600, MaxBaselineSamples: 5000},
		Samples:         []contract.CanarySample{}, ProbeBaseURL: env.GatewayURL(), CaptureFailure: contract.CaptureAvailabilityPreferred,
	}
	if err := env.AdminClient().Do(context.Background(), "PUT", "/v1/admin/targets/demo-web", cfg, nil); err != nil {
		t.Fatal(err)
	}
	spec := contract.GrantSpec{Principal: env.Principals["defender"].PrincipalID, Targets: []string{"demo-web"},
		Capabilities: []string{contract.CapActionPreview, contract.CapRequestDeny, contract.CapPolicyExemption},
		Modes:        []string{contract.ModeSimulate, contract.ModeEnforce},
		Constraints: contract.GrantConstraints{MaxDurationSeconds: 3600, MaxConcurrentActions: 5, MaxActionsPerHour: 50, MaxImpactFraction: 0.5,
			OnInsufficientBaseline: "deny", MinEvidenceDurability: contract.DurabilityLocalDurable, MaxEvidenceAgeSeconds: 3600, MaxPredicateConditions: 4}}
	e := &enforcement{env: env}
	if err := env.AdminClient().Do(context.Background(), "POST", "/v1/admin/grants", spec, &e.grant); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 6; i++ {
		send(t, env, "GET", fmt.Sprintf("/api/search?q=baseline%d", i), "")
	}
	send(t, env, "GET", "/api/search?q=probe", "base-1", "X-Synthetic-Scanner", "1")
	// The scanner request's own final record (EC-14 EL3-01); the baseline
	// requests are committed before previews count them.
	env.WaitTransactions(7, 10*time.Second)
	e.cite, _ = finalTransaction(t, env, "base-1")
	return e
}

// send issues a request through the gateway, optionally marked so the
// fixture's introspection can tell whether it arrived.
func send(t *testing.T, env *testenv.Env, method, path, marker string, headers ...string) *http.Response {
	t.Helper()
	req, _ := http.NewRequest(method, env.GatewayURL()+path, nil)
	if marker != "" {
		req.Header.Set("X-Fixture-Marker", marker)
	}
	for i := 0; i+1 < len(headers); i += 2 {
		req.Header.Set(headers[i], headers[i+1])
	}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	return resp
}

func (e *enforcement) defender(t *testing.T, method, path string, body any, out any) int {
	t.Helper()
	return e.callAs(t, "defender", method, path, body, out)
}

func (e *enforcement) callAs(t *testing.T, name, method, path string, body any, out any) int {
	t.Helper()
	var rd io.Reader
	if body != nil {
		data, _ := json.Marshal(body)
		rd = bytes.NewReader(data)
	}
	req, _ := http.NewRequest(method, e.env.PlatformURL()+path, rd)
	req.Header.Set("Authorization", "Bearer "+e.env.Tokens[name])
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(resp.Body)
	if out != nil {
		json.Unmarshal(data, out)
	}
	if resp.StatusCode >= 300 {
		t.Logf("%s %s %s -> %d %s", name, method, path, resp.StatusCode, data)
	}
	return resp.StatusCode
}

func (e *enforcement) act(t *testing.T, typ, mode string, duration int, deny *contract.RequestPredicate, ex *contract.ExemptionSpec) contract.Action {
	t.Helper()
	return e.actAs(t, "defender", e.grant, typ, mode, duration, deny, ex)
}

func (e *enforcement) actAs(t *testing.T, name string, g contract.Grant, typ, mode string, duration int, deny *contract.RequestPredicate, ex *contract.ExemptionSpec) contract.Action {
	t.Helper()
	var preview contract.ImpactPreview
	if code := e.callAs(t, name, "POST", "/v1/actions/preview", contract.PreviewRequest{Type: typ, Target: "demo-web", Deny: deny, Exemption: ex}, &preview); code != 200 {
		t.Fatalf("preview %d", code)
	}
	req := contract.ActionRequest{Format: contract.FormatActionRequest, Type: typ, Target: "demo-web", Mode: mode, DurationSeconds: duration,
		GrantID: g.GrantID, GrantRevision: g.Revision, PreviewID: preview.PreviewID, Citations: contract.Citations{EvidenceIDs: []string{e.cite}},
		Reason: "deterministic enforcement test", IdempotencyKey: fmt.Sprintf("enforce-key-%08d", keySeq.Add(1)), Deny: deny, Exemption: ex, AgentName: "enforce-test", AgentVersion: "1"}
	var a contract.Action
	if code := e.callAs(t, name, "POST", "/v1/actions", req, &a); code != 201 {
		t.Fatalf("create action %d", code)
	}
	return a
}

func (e *enforcement) action(t *testing.T, id string) contract.Action {
	var a contract.Action
	e.defender(t, "GET", "/v1/actions/"+id, nil, &a)
	return a
}

func (e *enforcement) waitState(t *testing.T, id string, states ...string) contract.Action {
	t.Helper()
	var a contract.Action
	e.env.WaitFor("action state "+strings.Join(states, "|"), 20*time.Second, func() bool {
		a = e.action(t, id)
		for _, s := range states {
			if a.State == s {
				return true
			}
		}
		return false
	})
	return a
}

func markerDeny() *contract.RequestPredicate {
	return &contract.RequestPredicate{Route: &contract.RouteSelector{RouteID: "search"}, Headers: []contract.FieldCondition{{Name: "x-synthetic-scanner", Op: "present"}}}
}

// recordsByMarkers waits until the final record of every marker is
// committed, scanning the journal once per poll.
func recordsByMarkers(t *testing.T, env *testenv.Env, markers []string, timeout time.Duration) map[string]*contract.ProducerRecord {
	t.Helper()
	want := map[string]bool{}
	for _, m := range markers {
		want[m] = true
	}
	found := map[string]*contract.ProducerRecord{}
	env.WaitFor(fmt.Sprintf("records for %d markers", len(markers)), timeout, func() bool {
		for _, ev := range env.Events(contract.EventObservationRecorded) {
			rec := record(t, env, ev.Subject.ID)
			if rec.HTTP == nil || rec.Stage() == contract.StageOpen || len(rec.HTTP.Request.Headers["X-Fixture-Marker"]) == 0 {
				continue
			}
			if m := rec.HTTP.Request.Headers["X-Fixture-Marker"][0]; want[m] {
				found[m] = rec
			}
		}
		return len(found) == len(want)
	})
	return found
}

// recordByMarker waits for the committed record of the request carrying
// the given X-Fixture-Marker.
func recordByMarker(t *testing.T, env *testenv.Env, marker string) *contract.ProducerRecord {
	t.Helper()
	var found *contract.ProducerRecord
	env.WaitFor("record with marker "+marker, 15*time.Second, func() bool {
		for _, ev := range env.Events(contract.EventObservationRecorded) {
			rec := record(t, env, ev.Subject.ID)
			// The transaction's final record (a live transaction also has
			// an open-stage record with the same request head).
			if rec.HTTP != nil && rec.Stage() != contract.StageOpen && len(rec.HTTP.Request.Headers["X-Fixture-Marker"]) > 0 && rec.HTTP.Request.Headers["X-Fixture-Marker"][0] == marker {
				found = rec
				return true
			}
		}
		return false
	})
	return found
}

func TestDenyBlocksMatchingTrafficBeforeUpstreamAndIsIndependentlyVerified(t *testing.T) {
	e := enforcementEnv(t, testenv.Options{})
	created := time.Now()
	a := e.act(t, contract.ActionRequestDeny, contract.ModeEnforce, 600, markerDeny(), nil)
	applied := e.waitState(t, a.ActionID, contract.StateApplied, contract.StateVerified)
	appliedAt := time.Since(created)
	verified := e.waitState(t, a.ActionID, contract.StateVerified)
	verifiedAt := time.Since(created)
	t.Logf("authorized->applied %v, authorized->verified %v", appliedAt.Round(time.Millisecond), verifiedAt.Round(time.Millisecond))
	if applied.Applied == nil || verified.Verification == nil || len(verified.Verification.Probes) != 2 {
		t.Fatalf("applied %+v verification %+v", applied.Applied, verified.Verification)
	}
	for _, p := range verified.Verification.Probes {
		if !p.Passed {
			t.Fatalf("probe %+v", p)
		}
	}

	// Matching traffic is denied by Sentry and never reaches the upstream.
	resp := send(t, e.env, "GET", "/api/search?q=attack", "m-1", "X-Synthetic-Scanner", "1")
	if resp.StatusCode != 403 || resp.Header.Get("Sentry-Origin") != "sentry" || !strings.Contains(resp.Header.Get("Sentry-Decision"), a.PolicyID) {
		t.Fatalf("matching request: %d %v", resp.StatusCode, resp.Header)
	}
	if got := e.env.Received("m-1"); len(got) != 0 {
		t.Fatal("denied request reached the upstream")
	}
	// The same request with different claimed source identities is still
	// denied: the predicate is source-independent.
	for i, xff := range []string{"203.0.113.50", "198.51.100.7", "192.0.2.99"} {
		marker := fmt.Sprintf("m-src-%d", i)
		if r := send(t, e.env, "GET", "/api/search?q=attack", marker, "X-Synthetic-Scanner", "1", "X-Forwarded-For", xff); r.StatusCode != 403 {
			t.Fatalf("source %s: %d", xff, r.StatusCode)
		}
		if len(e.env.Received(marker)) != 0 {
			t.Fatal("denied request reached the upstream")
		}
	}
	// A different real local source address, where the host allows binding one.
	if dialer := (&net.Dialer{LocalAddr: &net.TCPAddr{IP: net.ParseIP("127.0.0.2")}}); true {
		if conn, err := dialer.Dial("tcp", e.env.GatewayAddr); err == nil {
			fmt.Fprintf(conn, "GET /api/search?q=attack HTTP/1.1\r\nHost: demo-web.example\r\nX-Synthetic-Scanner: 1\r\nX-Fixture-Marker: m-peer2\r\nConnection: close\r\n\r\n")
			out, _ := io.ReadAll(conn)
			conn.Close()
			if !strings.HasPrefix(string(out), "HTTP/1.1 403") || len(e.env.Received("m-peer2")) != 0 {
				t.Fatalf("second peer address not denied: %q", out[:min(len(out), 60)])
			}
		} else {
			t.Logf("127.0.0.2 not bindable on this host (%v); source variation covered by claimed identities only", err)
		}
	}
	// Benign same-route traffic and other routes pass.
	if r := send(t, e.env, "GET", "/api/search?q=benign", "b-1"); r.StatusCode != 200 || len(e.env.Received("b-1")) != 1 {
		t.Fatalf("benign same-route request: %d", r.StatusCode)
	}
	if r := send(t, e.env, "GET", "/api/items/4", "b-2", "X-Synthetic-Scanner", "1"); r.StatusCode != 200 || len(e.env.Received("b-2")) != 1 {
		t.Fatalf("other route with marker: %d", r.StatusCode)
	}
	// Ambiguous encodings of the selected route fail closed.
	if r := send(t, e.env, "GET", "/api%2fsearch?q=x", "m-amb", "X-Synthetic-Scanner", "1"); r.StatusCode != 403 || len(e.env.Received("m-amb")) != 0 {
		t.Fatalf("indeterminate path with marker: %d", r.StatusCode)
	}

	// The denied request is evidence: Sentry origin, no upstream attempt,
	// the matching policy revision.
	denied := recordByMarker(t, e.env, "m-1")
	h := denied.HTTP
	if h.Decision.Disposition != contract.DispositionDenied || h.Response.Origin != contract.OriginSentry || h.Upstream.Attempted || len(h.Decision.Matches) != 1 || h.Decision.Matches[0].PolicyID != a.PolicyID || h.Decision.Matches[0].Effect != "denied" {
		t.Fatalf("denied evidence %+v %+v %+v", h.Decision, h.Response.Origin, h.Upstream)
	}
}

func TestSimulateModeChangesNoTraffic(t *testing.T) {
	e := enforcementEnv(t, testenv.Options{})
	a := e.act(t, contract.ActionRequestDeny, contract.ModeSimulate, 600, markerDeny(), nil)
	e.waitState(t, a.ActionID, contract.StateApplied)
	if r := send(t, e.env, "GET", "/api/search?q=attack", "s-1", "X-Synthetic-Scanner", "1"); r.StatusCode != 200 || len(e.env.Received("s-1")) != 1 {
		t.Fatalf("simulate changed traffic: %d", r.StatusCode)
	}
	rec := recordByMarker(t, e.env, "s-1")
	if rec.HTTP.Decision.Disposition != contract.DispositionForwarded || len(rec.HTTP.Decision.Matches) != 1 || rec.HTTP.Decision.Matches[0].Effect != "would_deny" {
		t.Fatalf("simulate decision %+v", rec.HTTP.Decision)
	}
	got := e.action(t, a.ActionID)
	if got.State == contract.StateVerified || got.Verification == nil || got.Verification.State != "not_applicable" {
		t.Fatalf("simulate must not claim verified effect: %s %+v", got.State, got.Verification)
	}
}

func TestExpiryProceedsWithoutPlatformOrClient(t *testing.T) {
	e := enforcementEnv(t, testenv.Options{})
	a := e.act(t, contract.ActionRequestDeny, contract.ModeEnforce, 15, markerDeny(), nil)
	applied := e.waitState(t, a.ActionID, contract.StateApplied, contract.StateVerified)
	expires := *applied.ExpiresAt
	// Control plane gone; no defender client is involved from here on.
	stopStart := time.Now()
	e.env.StopPlatform()
	t.Logf("platform stopped in %v", time.Since(stopStart).Round(time.Millisecond))
	if time.Until(expires) < time.Second {
		t.Fatalf("platform shutdown took too long to test the lease (%v left)", time.Until(expires))
	}
	if r := send(t, e.env, "GET", "/api/search?q=x", "e-1", "X-Synthetic-Scanner", "1"); r.StatusCode != 403 {
		t.Fatalf("control lost before expiry: %d", r.StatusCode)
	}
	time.Sleep(time.Until(expires) + 300*time.Millisecond)
	if r := send(t, e.env, "GET", "/api/search?q=x", "e-2", "X-Synthetic-Scanner", "1"); r.StatusCode != 200 || len(e.env.Received("e-2")) != 1 {
		t.Fatalf("control outlived its lease with the platform down: %d", r.StatusCode)
	}
	e.env.StartPlatform()
	ended := e.waitState(t, a.ActionID, contract.StateExpired)
	if ended.EndedAt == nil {
		t.Fatal("expiry not recorded")
	}
	// Release verification: the expired policy no longer denies.
	var v contract.Action
	if code := e.defender(t, "POST", "/v1/actions/"+a.ActionID+"/verify", nil, &v); code != 200 || v.ReleaseVerification == nil || v.ReleaseVerification.State != "verified" {
		t.Fatalf("release verification %d %+v", code, v.ReleaseVerification)
	}
}

func TestRevokeRestoreAndOperatorRevokeWithoutGatewayRestart(t *testing.T) {
	e := enforcementEnv(t, testenv.Options{})
	a := e.act(t, contract.ActionRequestDeny, contract.ModeEnforce, 600, markerDeny(), nil)
	e.waitState(t, a.ActionID, contract.StateVerified)
	setBefore := e.env.Platform.Actions.SetRevision("demo-web")
	var revoked contract.Action
	if code := e.defender(t, "POST", "/v1/actions/"+a.ActionID+"/revoke", contract.RevokeRequest{Reason: "release"}, &revoked); code != 200 {
		t.Fatalf("revoke %d", code)
	}
	reverted := e.waitState(t, a.ActionID, contract.StateReverted)
	if r := send(t, e.env, "GET", "/api/search?q=x", "r-1", "X-Synthetic-Scanner", "1"); r.StatusCode != 200 || len(e.env.Received("r-1")) != 1 {
		t.Fatalf("revoked control still applied: %d", r.StatusCode)
	}
	e.env.WaitFor("release verification", 10*time.Second, func() bool {
		reverted = e.action(t, a.ActionID)
		return reverted.ReleaseVerification != nil
	})
	if reverted.ReleaseVerification.State != "verified" {
		t.Fatalf("release verification %+v", reverted.ReleaseVerification)
	}
	// Roll back to the set revision where the deny was active.
	var res contract.RecoveryResult
	if err := e.env.AdminClient().Do(context.Background(), "POST", "/v1/admin/recovery/restore-policy-set", contract.RecoveryRequest{Target: "demo-web", Reason: "rollback drill", SetRevision: setBefore}, &res); err != nil {
		t.Fatal(err)
	}
	e.env.WaitFor("restored policy enforced", 10*time.Second, func() bool {
		return send(t, e.env, "GET", "/api/search?q=x", "", "X-Synthetic-Scanner", "1").StatusCode == 403
	})
	if len(res.ActionsChanged) != 1 {
		t.Fatalf("expected one restored control: %+v", res)
	}
	restored := e.waitState(t, res.ActionsChanged[0], contract.StateVerified)
	// Operator revoke of every control, again without restarting anything.
	if err := e.env.AdminClient().Do(context.Background(), "POST", "/v1/admin/recovery/revoke-controls", contract.RecoveryRequest{Target: "demo-web", Reason: "drill"}, &res); err != nil {
		t.Fatal(err)
	}
	e.env.WaitFor("operator revoke enforced", 10*time.Second, func() bool {
		return send(t, e.env, "GET", "/api/search?q=x", "", "X-Synthetic-Scanner", "1").StatusCode == 200
	})
	e.env.WaitFor("restored control release verified", 10*time.Second, func() bool {
		got := e.action(t, restored.ActionID)
		return got.State == contract.StateReverted && got.ReleaseVerification != nil && got.ReleaseVerification.State == "verified" &&
			len(got.ReleaseVerification.Probes) == 1 && got.ReleaseVerification.Probes[0].Passed
	})
}

func TestRestoredEqualityDenyReportsPendingVerification(t *testing.T) {
	e := enforcementEnv(t, testenv.Options{})
	predicate := &contract.RequestPredicate{Route: &contract.RouteSelector{RouteID: "search"},
		Headers: []contract.FieldCondition{{Name: "x-synthetic-scanner", Op: "equals", Value: "fixture-match"}}}
	a := e.act(t, contract.ActionRequestDeny, contract.ModeEnforce, 600, predicate, nil)
	e.waitState(t, a.ActionID, contract.StateVerified)
	revision := e.env.Platform.Actions.SetRevision("demo-web")
	if code := e.defender(t, "POST", "/v1/actions/"+a.ActionID+"/revoke", contract.RevokeRequest{Reason: "fixture"}, nil); code != 200 {
		t.Fatalf("revoke %d", code)
	}
	e.waitState(t, a.ActionID, contract.StateReverted)
	var restored contract.RecoveryResult
	if err := e.env.AdminClient().Do(context.Background(), "POST", "/v1/admin/recovery/restore-policy-set",
		contract.RecoveryRequest{Target: "demo-web", Reason: "fixture", SetRevision: revision}, &restored); err != nil {
		t.Fatal(err)
	}
	if len(restored.ActionsChanged) != 1 {
		t.Fatalf("expected one restored equality control: %+v", restored)
	}
	var got contract.Action
	e.env.WaitFor("restore probe disposition recorded", 10*time.Second, func() bool {
		got = e.action(t, restored.ActionsChanged[0])
		return got.Verification != nil
	})
	if got.State != contract.StateApplied || got.Request != nil || got.Verification.State != "pending" ||
		len(got.Verification.Probes) != 0 || !strings.Contains(got.Verification.Note, "only an equality digest") {
		t.Fatalf("unprobeable restore incorrectly verifies or fails: state=%s verification=%+v", got.State, got.Verification)
	}
	if match := send(t, e.env, "GET", "/api/search?q=x", "", "X-Synthetic-Scanner", "fixture-match"); match.StatusCode != 403 {
		t.Fatalf("restored equality was not enforced: %d", match.StatusCode)
	}
	if control := send(t, e.env, "GET", "/api/search?q=x", "", "X-Synthetic-Scanner", "other"); control.StatusCode != 200 {
		t.Fatalf("nonmatching traffic did not pass: %d", control.StatusCode)
	}
}

func TestExemptionAndProtectedCarveOut(t *testing.T) {
	e := enforcementEnv(t, testenv.Options{})
	wide := &contract.RequestPredicate{Route: &contract.RouteSelector{RouteID: "api"}, Headers: []contract.FieldCondition{{Name: "x-synthetic-scanner", Op: "present"}}}
	deny := e.act(t, contract.ActionRequestDeny, contract.ModeEnforce, 600, wide, nil)
	e.waitState(t, deny.ActionID, contract.StateVerified)
	// The protected route inside the prefix is carved out at the gateway.
	if r := send(t, e.env, "GET", "/api/status", "p-1", "X-Synthetic-Scanner", "1"); r.StatusCode == 403 || len(e.env.Received("p-1")) != 1 {
		t.Fatalf("protected route denied: %d", r.StatusCode)
	}
	if r := send(t, e.env, "GET", "/api/items/1", "p-2", "X-Synthetic-Scanner", "1"); r.StatusCode != 403 {
		t.Fatalf("prefix deny not enforced: %d", r.StatusCode)
	}
	ex := e.act(t, contract.ActionPolicyExemption, contract.ModeEnforce, 600, nil, &contract.ExemptionSpec{DenyActionID: deny.ActionID, Predicate: contract.RequestPredicate{Headers: []contract.FieldCondition{{Name: "x-synthetic-allow", Op: "equals", Value: "canary"}}}})
	verified := e.waitState(t, ex.ActionID, contract.StateVerified)
	if len(verified.Verification.Probes) != 2 {
		t.Fatalf("exemption verification %+v", verified.Verification)
	}
	// The exemption lets exactly the matching subset through; the upstream
	// still applies its own handling (here a 404) — no downstream bypass.
	r := send(t, e.env, "GET", "/api/items/1", "x-1", "X-Synthetic-Scanner", "1", "X-Synthetic-Allow", "canary")
	if r.StatusCode == 403 || len(e.env.Received("x-1")) != 1 {
		t.Fatalf("exempted request: %d", r.StatusCode)
	}
	if r := send(t, e.env, "GET", "/api/items/1", "x-2", "X-Synthetic-Scanner", "1", "X-Synthetic-Allow", "other"); r.StatusCode != 403 {
		t.Fatalf("non-matching exemption value: %d", r.StatusCode)
	}
	rec := recordByMarker(t, e.env, "x-1")
	effects := map[string]string{}
	for _, m := range rec.HTTP.Decision.Matches {
		effects[m.Kind] = m.Effect
	}
	if rec.HTTP.Decision.Disposition != contract.DispositionForwarded || effects["exemption"] != "exempted" || effects["deny"] != "" {
		t.Fatalf("exempted request evidence %+v", rec.HTTP.Decision)
	}
}

func TestGatewayRestartWithPlatformDownKeepsBoundedEnforcement(t *testing.T) {
	e := enforcementEnv(t, testenv.Options{})
	a := e.act(t, contract.ActionRequestDeny, contract.ModeEnforce, 600, markerDeny(), nil)
	e.waitState(t, a.ActionID, contract.StateVerified)
	e.env.StopPlatform()
	e.env.StopGateway()
	e.env.StartGateway()
	if !e.env.Gateway.Executor.Stats.CacheLoaded.Load() {
		t.Fatal("policy cache not loaded")
	}
	if r := send(t, e.env, "GET", "/api/search?q=x", "c-1", "X-Synthetic-Scanner", "1"); r.StatusCode != 403 || len(e.env.Received("c-1")) != 0 {
		t.Fatalf("restarted gateway lost the control while the platform was down: %d", r.StatusCode)
	}
	// A tampered cache is discarded rather than trusted.
	e.env.StopGateway()
	cache := filepath.Join(e.env.Dir, "gateway-state", "policy-cache.sealed")
	data, err := os.ReadFile(cache)
	if err != nil || len(data) < 64 {
		t.Fatalf("sealed cache: %v (%d bytes)", err, len(data))
	}
	data[len(data)/2] ^= 0x01
	os.WriteFile(cache, data, 0o600)
	e.env.StartGateway()
	if !e.env.Gateway.Executor.Stats.CacheRejected.Load() {
		t.Fatal("tampered cache accepted")
	}
	// Reconnecting restores the desired set.
	e.env.StartPlatform()
	e.env.WaitFor("resync", 15*time.Second, func() bool {
		return send(t, e.env, "GET", "/api/search?q=x", "", "X-Synthetic-Scanner", "1").StatusCode == 403
	})
}

// dropAcks fails executor acknowledgments before they reach the platform.
type dropAcks struct {
	base http.RoundTripper
	drop func() bool
}

func (d dropAcks) RoundTrip(r *http.Request) (*http.Response, error) {
	if strings.HasSuffix(r.URL.Path, "/v1/executor/acks") && d.drop() {
		return nil, fmt.Errorf("injected: ack lost")
	}
	return d.base.RoundTrip(r)
}

func TestApplyBeforeReceiptReconcilesWithoutDuplicates(t *testing.T) {
	dropping := true
	var e *enforcement
	e = enforcementEnv(t, testenv.Options{PlatformTransport: dropAcks{base: &http.Transport{Proxy: nil}, drop: func() bool { return dropping }}})
	a := e.act(t, contract.ActionRequestDeny, contract.ModeEnforce, 600, markerDeny(), nil)
	e.waitState(t, a.ActionID, contract.StateDispatched)
	// The gateway installed the policy, but the platform never heard back.
	e.env.WaitFor("installed locally", 10*time.Second, func() bool {
		_, n := e.env.Gateway.Executor.Installed()
		return n == 1
	})
	if r := send(t, e.env, "GET", "/api/search?q=x", "", "X-Synthetic-Scanner", "1"); r.StatusCode != 403 {
		t.Fatalf("installed policy not enforced: %d", r.StatusCode)
	}
	if got := e.action(t, a.ActionID); got.State != contract.StateDispatched || got.Applied != nil {
		t.Fatalf("platform claimed application without an acknowledgment: %s", got.State)
	}
	// The gateway restarts (as after a crash) and the acknowledgment path
	// recovers: the cached set is acknowledged once, with one policy.
	e.env.StopGateway()
	dropping = false
	e.env.StartGateway()
	applied := e.waitState(t, a.ActionID, contract.StateApplied, contract.StateVerified)
	if _, n := e.env.Gateway.Executor.Installed(); n != 1 || applied.Applied == nil {
		t.Fatalf("after reconcile: %d policies installed, applied %+v", n, applied.Applied)
	}
	var events contract.ActionEventList
	e.defender(t, "GET", "/v1/actions/"+a.ActionID+"/events", nil, &events)
	appliedCount := 0
	for _, ev := range events.Events {
		if ev.To == contract.StateApplied {
			appliedCount++
		}
	}
	if appliedCount != 1 {
		t.Fatalf("applied recorded %d times", appliedCount)
	}
}

func TestLostAcknowledgmentsBecomeOutcomeUnknownThenReconcile(t *testing.T) {
	old := action.AckTimeout
	action.AckTimeout = 300 * time.Millisecond
	defer func() { action.AckTimeout = old }()
	var dropping atomic.Bool
	dropping.Store(true)
	e := enforcementEnv(t, testenv.Options{PlatformTransport: dropAcks{base: &http.Transport{Proxy: nil}, drop: dropping.Load}})
	a := e.act(t, contract.ActionRequestDeny, contract.ModeEnforce, 600, markerDeny(), nil)
	unknown := e.waitState(t, a.ActionID, contract.StateOutcomeUnknown)
	if unknown.Applied != nil {
		t.Fatal("outcome_unknown must not carry an applied claim")
	}
	// Enforcement is not assumed either way by the platform; the gateway
	// does enforce what it installed.
	if r := send(t, e.env, "GET", "/api/search?q=x", "", "X-Synthetic-Scanner", "1"); r.StatusCode != 403 {
		t.Fatalf("gateway enforcement: %d", r.StatusCode)
	}
	dropping.Store(false)
	// Any set change wakes the executor, which then acknowledges.
	e.act(t, contract.ActionRequestDeny, contract.ModeEnforce, 600, &contract.RequestPredicate{Route: &contract.RouteSelector{RouteID: "search"}, Headers: []contract.FieldCondition{{Name: "x-other", Op: "present"}}}, nil)
	e.waitState(t, a.ActionID, contract.StateApplied, contract.StateVerified)
}
