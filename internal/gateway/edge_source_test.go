package gateway_test

import (
	"context"
	"fmt"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/drost-ai/sentry/internal/contract"
	"github.com/drost-ai/sentry/internal/fixture"
	"github.com/drost-ai/sentry/internal/testenv"
)

// incidentKeys returns the source key of every incident on the target.
func incidentKeys(t *testing.T, e *enforcement) map[string]int {
	t.Helper()
	var list contract.IncidentList
	e.defender(t, "GET", "/v1/incidents?target=demo-web&limit=200", nil, &list)
	out := map[string]int{}
	for _, inc := range list.Incidents {
		out[inc.SourceKey]++
	}
	return out
}

// edgeTarget configures the target for the edge listeners (trust rule
// edge-local revision rev) and grants the defender source clauses.
func edgeTarget(t *testing.T, env *testenv.Env, rev int) *enforcement {
	t.Helper()
	cfg := contract.TargetConfig{Format: contract.FormatTargetConfigV2, Target: "demo-web",
		Routes:          []contract.RouteDef{{ID: "api", Op: "prefix", Path: "/api/"}, {ID: "search", Op: "exact", Path: "/api/search"}},
		ProtectedRoutes: []contract.RouteDef{{ID: "status", Op: "exact", Path: "/api/status"}},
		Limits:          contract.TargetLimits{MaxActiveControls: 8, MaxActionsPerHour: 100, MaxTotalImpactFraction: 0.9, MinBaselineSamples: 3, MaxBaselineAgeSeconds: 3600, BaselineWindowSeconds: 3600, MaxBaselineSamples: 5000},
		Samples:         []contract.CanarySample{}, ProbeBaseURL: "http://" + env.ListenerAddr("edge"), CaptureFailure: contract.CaptureAvailabilityPreferred,
		ClientIdentity: &contract.TrustPolicy{RuleID: edgeRule, Revision: rev, Profile: contract.TrustL7Append, TrustedSenders: []string{"127.0.0.1/32"}},
	}
	if err := env.AdminClient().Do(context.Background(), "PUT", "/v1/admin/targets/demo-web", cfg, nil); err != nil {
		t.Fatal(err)
	}
	spec := contract.GrantSpec{Principal: env.Principals["defender"].PrincipalID, Targets: []string{"demo-web"},
		Capabilities: []string{contract.CapActionPreview, contract.CapRequestDeny, contract.CapSourcePredicate},
		Modes:        []string{contract.ModeEnforce},
		Constraints: contract.GrantConstraints{MaxDurationSeconds: 3600, MaxConcurrentActions: 5, MaxActionsPerHour: 50, MaxImpactFraction: 0.9,
			OnInsufficientBaseline: "deny", MinEvidenceDurability: contract.DurabilityLocalDurable, MaxEvidenceAgeSeconds: 3600, MaxPredicateConditions: 4}}
	e := &enforcement{env: env}
	if err := env.AdminClient().Do(context.Background(), "POST", "/v1/admin/grants", spec, &e.grant); err != nil {
		t.Fatal(err)
	}
	return e
}

// actV2 previews and requests an action-request v2 control.
func (e *enforcement) actV2(t *testing.T, name string, g contract.Grant, deny *contract.RequestPredicate, duration int) (contract.Action, int) {
	t.Helper()
	var preview contract.ImpactPreview
	if code := e.callAs(t, name, "POST", "/v1/actions/preview", contract.PreviewRequest{Type: contract.ActionRequestDeny, Target: "demo-web", Deny: deny}, &preview); code != 200 {
		return contract.Action{}, code
	}
	req := contract.ActionRequest{Format: contract.FormatActionRequestV2, Type: contract.ActionRequestDeny, Target: "demo-web", Mode: contract.ModeEnforce, DurationSeconds: duration,
		GrantID: g.GrantID, GrantRevision: g.Revision, PreviewID: preview.PreviewID, Citations: contract.Citations{EvidenceIDs: []string{e.cite}},
		Reason: "source control test", IdempotencyKey: fmt.Sprintf("source-key-%08d", keySeq.Add(1)), Deny: deny, AgentName: "source-test", AgentVersion: "1"}
	var a contract.Action
	code := e.callAs(t, name, "POST", "/v1/actions", req, &a)
	return a, code
}

// EC-04: incidents group by the qualified identity. Two real clients behind
// one trusted proxy are two sources; unresolved clients are triaged per
// connection and never merged under the proxy address; direct clients keep
// their E01 peer keys.
func TestDetectionGroupsByQualifiedIdentity(t *testing.T) {
	env, _, proxy, _ := edgeEnv(t)
	e := edgeTarget(t, env, 1)
	second := testenv.SecondSourceIP()
	attack := "/api/search?q=" + url.QueryEscape("1' OR '1'='1")
	sendFrom(t, "127.0.0.1", env.ListenerAddr("edge"), attack, nil)
	sendFrom(t, "127.0.0.1", proxy.Addr(), attack, nil)
	if second != "" {
		sendFrom(t, second, proxy.Addr(), attack, nil)
	}
	proxy.SetMode(fixture.AssertDrop)
	sendFrom(t, "127.0.0.1", proxy.Addr(), attack, nil)
	sendFrom(t, "127.0.0.1", proxy.Addr(), attack, nil)
	want := 4
	if second != "" {
		want = 5
	}
	var keys map[string]int
	deadline := time.Now().Add(15 * time.Second)
	for {
		keys = incidentKeys(t, e)
		n := 0
		for _, c := range keys {
			n += c
		}
		if n >= want {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("want %d incidents, have %v", want, keys)
		}
		time.Sleep(50 * time.Millisecond)
	}
	unresolved := 0
	for k, n := range keys {
		if strings.HasPrefix(k, "unresolved:") {
			unresolved += n
		}
	}
	if keys["peer:127.0.0.1"] != 1 || keys["client:127.0.0.1"] != 1 || unresolved != 2 || (second != "" && keys["client:"+second] != 1) {
		t.Fatalf("incident source keys %v", keys)
	}
	var list contract.IncidentList
	e.defender(t, "GET", "/v1/incidents?target=demo-web&limit=200", nil, &list)
	for _, inc := range list.Incidents {
		var rev contract.IncidentRevision
		e.defender(t, "GET", "/v1/incidents/"+inc.IncidentID, nil, &rev)
		u := strings.Join(rev.Uncertainties, ",")
		switch {
		case strings.HasPrefix(inc.SourceKey, "client:") && !strings.Contains(u, "asserted_by_trusted_proxy"),
			strings.HasPrefix(inc.SourceKey, "unresolved:") && !strings.Contains(u, "unresolved_grouped_per_connection"),
			strings.HasPrefix(inc.SourceKey, "peer:") && !strings.Contains(u, "direct_peer_only"):
			t.Errorf("incident %s uncertainties %v", inc.SourceKey, rev.Uncertainties)
		}
	}
}

// EC-04: a granted source control blocks the qualified source before the
// upstream, through every listener, while other sources pass; forged
// claims cannot redirect it; unresolved requests are never matched;
// verification, revocation, restart and a trust-rule change behave.
func TestSourceControlBlocksTheQualifiedSource(t *testing.T) {
	second := testenv.SecondSourceIP()
	if second == "" {
		t.Skip("needs a second IPv4 source address on this host; the Linux Compose fixture covers it")
	}
	env, sender, proxy, _ := edgeEnv(t)
	e := edgeTarget(t, env, 1)
	for i := 0; i < 4; i++ {
		sendFrom(t, "127.0.0.1", env.ListenerAddr("edge"), fmt.Sprintf("/api/items/%d", i), nil)
		sendFrom(t, second, proxy.Addr(), fmt.Sprintf("/api/items/%d", i), nil)
	}
	ids := env.WaitTransactions(8, 10*time.Second)
	e.cite = ids[len(ids)-1]

	// Without the clause capability the grant refuses the clause.
	noSource := contract.GrantSpec{Principal: env.Principals["defender-2"].PrincipalID, Targets: []string{"demo-web"}, Capabilities: []string{contract.CapActionPreview, contract.CapRequestDeny},
		Modes: []string{contract.ModeEnforce}, Constraints: e.grant.Constraints}
	var g2 contract.Grant
	env.AdminClient().Do(context.Background(), "POST", "/v1/admin/grants", noSource, &g2)
	deny := &contract.RequestPredicate{Route: &contract.RouteSelector{RouteID: "api"}, Source: &contract.SourceClause{CIDRs: []string{second + "/32"}}}
	if _, code := e.actV2(t, "defender-2", g2, deny, 600); code != 403 {
		t.Fatalf("source clause without action.predicate.source: %d", code)
	}

	a, code := e.actV2(t, "defender", e.grant, deny, 600)
	if code != 201 {
		t.Fatalf("create %d", code)
	}
	a = e.waitState(t, a.ActionID, contract.StateVerified)
	if a.Verification == nil || len(a.Verification.Probes) != 2 || !a.Verification.Probes[0].Passed || !a.Verification.Probes[1].Passed {
		t.Fatalf("verification %+v", a.Verification)
	}

	paths := map[string]string{"direct": env.ListenerAddr("edge"), "l7": proxy.Addr(), "proxy": sender.Addr()}
	for name, addr := range paths {
		if code := sendFrom(t, second, addr, "/api/items/9", map[string]string{markerHeader: "blocked-" + name}); code != 403 {
			t.Errorf("%s from the controlled source: %d", name, code)
		}
		if len(env.Received("blocked-"+name)) != 0 {
			t.Errorf("%s: a denied request reached the upstream", name)
		}
		if code := sendFrom(t, "127.0.0.1", addr, "/api/items/9", map[string]string{markerHeader: "passed-" + name}); code != 200 || len(env.Received("passed-"+name)) != 1 {
			t.Errorf("%s from another source: %d", name, code)
		}
	}
	// A forged claim naming the controlled source neither blocks the real
	// sender nor evades the control.
	forged := map[string]string{"X-Forwarded-For": second, "Forwarded": "for=" + second, markerHeader: "forged"}
	if code := sendFrom(t, "127.0.0.1", env.ListenerAddr("edge"), "/api/items/1", forged); code != 200 {
		t.Errorf("forged claim from another source was blocked: %d", code)
	}
	if code := sendFrom(t, "127.0.0.1", proxy.Addr(), "/api/items/1", forged); code != 200 {
		t.Errorf("forged claim through the proxy was blocked: %d", code)
	}
	// Unresolved requests (the proxy drops its assertion) are never matched
	// by a source clause, and say so in their records.
	proxy.SetMode(fixture.AssertDrop)
	if code := sendFrom(t, second, proxy.Addr(), "/api/items/1", map[string]string{markerHeader: "unresolved"}); code != 200 {
		t.Errorf("unresolved request matched a source clause: %d", code)
	}
	proxy.SetMode(fixture.AssertAppend)
	if rec := edgeRecordByMarker(t, env, "unresolved"); rec.HTTP.ClientIdentity.Resolved() || rec.HTTP.Decision.Disposition != contract.DispositionForwarded {
		t.Fatalf("unresolved record %+v %s", rec.HTTP.ClientIdentity, rec.HTTP.Decision.Disposition)
	}

	// Enforcement survives a gateway restart (sealed policy cache).
	env.StopGateway()
	env.StartGateway()
	sender.Target = env.ListenerAddr("edge-proxy")
	if code := sendFrom(t, second, env.ListenerAddr("edge"), "/api/items/2", nil); code != 403 {
		t.Fatalf("after restart: %d", code)
	}

	// Revocation releases the control; the source passes again.
	var revoked contract.Action
	e.defender(t, "POST", "/v1/actions/"+a.ActionID+"/revoke", contract.RevokeRequest{Reason: "test release"}, &revoked)
	e.waitState(t, a.ActionID, contract.StateReverted)
	if code := sendFrom(t, second, env.ListenerAddr("edge"), "/api/items/3", nil); code != 200 {
		t.Fatalf("after revoke: %d", code)
	}

	// A new trust rule revision revalidates source controls: one bound to
	// revision 1 is revoked and removed when the target moves to revision 2.
	b, code := e.actV2(t, "defender", e.grant, deny, 600)
	if code != 201 {
		t.Fatalf("second control %d", code)
	}
	e.waitState(t, b.ActionID, contract.StateApplied, contract.StateVerified)
	var cfg contract.TargetConfig
	env.AdminClient().Do(context.Background(), "GET", "/v1/admin/targets/demo-web", nil, &cfg)
	cfg.ClientIdentity.Revision = 2
	if err := env.AdminClient().Do(context.Background(), "PUT", "/v1/admin/targets/demo-web", cfg, nil); err != nil {
		t.Fatal(err)
	}
	b = e.waitState(t, b.ActionID, contract.StateReverted)
	if !strings.Contains(b.EndReason, "trust rule changed") {
		t.Fatalf("end reason %q", b.EndReason)
	}
	if code := sendFrom(t, second, env.ListenerAddr("edge"), "/api/items/4", nil); code != 200 {
		t.Fatalf("after trust change: %d", code)
	}
	// Recent traffic was resolved under revision 1, so a revision-2 source
	// clause cannot tell whether it matches: the platform counts it as
	// matched, and the impact limit refuses the control.
	if _, code := e.actV2(t, "defender", e.grant, deny, 600); code != 403 {
		t.Fatalf("control over traffic from another trust revision: %d", code)
	}
	// With limits that admit that exposure, the control is authorized under
	// revision 2 and rejected by this gateway, which still applies revision
	// 1: the mismatch fails visibly instead of installing.
	spec := e.grant.GrantSpec
	spec.Constraints.MaxImpactFraction = 1
	if err := env.AdminClient().Do(context.Background(), "POST", "/v1/admin/grants/"+e.grant.GrantID+"/revisions", spec, &e.grant); err != nil {
		t.Fatal(err)
	}
	env.AdminClient().Do(context.Background(), "GET", "/v1/admin/targets/demo-web", nil, &cfg)
	cfg.Limits.MaxTotalImpactFraction = 1
	if err := env.AdminClient().Do(context.Background(), "PUT", "/v1/admin/targets/demo-web", cfg, nil); err != nil {
		t.Fatal(err)
	}
	c, code := e.actV2(t, "defender", e.grant, deny, 600)
	if code != 201 {
		t.Fatalf("third control %d", code)
	}
	c = e.waitState(t, c.ActionID, contract.StateFailed)
	if !strings.Contains(c.EndReason, "trust rule") {
		t.Fatalf("mismatch failure reason %q", c.EndReason)
	}
}
