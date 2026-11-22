package gateway_test

import (
	"context"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/drost-ai/sentry/internal/action"
	"github.com/drost-ai/sentry/internal/apiclient"
	"github.com/drost-ai/sentry/internal/contract"
	"github.com/drost-ai/sentry/internal/gateway"
	"github.com/drost-ai/sentry/internal/testenv"
)

// sendTo issues a request through a specific gateway base URL.
func sendTo(t *testing.T, base, path, marker string, headers ...string) int {
	t.Helper()
	req, _ := http.NewRequest("GET", base+path, nil)
	if marker != "" {
		req.Header.Set(markerHeader, marker)
	}
	for i := 0; i+1 < len(headers); i += 2 {
		req.Header.Set(headers[i], headers[i+1])
	}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	return resp.StatusCode
}

func putMembership(t *testing.T, env *testenv.Env, m contract.GatewayMembership) contract.GatewayMembership {
	t.Helper()
	var out contract.GatewayMembership
	if err := env.AdminClient().Do(context.Background(), "PUT", "/v1/admin/targets/demo-web/gateways", m, &out); err != nil {
		t.Fatal(err)
	}
	return out
}

func rolloutEntry(a contract.Action, gateway string) contract.ExecutorRollout {
	if a.Rollout != nil {
		for _, e := range a.Rollout.Executors {
			if e.Gateway == gateway {
				return e
			}
		}
	}
	return contract.ExecutorRollout{}
}

func headerDeny(name string) *contract.RequestPredicate {
	return &contract.RequestPredicate{Route: &contract.RouteSelector{RouteID: "search"}, Headers: []contract.FieldCondition{{Name: name, Op: "present"}}}
}

// EC-11: with two separately identified gateways under one membership, a
// control is applied and verified only through both; a stopped gateway
// leaves the control dispatched and then outcome_unknown with per-executor
// detail, never applied; a restarted gateway acknowledges as a new instance;
// stale, foreign-generation and v1 acknowledgments change nothing; removal
// is confirmed only when both removed it; membership changes re-base the
// rollout; operator revoke and policy rollback reach both gateways without
// restarting either.
func TestTwoGatewayRollout(t *testing.T) {
	prev := action.AckTimeout
	action.AckTimeout = 2 * time.Second
	t.Cleanup(func() { action.AckTimeout = prev })
	e := enforcementEnv(t, testenv.Options{})
	env := e.env
	gw2 := env.AddGateway("gw-2", nil)
	var m contract.GatewayMembership
	if err := env.AdminClient().Do(context.Background(), "GET", "/v1/admin/targets/demo-web/gateways", nil, &m); err != nil || m.Generation != 0 {
		t.Fatalf("initial membership %+v %v", m, err)
	}
	m = putMembership(t, env, env.Members(0, gw2))
	if m.Generation != 1 || len(m.Gateways) != 2 {
		t.Fatalf("membership %+v", m)
	}
	if err := env.AdminClient().Do(context.Background(), "PUT", "/v1/admin/targets/demo-web/gateways", env.Members(0, gw2), nil); apiclient.Code(err) != contract.ErrStaleRevision {
		t.Fatalf("membership update naming an old generation: %v", err)
	}

	// Applied and verified through both gateways.
	a := e.act(t, contract.ActionRequestDeny, contract.ModeEnforce, 900, markerDeny(), nil)
	v := e.waitState(t, a.ActionID, contract.StateVerified)
	if v.Rollout == nil || v.Rollout.Mode != contract.RolloutMembership || v.Rollout.Generation != 1 || v.Rollout.Eligible != 2 || v.Rollout.Applied != 2 {
		t.Fatalf("rollout %+v", v.Rollout)
	}
	perGateway := map[string]int{}
	for _, p := range v.Verification.Probes {
		if !p.Passed {
			t.Fatalf("probe %+v", p)
		}
		perGateway[p.Gateway]++
	}
	if perGateway["gw-1"] != 2 || perGateway["gw-2"] != 2 {
		t.Fatalf("verification probes per gateway %v", perGateway)
	}
	if sendTo(t, env.GatewayURL(), "/api/search?q=a", "", "X-Synthetic-Scanner", "1") != 403 || sendTo(t, gw2.URL(), "/api/search?q=a", "", "X-Synthetic-Scanner", "1") != 403 {
		t.Fatal("control not enforced by both gateways")
	}
	firstInstance := rolloutEntry(v, "gw-2").Instance

	// A stopped gateway: never applied, then outcome_unknown per executor.
	gw2.Stop()
	b := e.act(t, contract.ActionRequestDeny, contract.ModeEnforce, 900, headerDeny("x-second-scanner"), nil)
	env.WaitFor("gw-1 applied the second control", 10*time.Second, func() bool {
		return rolloutEntry(e.action(t, b.ActionID), "gw-1").State == contract.ExecApplied
	})
	if got := e.action(t, b.ActionID); got.State != contract.StateDispatched {
		t.Fatalf("one of two gateways acknowledged; state %s", got.State)
	}
	if sendTo(t, env.GatewayURL(), "/api/search?q=b", "", "X-Second-Scanner", "1") != 403 {
		t.Fatal("gw-1 does not enforce the installed control")
	}
	unknown := e.waitState(t, b.ActionID, contract.StateOutcomeUnknown)
	if rolloutEntry(unknown, "gw-1").State != contract.ExecApplied || rolloutEntry(unknown, "gw-2").State != contract.ExecUnknown || unknown.Rollout.Applied != 1 {
		t.Fatalf("outcome_unknown rollout %+v", unknown.Rollout)
	}
	// The restarted gateway is a new instance of the same lineage.
	gw2.Start()
	b2 := e.waitState(t, b.ActionID, contract.StateVerified)
	second := rolloutEntry(b2, "gw-2").Instance
	lineage, counter, _ := strings.Cut(second, "/")
	if !strings.HasPrefix(firstInstance, lineage+"/") || counter != "2" || b2.Rollout.Applied != 2 {
		t.Fatalf("instances %s then %s; rollout %+v", firstInstance, second, b2.Rollout)
	}

	// Stale acknowledgments change nothing.
	exec2 := apiclient.New(env.PlatformURL(), env.Tokens["gw-2-executor"], nil)
	set := rolloutEntry(b2, "gw-2").SetRevision
	n, _ := strconv.ParseUint(counter, 10, 64)
	now := time.Now().UTC()
	base := contract.ExecutorAck{Format: contract.FormatExecutorAckV2, Target: "demo-web", SetRevision: set, AppliedAt: now, GatewayClock: now, Results: []contract.PolicyApplyResult{},
		Instance: &contract.ExecutorInstance{Lineage: lineage, Counter: n - 1}, MembershipGeneration: 1, TrustRule: contract.DirectTrustRule, TrustRevision: 1}
	if err := exec2.Ack(context.Background(), base); apiclient.Code(err) != contract.ErrStaleRevision {
		t.Fatalf("ack from an older instance: %v", err)
	}
	old := base
	old.Instance = &contract.ExecutorInstance{Lineage: lineage, Counter: n}
	old.MembershipGeneration = 0
	if err := exec2.Ack(context.Background(), old); apiclient.Code(err) == "" {
		t.Fatal("ack naming another membership generation accepted")
	}
	v1 := contract.ExecutorAck{Format: contract.FormatExecutorAck, Target: "demo-web", SetRevision: set, AppliedAt: now, GatewayClock: now, Results: []contract.PolicyApplyResult{}}
	if err := exec2.Ack(context.Background(), v1); apiclient.Code(err) != contract.ErrConflict {
		t.Fatalf("v1 ack under membership: %v", err)
	}
	if got := e.action(t, b.ActionID); got.State != contract.StateVerified || got.Rollout.Applied != 2 {
		t.Fatalf("stale acks changed the control: %s %+v", got.State, got.Rollout)
	}

	// Removal needs both gateways.
	gw2.Stop()
	if code := e.defender(t, "POST", "/v1/actions/"+b.ActionID+"/revoke", contract.RevokeRequest{Reason: "release"}, nil); code != 200 {
		t.Fatalf("revoke %d", code)
	}
	env.WaitFor("gw-1 removed the control", 10*time.Second, func() bool {
		return rolloutEntry(e.action(t, b.ActionID), "gw-1").State == contract.ExecRemoved
	})
	if got := e.action(t, b.ActionID); got.State != contract.StateRevoking || rolloutEntry(got, "gw-2").State != contract.ExecRemovalPending {
		t.Fatalf("removal confirmed by one gateway: %s %+v", got.State, got.Rollout)
	}
	gw2.Start()
	if got := e.waitState(t, b.ActionID, contract.StateReverted); got.Rollout.Removed != 2 {
		t.Fatalf("reverted rollout %+v", got.Rollout)
	}

	// Membership changes re-base the rollout. Without gw-2 a waiting
	// control completes through gw-1; adding gw-2 back returns applied
	// controls to dispatched until gw-2 acknowledges them.
	gw2.Stop()
	c := e.act(t, contract.ActionRequestDeny, contract.ModeEnforce, 900, headerDeny("x-third-scanner"), nil)
	env.WaitFor("gw-1 applied the third control", 10*time.Second, func() bool {
		return rolloutEntry(e.action(t, c.ActionID), "gw-1").State == contract.ExecApplied
	})
	m = putMembership(t, env, env.Members(m.Generation))
	if got := e.waitState(t, c.ActionID, contract.StateVerified); got.Rollout.Eligible != 1 || got.Rollout.Generation != 2 {
		t.Fatalf("after removing gw-2: %+v", got.Rollout)
	}
	m = putMembership(t, env, env.Members(m.Generation, gw2))
	if got := e.action(t, c.ActionID); got.State != contract.StateDispatched || got.Rollout.Eligible != 2 || rolloutEntry(got, "gw-2").State != contract.ExecPending {
		t.Fatalf("after adding gw-2 back: %s %+v", got.State, got.Rollout)
	}
	gw2.Start()
	if got := e.waitState(t, c.ActionID, contract.StateVerified); got.Rollout.Applied != 2 || got.Rollout.Generation != 3 {
		t.Fatalf("after gw-2 acknowledged: %+v", got.Rollout)
	}

	// Operator revoke and policy rollback reach both, without restarts.
	setBefore := env.Platform.Actions.SetRevision("demo-web")
	var res contract.RecoveryResult
	if err := env.AdminClient().Do(context.Background(), "POST", "/v1/admin/recovery/revoke-controls", contract.RecoveryRequest{Target: "demo-web", Reason: "two-gateway drill"}, &res); err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{a.ActionID, c.ActionID} {
		if got := e.waitState(t, id, contract.StateReverted); got.Rollout.Removed != 2 {
			t.Fatalf("operator revoke %s: %+v", id, got.Rollout)
		}
	}
	for _, base := range []string{env.GatewayURL(), gw2.URL()} {
		if code := sendTo(t, base, "/api/search?q=r", "", "X-Synthetic-Scanner", "1"); code != 200 {
			t.Fatalf("%s after operator revoke: %d", base, code)
		}
	}
	if err := env.AdminClient().Do(context.Background(), "POST", "/v1/admin/recovery/restore-policy-set", contract.RecoveryRequest{Target: "demo-web", Reason: "two-gateway rollback", SetRevision: setBefore}, &res); err != nil {
		t.Fatal(err)
	}
	for _, base := range []string{env.GatewayURL(), gw2.URL()} {
		env.WaitFor(fmt.Sprintf("restored policy enforced by %s", base), 10*time.Second, func() bool {
			return sendTo(t, base, "/api/search?q=x", "", "X-Synthetic-Scanner", "1") == 403
		})
	}
	if len(res.ActionsChanged) != 2 {
		t.Fatalf("expected two restored controls: %+v", res)
	}
	for _, id := range res.ActionsChanged {
		got := e.waitState(t, id, contract.StateVerified)
		original := e.action(t, got.RestoredFrom)
		if got.Rollout == nil || got.Rollout.Applied != 2 || got.Rollout.Generation != 3 ||
			got.Origin != "operator_restore" || got.Request != nil || got.GrantID != "" ||
			got.PolicyID != original.PolicyID || got.PolicyRevision <= original.PolicyRevision ||
			got.ExpiresAt == nil || original.ExpiresAt == nil || !got.ExpiresAt.Equal(*original.ExpiresAt) ||
			got.Verification == nil || got.Verification.Scope == nil || got.Verification.Scope.PolicyRevision != got.PolicyRevision {
			t.Fatalf("restored control %s failed exact rollout and verification", id)
		}
		probes := map[string]bool{}
		for _, p := range got.Verification.Probes {
			key := p.Gateway + "/" + p.Kind
			if !p.Passed || probes[key] || (p.Kind == "match" && p.PolicyID != got.PolicyID) {
				t.Fatalf("restored probe failed or named another policy: %+v", p)
			}
			probes[key] = true
		}
		if len(probes) != 4 || !probes["gw-1/match"] || !probes["gw-2/match"] || !probes["gw-1/control"] || !probes["gw-2/control"] {
			t.Fatalf("missing restored gateway controls: %v", probes)
		}
	}
}

// EC-11: a control's lease ends on every gateway at its expiry with the
// platform stopped and no agent involved; the platform then records the
// expiry.
func TestTwoGatewayExpiryWithoutPlatform(t *testing.T) {
	e := enforcementEnv(t, testenv.Options{})
	env := e.env
	gw2 := env.AddGateway("gw-2", nil)
	putMembership(t, env, env.Members(0, gw2))
	a := e.act(t, contract.ActionRequestDeny, contract.ModeEnforce, 10, markerDeny(), nil)
	e.waitState(t, a.ActionID, contract.StateApplied, contract.StateVerified)
	env.StopPlatform()
	for _, base := range []string{env.GatewayURL(), gw2.URL()} {
		if code := sendTo(t, base, "/api/search?q=lease", "", "X-Synthetic-Scanner", "1"); code != 403 {
			t.Fatalf("%s before expiry: %d", base, code)
		}
	}
	start := time.Now()
	for _, base := range []string{env.GatewayURL(), gw2.URL()} {
		env.WaitFor("lease ends at "+base, 25*time.Second, func() bool {
			return sendTo(t, base, "/api/search?q=lease", "", "X-Synthetic-Scanner", "1") == 200
		})
	}
	t.Logf("both gateways stopped enforcing %v after the platform stopped", time.Since(start).Round(100*time.Millisecond))
	env.StartPlatform()
	e.waitState(t, a.ActionID, contract.StateExpired)
}

// EC-11: a member gateway that cannot install a policy (here it enforces
// another client-identity trust rule than the one a source control is bound
// to) rejects it; the control fails visibly with the rejection on that
// executor's entry and is removed everywhere. One gateway's success is not
// reported as enforcement.
func TestTwoGatewayRejectionFailsTheControl(t *testing.T) {
	e := enforcementEnv(t, testenv.Options{})
	env := e.env
	gw2 := env.AddGateway("gw-2", func(cfg *gateway.Config) {
		cfg.Format, cfg.Listen = gateway.ConfigFormatV2, ""
		cfg.Listeners = []gateway.ListenerConfig{{ID: "edge-2", Kind: contract.ListenerDirect, Listen: "127.0.0.1:18300"}}
		cfg.Trust = &gateway.TrustConfig{RuleID: "other-edge", Revision: 1}
	})
	putMembership(t, env, env.Members(0, gw2))
	spec := contract.GrantSpec{Principal: env.Principals["defender"].PrincipalID, Targets: []string{"demo-web"},
		Capabilities: []string{contract.CapActionPreview, contract.CapRequestDeny, contract.CapSourcePredicate}, Modes: []string{contract.ModeEnforce},
		Constraints: contract.GrantConstraints{MaxDurationSeconds: 3600, MaxConcurrentActions: 5, MaxActionsPerHour: 50, MaxImpactFraction: 0.9,
			OnInsufficientBaseline: "deny", MinEvidenceDurability: contract.DurabilityLocalDurable, MaxEvidenceAgeSeconds: 3600, MaxPredicateConditions: 4}}
	var g contract.Grant
	if err := env.AdminClient().Do(context.Background(), "POST", "/v1/admin/grants", spec, &g); err != nil {
		t.Fatal(err)
	}
	deny := &contract.RequestPredicate{Route: &contract.RouteSelector{RouteID: "search"}, Source: &contract.SourceClause{CIDRs: []string{"192.0.2.0/24"}}}
	a, code := e.actV2(t, "defender", g, deny, 600)
	if code != 201 {
		t.Fatalf("source control: %d", code)
	}
	failed := e.waitState(t, a.ActionID, contract.StateFailed)
	if r := rolloutEntry(failed, "gw-2"); r.State != contract.ExecRejected || !strings.Contains(r.Error, "trust rule") {
		t.Fatalf("gw-2 entry %+v", r)
	}
	if !strings.Contains(failed.EndReason, "rejected") {
		t.Fatalf("end reason %q", failed.EndReason)
	}
	// The failed control leaves the desired set, so gw-1 removes it too.
	env.WaitFor("gw-1 no longer holds the failed control", 10*time.Second, func() bool {
		_, n := env.Gateway.Executor.Installed()
		return n == 0
	})
}
