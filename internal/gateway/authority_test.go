package gateway_test

import (
	"context"
	"testing"
	"time"

	"github.com/drost-ai/sentry/internal/contract"
	"github.com/drost-ai/sentry/internal/testenv"
)

func (e *enforcement) targetConfig(t *testing.T) contract.TargetConfig {
	t.Helper()
	var cfg contract.TargetConfig
	if err := e.env.AdminClient().Do(context.Background(), "GET", "/v1/admin/targets/demo-web", nil, &cfg); err != nil {
		t.Fatal(err)
	}
	return cfg
}

func (e *enforcement) protect(t *testing.T, route contract.RouteDef) {
	t.Helper()
	cfg := e.targetConfig(t)
	cfg.ProtectedRoutes = append(cfg.ProtectedRoutes, route)
	if err := e.env.AdminClient().Do(context.Background(), "PUT", "/v1/admin/targets/demo-web", cfg, nil); err != nil {
		t.Fatal(err)
	}
}

// PF-12 LEAD-03: protecting a route that live controls deny restores its
// traffic at the running gateway. A control that targets the route itself
// is revoked and its removal acknowledged; a broader control keeps applying
// everywhere except the newly protected route.
func TestNewlyProtectedRouteIsRestoredAtTheRunningGateway(t *testing.T) {
	e := enforcementEnv(t, testenv.Options{})
	exact := e.act(t, contract.ActionRequestDeny, contract.ModeEnforce, 600, markerDeny(), nil)
	e.waitState(t, exact.ActionID, contract.StateVerified)
	broad := e.act(t, contract.ActionRequestDeny, contract.ModeEnforce, 600, &contract.RequestPredicate{Route: &contract.RouteSelector{RouteID: "api"}, Headers: []contract.FieldCondition{{Name: "x-other-scanner", Op: "present"}}}, nil)
	e.waitState(t, broad.ActionID, contract.StateVerified)
	if r := send(t, e.env, "GET", "/api/search?q=x", "lp-before", "X-Synthetic-Scanner", "1"); r.StatusCode != 403 || len(e.env.Received("lp-before")) != 0 {
		t.Fatalf("setup: matching request %d", r.StatusCode)
	}
	if r := send(t, e.env, "GET", "/api/search?q=x", "lp-broad-before", "X-Other-Scanner", "1"); r.StatusCode != 403 {
		t.Fatalf("setup: broad control %d", r.StatusCode)
	}

	e.protect(t, contract.RouteDef{ID: "search-protected", Op: "exact", Path: "/api/search"})
	got := e.waitState(t, exact.ActionID, contract.StateReverted)
	if got.EndReason == "" {
		t.Fatal("revocation reason not recorded")
	}
	e.env.WaitFor("protected scope installed", 10*time.Second, func() bool {
		r := send(t, e.env, "GET", "/api/search?q=x", "", "X-Other-Scanner", "1")
		return r.StatusCode == 200
	})
	if r := send(t, e.env, "GET", "/api/search?q=x", "lp-after", "X-Synthetic-Scanner", "1"); r.StatusCode != 200 || len(e.env.Received("lp-after")) != 1 {
		t.Fatalf("newly protected route still denied: %d", r.StatusCode)
	}
	if r := send(t, e.env, "GET", "/api/search?q=x", "lp-broad-after", "X-Other-Scanner", "1"); r.StatusCode != 200 || len(e.env.Received("lp-broad-after")) != 1 {
		t.Fatalf("broad control still applies to the newly protected route: %d", r.StatusCode)
	}
	if r := send(t, e.env, "GET", "/api/items/1", "lp-broad-elsewhere", "X-Other-Scanner", "1"); r.StatusCode != 403 || len(e.env.Received("lp-broad-elsewhere")) != 0 {
		t.Fatalf("broad control stopped applying outside the protected route: %d", r.StatusCode)
	}
	if a := e.action(t, broad.ActionID); !contract.IsActiveState(a.State) {
		t.Fatalf("broad control was revoked: %s %q", a.State, a.EndReason)
	}
}

// PF-12 LEAD-04: tightening the grant removes an installed control from the
// running gateway without waiting for its lease.
func TestGrantTighteningRemovesInstalledControl(t *testing.T) {
	e := enforcementEnv(t, testenv.Options{})
	a := e.act(t, contract.ActionRequestDeny, contract.ModeEnforce, 600, markerDeny(), nil)
	e.waitState(t, a.ActionID, contract.StateVerified)
	spec := e.grant.GrantSpec
	spec.Constraints.MaxDurationSeconds = 60
	if err := e.env.AdminClient().Do(context.Background(), "POST", "/v1/admin/grants/"+e.grant.GrantID+"/revisions", spec, nil); err != nil {
		t.Fatal(err)
	}
	e.waitState(t, a.ActionID, contract.StateReverted)
	if r := send(t, e.env, "GET", "/api/search?q=x", "gt-after", "X-Synthetic-Scanner", "1"); r.StatusCode != 200 || len(e.env.Received("gt-after")) != 1 {
		t.Fatalf("control outside the tightened grant still enforced: %d", r.StatusCode)
	}
}

// PF-12 R2-01: an installed exemption to another owner's deny depends on
// action.release_others as well as its own grant. When that supplemental
// authority is withdrawn, the running gateway removes the exemption and the
// original deny applies to the exempted subset again.
func TestCrossOwnerExemptionEndsWhenReleaseOthersIsWithdrawn(t *testing.T) {
	e := enforcementEnv(t, testenv.Options{})
	deny := e.act(t, contract.ActionRequestDeny, contract.ModeEnforce, 600, markerDeny(), nil)
	e.waitState(t, deny.ActionID, contract.StateVerified)
	spec := e.grant.GrantSpec
	spec.Principal = e.env.Principals["defender-2"].PrincipalID
	spec.Targets = []string{"demo-web"}
	spec.Capabilities = []string{contract.CapActionPreview, contract.CapPolicyExemption, contract.CapReleaseOthers}
	var g2 contract.Grant
	if err := e.env.AdminClient().Do(context.Background(), "POST", "/v1/admin/grants", spec, &g2); err != nil {
		t.Fatal(err)
	}
	ex := e.actAs(t, "defender-2", g2, contract.ActionPolicyExemption, contract.ModeEnforce, 600, nil,
		&contract.ExemptionSpec{DenyActionID: deny.ActionID, Predicate: contract.RequestPredicate{Headers: []contract.FieldCondition{{Name: "x-synthetic-allow", Op: "equals", Value: "canary"}}}})
	e.waitState(t, ex.ActionID, contract.StateVerified)
	if r := send(t, e.env, "GET", "/api/search?q=x", "xo-before", "X-Synthetic-Scanner", "1", "X-Synthetic-Allow", "canary"); r.StatusCode != 200 || len(e.env.Received("xo-before")) != 1 {
		t.Fatalf("setup: exempted request %d", r.StatusCode)
	}

	spec.Capabilities = []string{contract.CapActionPreview, contract.CapPolicyExemption}
	if err := e.env.AdminClient().Do(context.Background(), "POST", "/v1/admin/grants/"+g2.GrantID+"/revisions", spec, nil); err != nil {
		t.Fatal(err)
	}
	e.waitState(t, ex.ActionID, contract.StateReverted)
	if r := send(t, e.env, "GET", "/api/search?q=x", "xo-after", "X-Synthetic-Scanner", "1", "X-Synthetic-Allow", "canary"); r.StatusCode != 403 || len(e.env.Received("xo-after")) != 0 {
		t.Fatalf("exemption without supplemental authority still lets traffic through: %d", r.StatusCode)
	}
	if a := e.action(t, deny.ActionID); !contract.IsActiveState(a.State) {
		t.Fatalf("original deny ended: %s %q", a.State, a.EndReason)
	}
}
