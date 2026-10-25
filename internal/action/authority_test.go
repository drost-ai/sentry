package action_test

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/drost-ai/sentry/internal/contract"
)

func (w *world) revise(t *testing.T, g contract.Grant, mutate func(*contract.GrantSpec)) contract.Grant {
	t.Helper()
	spec := g.GrantSpec
	spec.Targets = append([]string(nil), g.Targets...)
	mutate(&spec)
	var revised contract.Grant
	if err := w.env.AdminClient().Do(context.Background(), "POST", "/v1/admin/grants/"+g.GrantID+"/revisions", spec, &revised); err != nil {
		t.Fatal(err)
	}
	return revised
}

func (w *world) action(t *testing.T, id string) contract.Action {
	t.Helper()
	a, found, err := w.env.Platform.Actions.Lookup(id)
	if err != nil || !found {
		t.Fatalf("lookup %s: %v", id, err)
	}
	return a
}

func inSet(set contract.PolicySet, actionID string) bool {
	for _, p := range set.Policies {
		if p.ActionID == actionID {
			return true
		}
	}
	return false
}

// PF-12 LEAD-04: tightening the current grant revision constrains controls
// already authorized, before they are dispatched and without waiting for an
// executor poll. Each per-control bound is re-evaluated, not only capability
// and mode.
func TestGrantTighteningRevalidatesActiveControls(t *testing.T) {
	cases := []struct {
		name   string
		mutate func(*contract.GrantSpec)
		reason string
	}{
		{"duration", func(s *contract.GrantSpec) { s.Constraints.MaxDurationSeconds = 10 }, "duration 600s exceeds"},
		{"predicate_bounds", func(s *contract.GrantSpec) { s.Constraints.MaxPredicateConditions = 1 }, "predicate has 2 clauses"},
		{"evidence_durability", func(s *contract.GrantSpec) { s.Constraints.MinEvidenceDurability = "remote_committed" }, "cited evidence no longer satisfies"},
		{"impact_fraction", func(s *contract.GrantSpec) { s.Constraints.MaxImpactFraction = 0.01 }, "no longer within current limits"},
		{"mode", func(s *contract.GrantSpec) { s.Modes = []string{contract.ModeSimulate} }, "no longer authorizes"},
		{"target", func(s *contract.GrantSpec) { s.Targets = []string{"other-web"} }, "no longer authorizes"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			w := newWorld(t, nil, nil)
			w.env.StopGateway()
			r, act := w.attempt(t, attempt{token: w.tok("defender"), grant: w.g1, deny: denyPredicate(), duration: 600})
			if r.status != 201 {
				t.Fatalf("action: %d %s", r.status, r.body)
			}
			before := w.env.Platform.Actions.SetRevision("demo-web")
			w.revise(t, w.g1, tc.mutate)
			// Reconciled inside the revision itself: the ledger and the set
			// changed before any executor asked.
			got := w.action(t, act.ActionID)
			if got.State != contract.StateRevoking || !strings.Contains(got.EndReason, tc.reason) {
				t.Fatalf("after grant revision: %s %q", got.State, got.EndReason)
			}
			if after := w.env.Platform.Actions.SetRevision("demo-web"); after <= before {
				t.Fatalf("set revision %d did not advance past %d", after, before)
			}
			if inSet(w.set(t), act.ActionID) {
				t.Fatal("revoked control still distributed")
			}
		})
	}
}

// A revision that keeps every bound the control satisfies leaves it alone.
func TestUnchangedBoundsKeepActiveControls(t *testing.T) {
	w := newWorld(t, nil, nil)
	w.env.StopGateway()
	r, act := w.attempt(t, attempt{token: w.tok("defender"), grant: w.g1, deny: denyPredicate(), duration: 600})
	if r.status != 201 {
		t.Fatalf("action: %d %s", r.status, r.body)
	}
	w.revise(t, w.g1, func(s *contract.GrantSpec) { s.Constraints.MaxDurationSeconds = 600; s.Note = "same bounds" })
	if got := w.action(t, act.ActionID); !contract.IsActiveState(got.State) || !inSet(w.set(t), act.ActionID) {
		t.Fatalf("control within the revised bounds was removed: %s %q", got.State, got.EndReason)
	}
}

// A reduced concurrency budget keeps the oldest controls and revokes the
// newest beyond it.
func TestReducedConcurrencyBudgetRevokesNewestControls(t *testing.T) {
	w := newWorld(t, nil, nil)
	w.env.StopGateway()
	r1, a1 := w.attempt(t, attempt{token: w.tok("defender"), grant: w.g1, deny: denyPredicate()})
	r2, a2 := w.attempt(t, attempt{token: w.tok("defender"), grant: w.g1, deny: &contract.RequestPredicate{Route: &contract.RouteSelector{RouteID: "root"}, Headers: []contract.FieldCondition{{Name: "x-other", Op: "present"}}}})
	if r1.status != 201 || r2.status != 201 {
		t.Fatalf("actions: %d %s / %d %s", r1.status, r1.body, r2.status, r2.body)
	}
	w.revise(t, w.g1, func(s *contract.GrantSpec) { s.Constraints.MaxConcurrentActions = 1 })
	if got := w.action(t, a1.ActionID); !contract.IsActiveState(got.State) {
		t.Fatalf("oldest control: %s %q", got.State, got.EndReason)
	}
	if got := w.action(t, a2.ActionID); got.State != contract.StateRevoking || !strings.Contains(got.EndReason, "allows 1 concurrent") {
		t.Fatalf("newest control: %s %q", got.State, got.EndReason)
	}
}

// Target configuration is authority too: a newly protected route or a new
// labeled benign sample that a control matches removes it.
func TestTargetConfigurationChangesRevalidateControls(t *testing.T) {
	update := func(t *testing.T, w *world, mutate func(*contract.TargetConfig)) {
		t.Helper()
		r := call(t, w.env, w.env.AdminToken, "GET", "/v1/admin/targets/demo-web", nil)
		var cfg contract.TargetConfig
		if err := json.Unmarshal(r.body, &cfg); err != nil {
			t.Fatal(err)
		}
		mutate(&cfg)
		configure(t, w.env, cfg)
	}
	t.Run("protected_route", func(t *testing.T) {
		w := newWorld(t, nil, nil)
		w.env.StopGateway()
		r, act := w.attempt(t, attempt{token: w.tok("defender"), grant: w.g1, deny: denyPredicate()})
		if r.status != 201 {
			t.Fatalf("action: %d %s", r.status, r.body)
		}
		before := w.set(t)
		update(t, w, func(c *contract.TargetConfig) {
			c.ProtectedRoutes = append(c.ProtectedRoutes, contract.RouteDef{ID: "search-protected", Op: "exact", Path: "/api/search"})
		})
		after := w.set(t)
		if after.SetRevision <= before.SetRevision || len(after.Protected.Routes) != len(before.Protected.Routes)+1 {
			t.Fatalf("protected scope change not distributed: %d -> %d, %v", before.SetRevision, after.SetRevision, after.Protected)
		}
		if got := w.action(t, act.ActionID); got.State != contract.StateRevoking || !strings.Contains(got.EndReason, "protected route search-protected") {
			t.Fatalf("control targeting a newly protected route: %s %q", got.State, got.EndReason)
		}
	})
	t.Run("protected_scope_only", func(t *testing.T) {
		// A broader control that merely overlaps the new protection stays
		// (the gateway carves the protected scope out), but executors still
		// get a new revision carrying the new scope.
		w := newWorld(t, nil, nil)
		w.env.StopGateway()
		broad := &contract.RequestPredicate{Route: &contract.RouteSelector{RouteID: "api"}, Headers: []contract.FieldCondition{{Name: "x-synthetic-scanner", Op: "present"}}}
		r, act := w.attempt(t, attempt{token: w.tok("defender"), grant: w.g1, deny: broad})
		if r.status != 201 {
			t.Fatalf("action: %d %s", r.status, r.body)
		}
		before := w.set(t)
		update(t, w, func(c *contract.TargetConfig) {
			c.ProtectedRoutes = append(c.ProtectedRoutes, contract.RouteDef{ID: "search-protected", Op: "exact", Path: "/api/search"})
		})
		after := w.set(t)
		if after.SetRevision <= before.SetRevision || !inSet(after, act.ActionID) {
			t.Fatalf("overlapping control or scope revision: %d -> %d, in set %v", before.SetRevision, after.SetRevision, inSet(after, act.ActionID))
		}
	})
	t.Run("benign_sample", func(t *testing.T) {
		w := newWorld(t, nil, nil)
		w.env.StopGateway()
		r, act := w.attempt(t, attempt{token: w.tok("defender"), grant: w.g1, deny: denyPredicate()})
		if r.status != 201 {
			t.Fatalf("action: %d %s", r.status, r.body)
		}
		update(t, w, func(c *contract.TargetConfig) {
			c.Samples = append(c.Samples, contract.CanarySample{ID: "benign-scanner", Label: "benign", Method: "GET", Path: "/api/search", Headers: map[string][]string{"X-Synthetic-Scanner": {"1"}}})
		})
		if got := w.action(t, act.ActionID); got.State != contract.StateRevoking || !strings.Contains(got.EndReason, "labeled benign") {
			t.Fatalf("control matching a new benign sample: %s %q", got.State, got.EndReason)
		}
	})
}
