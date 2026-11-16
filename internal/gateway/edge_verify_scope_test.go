package gateway_test

import (
	"context"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/drost-ai/sentry/internal/contract"
	"github.com/drost-ai/sentry/internal/testenv"
	"github.com/drost-ai/sentry/internal/verify"
)

// gatedTransport holds a verifier's first probe until released, so the
// rollout can change while verification is in progress.
type gatedTransport struct {
	base    http.RoundTripper
	arrived chan struct{}
	release chan struct{}
	first   chan struct{}
}

func newGate() *gatedTransport {
	g := &gatedTransport{base: &http.Transport{Proxy: nil, DisableKeepAlives: true}, arrived: make(chan struct{}), release: make(chan struct{}), first: make(chan struct{}, 1)}
	g.first <- struct{}{}
	return g
}

func (g *gatedTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	select {
	case <-g.first:
		close(g.arrived)
		<-g.release
	default:
	}
	return g.base.RoundTrip(r)
}

// inFlight starts a verification through its own verifier and returns once
// its first probe is held; finish releases it and returns the result.
func inFlight(t *testing.T, env *testenv.Env, id string, release bool) (finish func() contract.Verification) {
	t.Helper()
	g := newGate()
	v := verify.New(env.Store(), env.Platform.Actions, mustKey(t, env), &http.Client{Timeout: 10 * time.Second, Transport: g}, slog.New(slog.NewTextHandler(io.Discard, nil)))
	done := make(chan contract.Verification, 1)
	go func() {
		res, err := v.Verify(context.Background(), id, release)
		if err != nil {
			t.Errorf("verify: %v", err)
		}
		done <- res
	}()
	select {
	case <-g.arrived:
	case <-time.After(10 * time.Second):
		t.Fatal("verification never sent a probe")
	}
	return func() contract.Verification {
		close(g.release)
		select {
		case res := <-done:
			return res
		case <-time.After(20 * time.Second):
			t.Fatal("verification did not finish")
		}
		return contract.Verification{}
	}
}

// waitAction polls the action until cond holds.
func waitAction(t *testing.T, e *enforcement, id, what string, cond func(contract.Action) bool) contract.Action {
	t.Helper()
	var a contract.Action
	e.env.WaitFor(what, 30*time.Second, func() bool {
		a = e.action(t, id)
		return cond(a)
	})
	return a
}

// transitioned reports whether the action moved from -> to with a reason
// containing why.
func transitioned(t *testing.T, e *enforcement, id, from, to, why string) bool {
	t.Helper()
	var events contract.ActionEventList
	e.defender(t, "GET", "/v1/actions/"+id+"/events", nil, &events)
	for _, ev := range events.Events {
		if ev.From == from && ev.To == to && strings.Contains(ev.Reason, why) {
			return true
		}
	}
	return false
}

// EC-14 EL-03: a verification result is bound to the rollout it observed.
// A result whose membership generation, eligible executors, executor
// instances or control state changed while its probes ran is kept as
// superseded_verification and promotes nothing; release verification is
// fenced the same way.
func TestVerificationIsFencedToTheRolloutItObserved(t *testing.T) {
	e := enforcementEnv(t, testenv.Options{})
	env := e.env
	gw2 := env.AddGateway("gw-2", nil)
	m := putMembership(t, env, env.Members(0))
	a := e.act(t, contract.ActionRequestDeny, contract.ModeEnforce, 900, markerDeny(), nil)
	first := e.waitState(t, a.ActionID, contract.StateVerified)
	if sc := first.Verification.Scope; sc == nil || sc.MembershipGeneration != 1 || len(sc.Executors) != 1 || sc.Executors[0].Instance == "" || sc.PolicyRevision != first.PolicyRevision {
		t.Fatalf("verified scope %+v", sc)
	}

	// 1. Membership grows while a one-gateway verification is in flight.
	// gw-2 has no probe URL, so the current scope can only be pending; the
	// earlier one-gateway result must not verify the two-gateway rollout.
	finish := inFlight(t, env, a.ActionID, false)
	grown := env.Members(m.Generation, gw2)
	grown.Gateways[1].ProbeBaseURL = ""
	m = putMembership(t, env, grown)
	got := e.action(t, a.ActionID)
	if got.State != contract.StateDispatched || got.Verification != nil || got.SupersededVerification == nil || got.SupersededVerification.Scope.MembershipGeneration != 1 {
		t.Fatalf("after growing the membership: %s verification %+v superseded %+v", got.State, got.Verification, got.SupersededVerification)
	}
	env.WaitFor("current-scope verification recorded", 20*time.Second, func() bool {
		got = e.action(t, a.ActionID)
		return got.State == contract.StateApplied && got.Verification != nil && got.Verification.Scope != nil && got.Verification.Scope.MembershipGeneration == 2
	})
	if got.Verification.State != "pending" {
		t.Fatalf("current-scope verification %+v", got.Verification)
	}
	stale := finish()
	if stale.State != "verified" || stale.Scope.MembershipGeneration != 1 {
		t.Fatalf("in-flight result %+v", stale)
	}
	got = e.action(t, a.ActionID)
	if got.State != contract.StateApplied || got.Verification.State != "pending" || got.SupersededVerification.Scope.MembershipGeneration != 1 ||
		!strings.Contains(got.SupersededVerification.Note, "membership generation 1 is now 2") {
		t.Fatalf("a stale result changed the rollout: %s verification %+v superseded %+v", got.State, got.Verification, got.SupersededVerification)
	}

	// 2. An executor instance is replaced while a verification is in
	// flight. The new instance's acknowledgment retires the stored
	// verification (EC-14 EL2-01), the in-flight result describes a process
	// that no longer serves and promotes nothing, and the replacement is
	// verified anew.
	m = putMembership(t, env, env.Members(m.Generation))
	var verified contract.Action
	if code := e.defender(t, "POST", "/v1/actions/"+a.ActionID+"/verify", nil, &verified); code != 200 || verified.State != contract.StateVerified || verified.Verification.Scope.MembershipGeneration != 3 {
		t.Fatalf("verify under generation 3: %d %s %+v", code, verified.State, verified.Verification)
	}
	before := rolloutEntry(verified, "gw-1").Instance
	finish = inFlight(t, env, a.ActionID, false)
	env.StopGateway()
	env.StartGateway()
	env.WaitFor("gw-1 acknowledged from its new instance", 20*time.Second, func() bool {
		return rolloutEntry(e.action(t, a.ActionID), "gw-1").Instance != before
	})
	if stale = finish(); stale.Scope.Executors[0].Instance != before {
		t.Fatalf("in-flight result scope %+v", stale.Scope)
	}
	got = waitAction(t, e, a.ActionID, "the replacement instance verified", func(a contract.Action) bool {
		return a.State == contract.StateVerified && a.Verification.Scope.Executors[0].Instance != before
	})
	if !got.Verification.VerifiedAt.After(*verified.Verification.VerifiedAt) || got.SupersededVerification.Scope.Executors[0].Instance != before {
		t.Fatalf("after instance replacement: verification %+v superseded %+v", got.Verification, got.SupersededVerification)
	}
	verified = got

	// 3. The control is revoked while a verification is in flight.
	finish = inFlight(t, env, a.ActionID, false)
	if code := e.defender(t, "POST", "/v1/actions/"+a.ActionID+"/revoke", contract.RevokeRequest{Reason: "fence drill"}, nil); code != 200 {
		t.Fatalf("revoke %d", code)
	}
	e.waitState(t, a.ActionID, contract.StateReverted)
	finish()
	got = e.action(t, a.ActionID)
	if got.State != contract.StateReverted || !got.Verification.VerifiedAt.Equal(*verified.Verification.VerifiedAt) || !strings.Contains(got.SupersededVerification.Note, "the control is now reverted") {
		t.Fatalf("after revocation: %s verification %+v superseded %+v", got.State, got.Verification, got.SupersededVerification)
	}

	// 4. Release verification: membership changes while it is in flight.
	env.WaitFor("release verified", 20*time.Second, func() bool {
		got = e.action(t, a.ActionID)
		return got.ReleaseVerification != nil && got.ReleaseVerification.State == "verified"
	})
	// The membership change retires the stored release verification too
	// (EL2-01); the in-flight result promotes nothing, and the release is
	// verified through the new membership.
	finish = inFlight(t, env, a.ActionID, true)
	putMembership(t, env, env.Members(m.Generation, gw2))
	if stale = finish(); stale.Scope.MembershipGeneration != 3 {
		t.Fatalf("in-flight release result scope %+v", stale.Scope)
	}
	got = waitAction(t, e, a.ActionID, "release verified under generation 4", func(a contract.Action) bool {
		return a.ReleaseVerification != nil && a.ReleaseVerification.State == "verified" && a.ReleaseVerification.Scope.MembershipGeneration == 4
	})
	// The last superseded verification is the generation-3 one retired by the
	// membership change, unless the platform's verifier verified generation 4
	// before gw-2 applied the new membership's policy set: that verification
	// is then retired in turn (the scope it observed changed) and is the last
	// one superseded. Both are correct fencing; on a fast host the second
	// happens nearly every time.
	sup := got.SupersededVerification
	byMembership := sup.Scope.MembershipGeneration == 3 && strings.Contains(sup.Note, "membership generation 3 is now 4")
	byConvergence := sup.Scope.MembershipGeneration == 4 && strings.Contains(sup.Note, "now enforces a different effective policy set") && sup.VerifiedAt != nil && sup.VerifiedAt.Before(*got.ReleaseVerification.VerifiedAt)
	if !byMembership && !byConvergence || len(got.ReleaseVerification.Scope.Executors) != 2 {
		t.Fatalf("release verification after a membership change: %+v superseded %+v", got.ReleaseVerification, sup)
	}
}

// EC-14 EL2-01: a stored verification is current only while the scope it
// observed is. With no verification in flight, a gateway restart (a new
// executor instance) retires it to superseded_verification, the control
// returns to applied, and the replacement is verified without anyone asking.
// The same holds for an effective-policy change at the gateways (an
// exemption of the deny, a protected-scope change), but not for a set
// revision that changes no enforced policy (a simulate-mode control). A
// release verification is retired and redone the same way while the
// released policy's lease lasts.
func TestStoredVerificationIsRetiredWhenItsScopeChanges(t *testing.T) {
	e := enforcementEnv(t, testenv.Options{})
	env := e.env
	putMembership(t, env, env.Members(0))
	wide := &contract.RequestPredicate{Route: &contract.RouteSelector{RouteID: "api"}, Headers: []contract.FieldCondition{{Name: "x-synthetic-scanner", Op: "present"}}}
	a := e.act(t, contract.ActionRequestDeny, contract.ModeEnforce, 900, wide, nil)
	first := e.waitState(t, a.ActionID, contract.StateVerified)
	inst := rolloutEntry(first, "gw-1").Instance
	if sc := first.Verification.Scope; len(sc.Executors) != 1 || sc.Executors[0].Instance != inst || sc.Executors[0].Effect == "" || sc.Executors[0].SetRevision == 0 {
		t.Fatalf("verified scope %+v", sc)
	}

	// 1. The gateway restarts; nothing is verifying.
	env.StopGateway()
	env.StartGateway()
	got := waitAction(t, e, a.ActionID, "the new instance verified", func(a contract.Action) bool {
		return a.State == contract.StateVerified && a.Verification.Scope.Executors[0].Instance != inst
	})
	sup := got.SupersededVerification
	if sup == nil || !sup.VerifiedAt.Equal(*first.Verification.VerifiedAt) || !strings.Contains(sup.Note, "retired after it was recorded: gateway gw-1 instance "+inst+" is now") ||
		!got.Verification.VerifiedAt.After(*first.Verification.VerifiedAt) {
		t.Fatalf("after the restart: verification %+v superseded %+v", got.Verification, sup)
	}
	if !transitioned(t, e, a.ActionID, contract.StateVerified, contract.StateApplied, "the verified scope is no longer current") {
		t.Fatal("no verified -> applied transition for the retired verification")
	}

	// 2. A simulate-mode control changes the set revision but no enforced
	// policy: the verification stands.
	current := got.Verification
	sim := e.act(t, contract.ActionRequestDeny, contract.ModeSimulate, 900, markerDeny(), nil)
	simulated := waitAction(t, e, sim.ActionID, "the simulate-mode control installed", func(a contract.Action) bool {
		return a.State == contract.StateApplied && a.Verification != nil
	})
	env.WaitFor("gw-1 acknowledged the simulate-mode revision", 10*time.Second, func() bool {
		return rolloutEntry(e.action(t, sim.ActionID), "gw-1").SetRevision > current.Scope.Executors[0].SetRevision
	})
	if got = e.action(t, a.ActionID); got.State != contract.StateVerified || !got.Verification.VerifiedAt.Equal(*current.VerifiedAt) || simulated.Verification.State != "not_applicable" {
		t.Fatalf("a simulate-mode control retired the verification: %s %+v", got.State, got.Verification)
	}

	// 3. An enforce-mode exemption of the deny changes the effective policy
	// the gateway enforces: the deny is verified again.
	ex := e.act(t, contract.ActionPolicyExemption, contract.ModeEnforce, 600, nil, &contract.ExemptionSpec{DenyActionID: a.ActionID,
		Predicate: contract.RequestPredicate{Headers: []contract.FieldCondition{{Name: "x-synthetic-allow", Op: "equals", Value: "canary"}}}})
	e.waitState(t, ex.ActionID, contract.StateVerified)
	got = waitAction(t, e, a.ActionID, "the deny verified under its exemption", func(a contract.Action) bool {
		return a.State == contract.StateVerified && a.Verification.VerifiedAt.After(*current.VerifiedAt)
	})
	if !strings.Contains(got.SupersededVerification.Note, "gateway gw-1 now enforces a different effective policy set") || got.Verification.Scope.Executors[0].Effect == current.Scope.Executors[0].Effect {
		t.Fatalf("after the exemption: verification %+v superseded %+v", got.Verification, got.SupersededVerification)
	}

	// 4. The protected scope now covers the deny's probe point. The stored
	// result would claim an effect the gateway no longer has; it is retired
	// and the new probe records what the gateway does now.
	current = got.Verification
	e.protect(t, contract.RouteDef{ID: "probe-point", Op: "exact", Path: "/api/sentry-probe"})
	got = waitAction(t, e, a.ActionID, "the deny verified under the new protected scope", func(a contract.Action) bool {
		return a.Verification != nil && a.Verification.Scope.Executors[0].Effect != current.Scope.Executors[0].Effect
	})
	if got.State != contract.StateVerificationFailed || !got.SupersededVerification.VerifiedAt.Equal(*current.VerifiedAt) {
		t.Fatalf("after protecting the probe point: %s verification %+v superseded %+v", got.State, got.Verification, got.SupersededVerification)
	}

	// 5. Release verification: retired by a later restart and redone
	// through the replacement, while the lease lasts.
	if code := e.defender(t, "POST", "/v1/actions/"+a.ActionID+"/revoke", contract.RevokeRequest{Reason: "release drill"}, nil); code != 200 {
		t.Fatalf("revoke %d", code)
	}
	released := waitAction(t, e, a.ActionID, "release verified", func(a contract.Action) bool {
		return a.State == contract.StateReverted && a.ReleaseVerification != nil && a.ReleaseVerification.State == "verified"
	})
	inst = released.ReleaseVerification.Scope.Executors[0].Instance
	env.StopGateway()
	env.StartGateway()
	got = waitAction(t, e, a.ActionID, "release verified through the new instance", func(a contract.Action) bool {
		return a.ReleaseVerification != nil && a.ReleaseVerification.State == "verified" && a.ReleaseVerification.Scope.Executors[0].Instance != inst
	})
	if sup := got.SupersededVerification; sup == nil || !sup.VerifiedAt.Equal(*released.ReleaseVerification.VerifiedAt) || !strings.Contains(sup.Note, "retired after it was recorded: gateway gw-1 instance "+inst) {
		t.Fatalf("release after the restart: %+v superseded %+v", got.ReleaseVerification, sup)
	}
}

// EL2-01 without membership (legacy rollout): the scope is the effective
// policy last acknowledged on the target; a newly enforced control retires
// the other controls' verifications and they are verified again.
func TestLegacyVerificationFollowsTheAcknowledgedEffectivePolicy(t *testing.T) {
	e := enforcementEnv(t, testenv.Options{})
	a := e.act(t, contract.ActionRequestDeny, contract.ModeEnforce, 900, markerDeny(), nil)
	first := e.waitState(t, a.ActionID, contract.StateVerified)
	if sc := first.Verification.Scope; sc.MembershipGeneration != 0 || len(sc.Executors) != 0 || sc.Effect == "" {
		t.Fatalf("legacy scope %+v", sc)
	}
	other := e.act(t, contract.ActionRequestDeny, contract.ModeEnforce, 900, &contract.RequestPredicate{Route: &contract.RouteSelector{RouteID: "search"}, Headers: []contract.FieldCondition{{Name: "x-other", Op: "present"}}}, nil)
	e.waitState(t, other.ActionID, contract.StateVerified)
	got := waitAction(t, e, a.ActionID, "the first deny verified again", func(a contract.Action) bool {
		return a.State == contract.StateVerified && a.Verification.VerifiedAt.After(*first.Verification.VerifiedAt)
	})
	if got.Verification.Scope.Effect == first.Verification.Scope.Effect || !strings.Contains(got.SupersededVerification.Note, "the target acknowledged a different effective policy set") {
		t.Fatalf("legacy re-verification %+v superseded %+v", got.Verification, got.SupersededVerification)
	}
}

// EL2-01: the catalog, not the verifier's memory, records what still needs
// verifying. A verification retired while the platform ran without a
// verifier (standing in for a queue entry lost to a restart) is found by the
// next verifier's start-up sweep.
func TestRetiredVerificationIsFoundAfterAPlatformRestart(t *testing.T) {
	e := enforcementEnv(t, testenv.Options{})
	env := e.env
	putMembership(t, env, env.Members(0))
	a := e.act(t, contract.ActionRequestDeny, contract.ModeEnforce, 900, markerDeny(), nil)
	first := e.waitState(t, a.ActionID, contract.StateVerified)
	inst := rolloutEntry(first, "gw-1").Instance

	probeKey := env.PlatformCfg.ProbeKeyFile
	env.StopPlatform()
	env.PlatformCfg.ProbeKeyFile = ""
	env.StartPlatform()
	env.StopGateway()
	env.StartGateway()
	got := waitAction(t, e, a.ActionID, "the stored verification retired", func(a contract.Action) bool {
		return a.State == contract.StateApplied && a.Verification == nil && a.SupersededVerification != nil
	})
	if verify, _, err := env.Platform.Actions.Due(); err != nil || len(verify) != 1 || verify[0] != a.ActionID {
		t.Fatalf("due verifications %v %v", verify, err)
	}
	if rolloutEntry(got, "gw-1").Instance == inst {
		t.Fatal("the gateway did not acknowledge from a new instance")
	}

	env.StopPlatform()
	env.PlatformCfg.ProbeKeyFile = probeKey
	env.StartPlatform()
	waitAction(t, e, a.ActionID, "verified after the restart", func(a contract.Action) bool {
		return a.State == contract.StateVerified && a.Verification.Scope.Executors[0].Instance != inst
	})
}
