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
	// flight: the result describes a process that no longer serves.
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
	finish()
	got = e.action(t, a.ActionID)
	if got.State != contract.StateVerified || !got.Verification.VerifiedAt.Equal(*verified.Verification.VerifiedAt) ||
		!strings.Contains(got.SupersededVerification.Note, "gateway gw-1 instance "+before+" is now") {
		t.Fatalf("after instance replacement: %s verification %+v superseded %+v", got.State, got.Verification, got.SupersededVerification)
	}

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
	released := *got.ReleaseVerification
	finish = inFlight(t, env, a.ActionID, true)
	putMembership(t, env, env.Members(m.Generation, gw2))
	finish()
	got = e.action(t, a.ActionID)
	if !got.ReleaseVerification.VerifiedAt.Equal(*released.VerifiedAt) || !strings.Contains(got.SupersededVerification.Note, "membership generation 3 is now 4") {
		t.Fatalf("release verification after a membership change: %+v superseded %+v", got.ReleaseVerification, got.SupersededVerification)
	}
}
