package gateway_test

import (
	"net/http"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/drost-ai/sentry/internal/contract"
	"github.com/drost-ai/sentry/internal/probe"
	"github.com/drost-ai/sentry/internal/testenv"
)

// narrowDeny denies what markerDeny denies, where a second header is there
// too: every request it matches, markerDeny matches as well.
func narrowDeny() *contract.RequestPredicate {
	return &contract.RequestPredicate{Route: &contract.RouteSelector{RouteID: "search"},
		Headers: []contract.FieldCondition{{Name: "x-second-marker", Op: "present"}, {Name: "x-synthetic-scanner", Op: "present"}}}
}

// signedProbe sends an authenticated probe through the gateway.
func signedProbe(t *testing.T, e *enforcement, expected, uri string, headers ...string) *http.Response {
	t.Helper()
	req, _ := http.NewRequest("GET", e.env.GatewayURL()+uri, nil)
	for i := 0; i+1 < len(headers); i += 2 {
		req.Header.Set(headers[i], headers[i+1])
	}
	req.Header.Set(probe.Header, probe.Sign(mustKey(t, e.env), contract.NewID("pb"), expected, "GET", uri, "demo-web", time.Now()))
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	return resp
}

// Two policies may deny the same request: two fields that each give an
// attack away are two predicates, and the gateway answers with the first
// policy that matches. Each is verified for what it does itself. A probe one
// policy matches and another answers first does not fail the verification of
// the first, and a control probe that only the other denies does not either.
func TestAPolicyIsVerifiedThoughAnotherDeniesTheSameRequests(t *testing.T) {
	e := enforcementEnv(t, testenv.Options{})
	wide := e.act(t, contract.ActionRequestDeny, contract.ModeEnforce, 600, markerDeny(), nil)
	narrow := e.act(t, contract.ActionRequestDeny, contract.ModeEnforce, 600, narrowDeny(), nil)
	// A verification is retired when the set it observed changes, and done
	// again: wait until both stand at once.
	e.env.WaitFor("both policies judged", 30*time.Second, func() bool {
		wide, narrow = e.action(t, wide.ActionID), e.action(t, narrow.ActionID)
		for _, a := range []contract.Action{wide, narrow} {
			if a.Verification == nil || a.State != contract.StateVerified && a.State != contract.StateVerificationFailed {
				return false
			}
		}
		return true
	})
	for name, a := range map[string]contract.Action{"wide": wide, "narrow": narrow} {
		if a.State != contract.StateVerified || len(a.Verification.Probes) != 2 {
			t.Fatalf("%s policy: state %s, verification %+v", name, a.State, a.Verification)
		}
		for _, p := range a.Verification.Probes {
			if !p.Passed {
				t.Fatalf("%s policy: probe %+v", name, p)
			}
		}
	}
	// The narrow policy's control probe carries the one header, which the
	// wide policy denies: it passes as a control because the gateway does
	// not name the narrow policy among those that deny it.
	var control *contract.ProbeObservation
	for i, p := range narrow.Verification.Probes {
		if p.Kind == "control" {
			control = &narrow.Verification.Probes[i]
		}
	}
	if control == nil || control.Status != 403 || control.PolicyID != wide.PolicyID || !strings.Contains(narrow.Verification.Note, wide.PolicyID) {
		t.Fatalf("narrow control probe %+v, note %q", control, narrow.Verification.Note)
	}
	if wide.Verification.Note != "" {
		t.Fatalf("wide policy's probes are its own: note %q", wide.Verification.Note)
	}

	// What the gateway tells an authenticated probe, and nobody else: every
	// enforced policy that denies the request, in the order it reached them.
	both := signedProbe(t, e, "deny", "/api/search?q=x", "X-Synthetic-Scanner", "1", "X-Second-Marker", "1")
	named := strings.Split(both.Header.Get("Sentry-Probe-Denied-By"), ", ")
	want := []string{wide.PolicyID + "@" + strconv.Itoa(wide.PolicyRevision), narrow.PolicyID + "@" + strconv.Itoa(narrow.PolicyRevision)}
	if narrow.PolicyID < wide.PolicyID {
		want[0], want[1] = want[1], want[0]
	}
	if both.StatusCode != 403 || len(named) != 2 || named[0] != want[0] || named[1] != want[1] ||
		!strings.Contains(both.Header.Get("Sentry-Decision"), strings.Split(want[0], "@")[0]) {
		t.Fatalf("probe that both deny: %d decision %q denied by %q, want %v", both.StatusCode, both.Header.Get("Sentry-Decision"), named, want)
	}
	if one := signedProbe(t, e, "deny", "/api/search?q=x", "X-Synthetic-Scanner", "1"); one.Header.Get("Sentry-Probe-Denied-By") != wide.PolicyID+"@"+strconv.Itoa(wide.PolicyRevision) {
		t.Fatalf("probe that one denies: %q", one.Header.Get("Sentry-Probe-Denied-By"))
	}
	if none := signedProbe(t, e, "pass", "/api/search?q=x"); none.StatusCode != 204 || none.Header.Get("Sentry-Probe-Denied-By") != "" {
		t.Fatalf("probe that none denies: %d %v", none.StatusCode, none.Header)
	}
	client := send(t, e.env, "GET", "/api/search?q=x", "ov-1", "X-Synthetic-Scanner", "1", "X-Second-Marker", "1")
	if client.StatusCode != 403 || client.Header.Get("Sentry-Probe-Denied-By") != "" || len(e.env.Received("ov-1")) != 0 {
		t.Fatalf("a client is told the policy that answered, and no more: %d %v", client.StatusCode, client.Header)
	}

	// Released, the narrow policy no longer denies. What it matched is still
	// denied, by the wide one: that is not the release having failed.
	var revoked contract.Action
	if code := e.defender(t, "POST", "/v1/actions/"+narrow.ActionID+"/revoke", contract.RevokeRequest{Reason: "release"}, &revoked); code != 200 {
		t.Fatalf("revoke %d", code)
	}
	released := waitAction(t, e, narrow.ActionID, "release verification", func(a contract.Action) bool { return a.ReleaseVerification != nil })
	rv := released.ReleaseVerification
	if rv.State != "verified" || len(rv.Probes) != 1 || !rv.Probes[0].Passed || rv.Probes[0].Status != 403 || rv.Probes[0].PolicyID != wide.PolicyID ||
		!strings.Contains(rv.Note, "policy no longer denies a matching request") || !strings.Contains(rv.Note, wide.PolicyID) {
		t.Fatalf("release verification %+v", rv)
	}
	if still := send(t, e.env, "GET", "/api/search?q=x", "ov-2", "X-Synthetic-Scanner", "1", "X-Second-Marker", "1"); still.StatusCode != 403 ||
		!strings.Contains(still.Header.Get("Sentry-Decision"), wide.PolicyID) {
		t.Fatalf("the wide policy still denies: %d %v", still.StatusCode, still.Header)
	}
}

// A header condition whose pattern is written as what it leaves out is
// verified like any other: the probe carries a character a client can send.
func TestAHeaderPatternThatLeavesCharactersOutIsVerified(t *testing.T) {
	e := enforcementEnv(t, testenv.Options{})
	a, code := e.actV2(t, "defender", e.grant, &contract.RequestPredicate{Route: &contract.RouteSelector{RouteID: "search"},
		Headers: []contract.FieldCondition{{Name: "x-synthetic-scanner", Op: "regex", Value: `(^|,)[[:space:]]*["']?[^/[:space:];,"']+/[^[:space:];,"']*svg`}}}, 600)
	if code != 201 {
		t.Fatalf("create action %d", code)
	}
	got := e.waitState(t, a.ActionID, contract.StateVerified, contract.StateVerificationFailed)
	if got.State != contract.StateVerified {
		t.Fatalf("state %s, verification %+v", got.State, got.Verification)
	}
	for _, p := range got.Verification.Probes {
		if !p.Passed || p.Error != "" {
			t.Fatalf("probe %+v", p)
		}
	}
	if resp := send(t, e.env, "GET", "/api/search?q=x", "hdr-1", "X-Synthetic-Scanner", "image/svg"); resp.StatusCode != 403 || !strings.Contains(resp.Header.Get("Sentry-Decision"), a.PolicyID) {
		t.Fatalf("a request the pattern matches: %d %v", resp.StatusCode, resp.Header)
	}
}

// A canonical route path that holds a space (from %20 on the wire) is verified
// without the gateway rejecting the probe credential: the verifier signs the
// exact percent-encoded request-target that net/http writes on the request line.
func TestARoutePathWithASpaceIsVerified(t *testing.T) {
	e := enforcementEnv(t, testenv.Options{})
	a, code := e.actV2(t, "defender", e.grant, &contract.RequestPredicate{
		Methods: []string{"GET"},
		Route:   &contract.RouteSelector{Path: &contract.PathMatch{Op: "exact", Value: "/shop/x.svg "}},
	}, 600)
	if code != 201 {
		t.Fatalf("create action %d", code)
	}
	got := e.waitState(t, a.ActionID, contract.StateVerified, contract.StateVerificationFailed)
	if got.State != contract.StateVerified {
		t.Fatalf("state %s, verification %+v", got.State, got.Verification)
	}
	for _, p := range got.Verification.Probes {
		if !p.Passed || p.Error != "" || p.SentryDecision == "probe_rejected" {
			t.Fatalf("probe %+v", p)
		}
	}
	if resp := send(t, e.env, "GET", "/shop/x.svg%20", "sp-1"); resp.StatusCode != 403 || !strings.Contains(resp.Header.Get("Sentry-Decision"), a.PolicyID) {
		t.Fatalf("a request for /shop/x.svg%%20: %d %v", resp.StatusCode, resp.Header)
	}
	if resp := send(t, e.env, "GET", "/shop/x.svg", "sp-2"); resp.Header.Get("Sentry-Origin") == "sentry" || len(e.env.Received("sp-2")) != 1 {
		t.Fatalf("a request without the trailing space must pass: %d %v", resp.StatusCode, resp.Header)
	}
}
