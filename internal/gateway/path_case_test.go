package gateway_test

import (
	"strings"
	"testing"

	"github.com/drost-ai/sentry/internal/contract"
	"github.com/drost-ai/sentry/internal/testenv"
)

// An application, or a proxy in front of it, may route /Api and /api alike.
// A policy for a path is then got past by writing the path in another case,
// and covering every way of writing it takes a policy for each. A path may
// be compared without regard to the case of ASCII letters: one policy, and
// the protected scope carved out of it in every case as well.
func TestAPathIsDeniedInWhateverCaseItIsWritten(t *testing.T) {
	e := enforcementEnv(t, testenv.Options{})
	marked := []contract.FieldCondition{{Name: "x-synthetic-scanner", Op: "present"}}
	// A path given in the request is action-request v2.
	act := func(deny *contract.RequestPredicate) contract.Action {
		t.Helper()
		a, code := e.actV2(t, "defender", e.grant, deny, 600)
		if code != 201 {
			t.Fatalf("create action %d", code)
		}
		return a
	}
	folded := act(&contract.RequestPredicate{
		Route: &contract.RouteSelector{Path: &contract.PathMatch{Op: "prefix", Value: "/api/", ASCIICaseInsensitive: true}}, Headers: marked})
	verified := e.waitState(t, folded.ActionID, contract.StateVerified, contract.StateVerificationFailed)
	if verified.State != contract.StateVerified {
		t.Fatalf("the policy is verified by Sentry's own probes: %s %+v", verified.State, verified.Verification)
	}
	denied := func(path, marker string) (bool, string) {
		t.Helper()
		resp := send(t, e.env, "GET", path, marker, "X-Synthetic-Scanner", "1")
		by := resp.StatusCode == 403 && resp.Header.Get("Sentry-Origin") == "sentry" && strings.Contains(resp.Header.Get("Sentry-Decision"), folded.PolicyID)
		return by, resp.Status + " " + resp.Header.Get("Sentry-Decision")
	}
	for at, path := range []string{"/api/search?q=x", "/API/search?q=x", "/Api/Search?q=x", "/aPi/items/4", "/API//./Items/4", "/%41pi/items/4"} {
		marker := "case-" + string(rune('a'+at))
		if by, got := denied(path, marker); !by || len(e.env.Received(marker)) != 0 {
			t.Errorf("%s: %s, and it reached the application %d time(s)", path, got, len(e.env.Received(marker)))
		}
	}
	// The same path without the marker, and another path with it, are not the policy's.
	if resp := send(t, e.env, "GET", "/API/search?q=x", "case-plain"); resp.Header.Get("Sentry-Origin") == "sentry" {
		t.Errorf("a request the predicate does not match was answered by Sentry: %s", resp.Status)
	}
	if by, got := denied("/apis/search", "case-other"); by {
		t.Errorf("/apis/search is not under /api/ in any case: %s", got)
	}
	// What is protected is protected in every case: the policy denies none of it.
	for at, path := range []string{"/api/status", "/API/Status", "/Api/STATUS"} {
		marker := "protected-" + string(rune('a'+at))
		if by, got := denied(path, marker); by || len(e.env.Received(marker)) != 1 {
			t.Errorf("%s is the protected route, in whatever case: %s, reached the application %d time(s)", path, got, len(e.env.Received(marker)))
		}
	}
	// And a preview says that a policy names protected scope, in whatever case it names it.
	var preview contract.ImpactPreview
	if code := e.defender(t, "POST", "/v1/actions/preview", contract.PreviewRequest{Type: contract.ActionRequestDeny, Target: "demo-web", Deny: &contract.RequestPredicate{
		Route: &contract.RouteSelector{Path: &contract.PathMatch{Op: "exact", Value: "/API/Status", ASCIICaseInsensitive: true}}, Headers: marked}}, &preview); code != 200 || len(preview.Protected) != 1 {
		t.Errorf("preview of a policy for the protected route in another case: %d %+v", code, preview.Protected)
	}

	// Without the option the case is part of the path, as it always was.
	exact := act(&contract.RequestPredicate{
		Route: &contract.RouteSelector{Path: &contract.PathMatch{Op: "exact", Value: "/shop/cart"}}, Headers: marked})
	e.waitState(t, exact.ActionID, contract.StateVerified)
	if resp := send(t, e.env, "GET", "/shop/cart", "exact-a", "X-Synthetic-Scanner", "1"); resp.StatusCode != 403 || !strings.Contains(resp.Header.Get("Sentry-Decision"), exact.PolicyID) {
		t.Errorf("/shop/cart as written: %s", resp.Status)
	}
	if resp := send(t, e.env, "GET", "/SHOP/cart", "exact-b", "X-Synthetic-Scanner", "1"); resp.Header.Get("Sentry-Origin") == "sentry" || len(e.env.Received("exact-b")) != 1 {
		t.Errorf("/SHOP/cart is another path to a policy that did not ask otherwise: %s", resp.Status)
	}
}
