package verify

import (
	"context"
	"errors"
	"io"
	"net/http"
	"path/filepath"
	"strings"
	"testing"

	"github.com/drost-ai/sentry/internal/contract"
	"github.com/drost-ai/sentry/internal/seal"
)

func restoredFixture() (contract.Action, contract.GatewayPolicy) {
	a := contract.Action{
		ActionID: "fixture-restored", PolicyID: "fixture-policy", PolicyRevision: 3, Target: "test",
		RestoredFrom: "fixture-original", Origin: "operator_restore", Type: contract.ActionRequestDeny,
	}
	p := contract.GatewayPolicy{
		ActionID: a.ActionID, PolicyID: a.PolicyID, Revision: a.PolicyRevision, Target: a.Target, Kind: "deny",
		Match: contract.CompiledMatch{
			Language: contract.PolicyLanguageVersion, OnIndeterminate: "match",
			Path:    &contract.PathMatch{Op: "exact", Value: "/original"},
			Methods: []string{"POST"},
			Headers: []contract.CompiledCondition{{Name: "x-test-marker", Op: "present"}},
		},
	}
	return a, p
}

func TestRestoredPlanUsesOriginalCompiledPathAndControls(t *testing.T) {
	a, p := restoredFixture()
	cfg := contract.TargetConfig{Target: a.Target}
	match, err := planRestoredControl(nil, cfg, a, p, false)
	if err != nil || len(match) != 2 || match[0].path != "/original" || match[0].method != "POST" ||
		match[0].expected != "deny" || match[0].expect != "policy=fixture-policy; revision=3" ||
		match[1].path != "/original" || match[1].headers.Get("X-Test-Marker") != "" ||
		match[1].expected != "pass" {
		t.Fatalf("did not construct exact matched, controlled probes: %v", err)
	}
	released, err := planRestoredControl(nil, cfg, a, p, true)
	if err != nil || len(released) != 1 || released[0].path != match[0].path ||
		released[0].headers.Get("X-Test-Marker") != marker || released[0].expected != "pass" {
		t.Fatalf("release must probe the same match: %v", err)
	}
}

func TestRestoredPlanRefusesUnsupportedProbeShapes(t *testing.T) {
	for name, mutate := range map[string]func(*contract.Action, *contract.GatewayPolicy){
		"no independent control outside the prefix": func(_ *contract.Action, p *contract.GatewayPolicy) {
			p.Match.Path = &contract.PathMatch{Op: "prefix", Value: "/"}
			p.Match.Methods, p.Match.Headers = nil, nil
		},
		"sealed equality digest without a value": func(_ *contract.Action, p *contract.GatewayPolicy) {
			p.Match.Headers[0].Op = "equals_digest"
			p.Match.Headers[0].Salt = strings.Repeat("1", 32)
			p.Match.Headers[0].Digest = strings.Repeat("9", 64)
		},
		"no authenticated original effective deny for exemption": func(a *contract.Action, p *contract.GatewayPolicy) {
			a.Type, p.Kind = contract.ActionPolicyExemption, "exemption"
		},
	} {
		t.Run(name, func(t *testing.T) {
			a, p := restoredFixture()
			mutate(&a, &p)
			probes, err := planRestoredControl(nil, contract.TargetConfig{Target: a.Target}, a, p, false)
			var unsupported errNotProbeable
			if len(probes) != 0 || !errors.As(err, &unsupported) {
				t.Fatalf("unsupported probe was not pending: %d, %v", len(probes), err)
			}
		})
	}
	a, p := restoredFixture()
	p.Revision++
	var unsupported errNotProbeable
	if _, err := planRestoredControl(nil, contract.TargetConfig{Target: a.Target}, a, p, false); err == nil || errors.As(err, &unsupported) {
		t.Fatal("an invalid association to another compiled revision is not an unsupported predicate")
	}
}

func TestRestoredV2KeepsOriginalSourceAndBodyProbeRequirements(t *testing.T) {
	a, p := restoredFixture()
	p.Match.Language = contract.PolicyLanguageV2
	p.Match.Source = &contract.CompiledSource{TrustRule: contract.DirectTrustRule, TrustRevision: 1,
		Prefixes: []string{"192.0.2.1/32"}}
	cfg := contract.TargetConfig{Target: a.Target}
	probes, err := planRestoredControl(nil, cfg, a, p, false)
	if err != nil || len(probes) != 2 || probes[0].source != "192.0.2.1" || probes[1].source == probes[0].source {
		t.Fatalf("restored source probes do not exercise the exact selected source: %v", err)
	}
	changed := p
	source := *p.Match.Source
	source.TrustRevision++
	changed.Match.Source = &source
	var unsupported errNotProbeable
	if probes, err := planRestoredControl(nil, cfg, a, changed, false); len(probes) != 0 || !errors.As(err, &unsupported) {
		t.Fatal("restored source probes cannot substitute a different trust revision")
	}
	p.Match.Body = &contract.CompiledBody{Representation: contract.RepresentationPayloadBytes, Matcher: contract.BodyMatcherVersion,
		Mode: contract.InspectModePreForward, Pattern: "allowed-fixture", MaxInspectBytes: 64,
		OnIndeterminate: contract.BodyIndeterminateDeny}
	if probes, err := planRestoredControl(nil, cfg, a, p, false); len(probes) != 0 || !errors.As(err, &unsupported) {
		t.Fatal("restored body probes cannot bypass explicit target permission")
	}
	cfg.BodyInspection = &contract.BodyInspectionPolicy{AllowBodyProbes: true, MaxInspectBytes: 64}
	probes, err = planRestoredControl(nil, cfg, a, p, false)
	if err != nil || len(probes) != 2 || string(probes[0].body) != "allowed-fixture" || string(probes[1].body) == string(probes[0].body) {
		t.Fatalf("the original sealed body predicate did not produce distinct probes: %v", err)
	}
}

type fakeProbeTransport struct{ decision string }

func (t fakeProbeTransport) RoundTrip(_ *http.Request) (*http.Response, error) {
	return &http.Response{
		StatusCode: http.StatusForbidden,
		Header:     http.Header{"Sentry-Origin": {"sentry"}, "Sentry-Decision": {t.decision}},
		Body:       io.NopCloser(strings.NewReader("")),
	}, nil
}

func TestDenyVerificationRequiresExactPolicyRevision(t *testing.T) {
	path := filepath.Join(t.TempDir(), "probe.key")
	if _, err := seal.GenerateKeyFile(path, "probe"); err != nil {
		t.Fatal(err)
	}
	key, err := seal.LoadKeyFile(path)
	if err != nil {
		t.Fatal(err)
	}
	probe := probeRequest{method: "GET", path: "/fixture", headers: http.Header{}, expected: "deny", expect: "policy=fixture-policy; revision=3"}
	for _, tc := range []struct {
		decision string
		wantPass bool
	}{
		{"deny; policy=fixture-policy; revision=3", true},
		{"deny; policy=fixture-policy; revision=30", false},
		{"deny; policy=other-policy; revision=3", false},
	} {
		v := Verifier{key: key, client: &http.Client{Transport: fakeProbeTransport{tc.decision}}}
		got := v.send(context.Background(), "http://fixture.invalid", contract.TargetConfig{Target: "test"}, probe)
		if got.Passed != tc.wantPass {
			t.Fatalf("unexpected verification for decision %q: %+v", tc.decision, got)
		}
	}
}
