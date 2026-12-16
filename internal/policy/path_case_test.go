package policy

import (
	"testing"

	"github.com/drost-ai/sentry/internal/contract"
)

// A path compared without regard to case is for an application, or a proxy
// in front of it, that routes /Api and /api alike: there one policy must
// cover what would otherwise take a policy for every way of writing the path.
func TestAPathComparedWithoutRegardToCase(t *testing.T) {
	folded := func(op, value string) *contract.CompiledMatch {
		return &contract.CompiledMatch{Language: contract.PolicyLanguageV3, Methods: []string{"GET"},
			Path: &contract.PathMatch{Op: op, Value: value, ASCIICaseInsensitive: true}, OnIndeterminate: "match"}
	}
	exact := &contract.CompiledMatch{Language: contract.PolicyLanguageVersion, Methods: []string{"GET"},
		Path: &contract.PathMatch{Op: "exact", Value: "/api/search"}, OnIndeterminate: "match"}
	for _, c := range []struct {
		name string
		m    *contract.CompiledMatch
		uri  string
		want Outcome
	}{
		{"as written", folded("exact", "/api/search"), "/api/search", Match},
		{"in capitals", folded("exact", "/api/search"), "/API/SEARCH", Match},
		{"in mixed case", folded("exact", "/api/search"), "/Api/sEaRcH?q=1", Match},
		{"the selector in capitals", folded("exact", "/API/Search"), "/api/search", Match},
		{"canonicalized first", folded("exact", "/api/search"), "/API//./Search", Match},
		{"a percent-encoded letter is a letter", folded("exact", "/api/search"), "/%41PI/search", Match},
		{"another path", folded("exact", "/api/search"), "/API/SEARCHES", NoMatch},
		{"a prefix, in capitals", folded("prefix", "/api/"), "/API/Items/4", Match},
		{"a prefix, and the bare path it does not cover", folded("prefix", "/api/"), "/API", NoMatch},
		{"only ASCII letters are folded", folded("exact", "/café"), "/CAFÉ", NoMatch},
		{"without the option, the case is part of the path", exact, "/API/SEARCH", NoMatch},
		{"without the option, as written", exact, "/api/search", Match},
	} {
		if got := Evaluate(c.m, req("GET", c.uri)); got != c.want {
			t.Errorf("%s: %s -> %v, want %v", c.name, c.uri, got, c.want)
		}
	}
}

// The protected scope is the operator's, written in one case. A policy that
// reads paths without regard to case must not reach it in another.
func TestTheProtectedScopeInEveryCase(t *testing.T) {
	p := Protected{Routes: []contract.PathMatch{{Op: "exact", Value: "/api/status"}, {Op: "prefix", Value: "/Admin/"}}}
	for _, c := range []struct {
		uri            string
		covers, folded bool
	}{
		{"/api/status", true, true},
		{"/API/Status", false, true},
		{"/admin/users", false, true},
		{"/Admin/users", true, true},
		{"/api/statuses", false, false},
		{"/api/search", false, false},
	} {
		if got := p.Covers(req("GET", c.uri)); got != c.covers {
			t.Errorf("Covers(%s) = %v, want %v", c.uri, got, c.covers)
		}
		if got := p.CoversFolded(req("GET", c.uri)); got != c.folded {
			t.Errorf("CoversFolded(%s) = %v, want %v", c.uri, got, c.folded)
		}
	}
	// Two selectors overlap if they do so in any case, where either is compared that way.
	plain := contract.PathMatch{Op: "exact", Value: "/api/status"}
	if SelectorOverlaps(contract.PathMatch{Op: "prefix", Value: "/API/"}, plain) {
		t.Error("selectors in different case overlap though neither is compared without regard to it")
	}
	if !SelectorOverlaps(contract.PathMatch{Op: "prefix", Value: "/API/", ASCIICaseInsensitive: true}, plain) ||
		!SelectorOverlaps(plain, contract.PathMatch{Op: "exact", Value: "/Api/Status", ASCIICaseInsensitive: true}) {
		t.Error("a selector compared without regard to case does not overlap one it matches in another case")
	}
}

// One question, asked by the gateway, the preview and the verifier alike.
func TestWhatTheProtectedScopeTakesOutOfAPolicy(t *testing.T) {
	p := Protected{Routes: []contract.PathMatch{{Op: "exact", Value: "/api/status"}}, Methods: []string{"OPTIONS"}}
	as := func(folded bool) *contract.CompiledMatch {
		return &contract.CompiledMatch{Path: &contract.PathMatch{Op: "prefix", Value: "/api/", ASCIICaseInsensitive: folded}}
	}
	for _, c := range []struct {
		method, uri   string
		written, fold bool
	}{
		{"GET", "/api/status", true, true},
		{"GET", "/API/Status", false, true},
		{"GET", "/api/search", false, false},
		{"OPTIONS", "/API/search", true, true},
	} {
		if got := p.CarvedOut(as(false), req(c.method, c.uri)); got != c.written {
			t.Errorf("%s %s out of a policy compared as written: %v, want %v", c.method, c.uri, got, c.written)
		}
		if got := p.CarvedOut(as(true), req(c.method, c.uri)); got != c.fold {
			t.Errorf("%s %s out of a policy compared without regard to case: %v, want %v", c.method, c.uri, got, c.fold)
		}
	}
	if !p.CarvedOut(nil, req("GET", "/api/status")) || p.CarvedOut(&contract.CompiledMatch{}, req("GET", "/API/Status")) {
		t.Error("a policy with no path is compared as written")
	}
}
