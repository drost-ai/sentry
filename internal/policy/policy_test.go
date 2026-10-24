package policy

import (
	"net/http"
	"strings"
	"testing"

	"github.com/drost-ai/sentry/internal/contract"
)

const salt = "00112233445566778899aabbccddeeff"

func compiled() *contract.CompiledMatch {
	return &contract.CompiledMatch{
		Language: contract.PolicyLanguageVersion, Methods: []string{"GET", "POST"}, Path: &contract.PathMatch{Op: "exact", Value: "/api/search"},
		Headers:         []contract.CompiledCondition{{Name: "x-scanner", Op: "present"}},
		Query:           []contract.CompiledCondition{{Name: "q", Op: "equals_digest", Salt: salt, Digest: Digest(salt, "attack")}},
		OnIndeterminate: "match",
	}
}

func req(method, uri string, headers ...string) *Request {
	h := http.Header{}
	for i := 0; i+1 < len(headers); i += 2 {
		h.Add(headers[i], headers[i+1])
	}
	r := FromHTTP(method, uri, h)
	return &r
}

func TestEvaluate(t *testing.T) {
	m := compiled()
	cases := []struct {
		r    *Request
		want Outcome
	}{
		{req("GET", "/api/search?q=attack", "X-Scanner", "1"), Match},
		{req("GET", "/api//./search?q=attack", "X-Scanner", "1"), Match},      // canonicalized path
		{req("GET", "/api/search?q=attack&q=other", "x-scanner", "y"), Match}, // repeated query, any equals
		{req("GET", "/api/search?q=benign", "X-Scanner", "1"), NoMatch},
		{req("GET", "/api/search?q=attack"), NoMatch},                           // header missing
		{req("PUT", "/api/search?q=attack", "X-Scanner", "1"), NoMatch},         // method
		{req("GET", "/api/searchx?q=attack", "X-Scanner", "1"), NoMatch},        // exact path
		{req("GET", "/api/search?q=attack;x", "X-Scanner", "1"), Indeterminate}, // query ambiguous
		{req("GET", "/api%2fsearch?q=attack", "X-Scanner", "1"), Indeterminate}, // path ambiguous
		{req("GET", "/api%2fsearch?q=attack"), NoMatch},                         // definite failure wins
	}
	for _, tc := range cases {
		if got := Evaluate(m, tc.r); got != tc.want {
			t.Errorf("%s %v: got %v want %v", tc.r.Method, tc.r.Path, got, tc.want)
		}
	}
	m.OnIndeterminate = "no_match"
	if matched, ind := Matches(m, req("GET", "/api/search?q=attack;x", "X-Scanner", "1")); matched || !ind {
		t.Fatal("no_match exemption must not match indeterminate input")
	}
}

func TestProtectedScopeAndOverlap(t *testing.T) {
	p := Protected{Routes: []contract.PathMatch{{Op: "exact", Value: "/healthz"}, {Op: "prefix", Value: "/admin/"}}, Methods: []string{"OPTIONS"}}
	if !p.Covers(req("GET", "/healthz")) || !p.Covers(req("GET", "/admin/x")) || !p.Covers(req("OPTIONS", "/api")) || p.Covers(req("GET", "/api")) {
		t.Fatal("protected coverage wrong")
	}
	if p.Covers(req("GET", "/healthz%2f")) {
		t.Fatal("indeterminate path must not be treated as protected")
	}
	overlaps := map[[2]string]bool{
		{"exact:/a", "exact:/a"}: true, {"exact:/a", "exact:/b"}: false, {"prefix:/api/", "exact:/api/x"}: true,
		{"prefix:/api/", "prefix:/api/v1/"}: true, {"prefix:/api/", "prefix:/admin/"}: false, {"exact:/admin", "prefix:/admin/"}: false,
	}
	for k, want := range overlaps {
		parse := func(s string) contract.PathMatch {
			op, v, _ := strings.Cut(s, ":")
			return contract.PathMatch{Op: op, Value: v}
		}
		if got := SelectorOverlaps(parse(k[0]), parse(k[1])); got != want {
			t.Errorf("%v: got %v", k, got)
		}
	}
}

func FuzzEvaluateNeverPanics(f *testing.F) {
	f.Add("GET", "/api/search?q=attack", "1")
	f.Add("POST", "/%zz?q=%", "")
	f.Fuzz(func(t *testing.T, method, uri, header string) {
		r := FromHTTP(method, uri, http.Header{"X-Scanner": {header}})
		Evaluate(compiled(), &r)
	})
}
