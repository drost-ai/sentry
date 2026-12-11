package policy_test

import (
	"net/http"
	"strings"
	"testing"

	"github.com/drost-ai/sentry/internal/contract"
	"github.com/drost-ai/sentry/internal/policy"
)

// longer_than on a header or a query parameter matches when any occurrence is
// longer than the bound, in bytes after decoding.
func TestLongerThanOnQueryAndHeader(t *testing.T) {
	m := &contract.CompiledMatch{
		Language: contract.PolicyLanguageV2, Methods: []string{"GET"}, Path: &contract.PathMatch{Op: "exact", Value: "/api/items"},
		Query:           []contract.CompiledCondition{{Name: "q", Op: "longer_than", Value: "64"}},
		OnIndeterminate: "match",
	}
	if err := m.Validate(); err != nil {
		t.Fatalf("CompiledMatch.Validate: %v", err)
	}
	matches := func(m *contract.CompiledMatch, uri string, hdr http.Header) bool {
		req := policy.FromHTTP("GET", uri, hdr)
		matched, _ := policy.Matches(m, &req)
		return matched
	}
	for uri, want := range map[string]bool{
		"/api/items": false,
		"/api/items?q=" + strings.Repeat("a", 64):         false,
		"/api/items?q=" + strings.Repeat("a", 65):         true,
		"/api/items?q=short&q=" + strings.Repeat("a", 65): true,
		"/api/items?q=" + strings.Repeat("%61", 64):       false, // 64 bytes once decoded
		"/api/items?other=" + strings.Repeat("a", 500):    false,
	} {
		if got := matches(m, uri, http.Header{}); got != want {
			t.Errorf("%s: matched %v, want %v", uri[:min(len(uri), 40)], got, want)
		}
	}
	h := &contract.CompiledMatch{
		Language: contract.PolicyLanguageV2, Methods: []string{"GET"}, Path: &contract.PathMatch{Op: "exact", Value: "/api/items"},
		Headers:         []contract.CompiledCondition{{Name: "x-trace", Op: "longer_than", Value: "8"}},
		OnIndeterminate: "match",
	}
	if err := h.Validate(); err != nil {
		t.Fatalf("CompiledMatch.Validate: %v", err)
	}
	if matches(h, "/api/items", http.Header{"X-Trace": {"12345678"}}) || !matches(h, "/api/items", http.Header{"X-Trace": {"1234", "123456789"}}) {
		t.Fatal("a header is measured per occurrence: 8 bytes passes, 9 does not")
	}
	for _, bad := range []contract.CompiledCondition{
		{Name: "q", Op: "longer_than", Value: "many"}, {Name: "q", Op: "longer_than", Value: "10", CaseInsensitive: true},
		{Name: "q", Op: "longer_than", Value: "10", Salt: strings.Repeat("0", 32), Digest: strings.Repeat("0", 64)},
	} {
		bm := *m
		bm.Query = []contract.CompiledCondition{bad}
		if err := bm.Validate(); err == nil {
			t.Errorf("%+v must be refused", bad)
		}
	}
}
