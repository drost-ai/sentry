package policy_test

import (
	"net/http"
	"testing"

	"github.com/drost-ai/sentry/internal/contract"
	"github.com/drost-ai/sentry/internal/policy"
)

func TestFieldAllowlistNegationAndRepeatedPollution(t *testing.T) {
	salt := "0123456789abcdef0123456789abcdef"
	m := &contract.CompiledMatch{
		Language: contract.PolicyLanguageV2,
		Methods:  []string{"GET"},
		Path:     &contract.PathMatch{Op: "exact", Value: "/api/items"},
		Query: []contract.CompiledCondition{
			// Unanchored pattern intentionally omitted ^...$ to verify full-value anchoring.
			{Name: "sort", Op: "not_regex", Value: `[a-z_]{1,16}`},
		},
		OnIndeterminate: "match",
	}
	if err := m.Validate(); err != nil {
		t.Fatalf("CompiledMatch.Validate: %v", err)
	}

	eval := func(uri string, hdr http.Header) bool {
		req := policy.FromHTTP("GET", uri, hdr)
		matched, _ := policy.Matches(m, &req)
		return matched
	}

	// Optional param omitted -> allowed (does not match deny).
	if eval("/api/items", http.Header{}) {
		t.Fatal("omitted optional sort param should not match not_regex")
	}
	// Valid value -> allowed.
	if eval("/api/items?sort=created_at", http.Header{}) {
		t.Fatal("valid sort=created_at should not match not_regex")
	}
	// Prefix-valid with trailing payload -> denied (proves \A...\z full anchoring!).
	if !eval("/api/items?sort=created_at%27%20OR%201%3D1--", http.Header{}) {
		t.Fatal("trailing payload after valid prefix must match not_regex")
	}
	// Repeated parameter pollution (?sort=created_at&sort=1;DROP) -> denied!
	if !eval("/api/items?sort=created_at&sort=1%3BDROP", http.Header{}) {
		t.Fatal("repeated parameter pollution must match not_regex")
	}

	// Test absent and not_equals_digest on headers.
	hm := &contract.CompiledMatch{
		Language: contract.PolicyLanguageV2,
		Methods:  []string{"POST"},
		Headers: []contract.CompiledCondition{
			{Name: "x-mode", Op: "not_equals_digest", Salt: salt, Digest: policy.Digest(salt, "strict")},
		},
		OnIndeterminate: "match",
	}
	if err := hm.Validate(); err != nil {
		t.Fatalf("header CompiledMatch.Validate: %v", err)
	}
	rOk := policy.FromHTTP("POST", "/api/items", http.Header{"X-Mode": []string{"strict"}})
	if matched, _ := policy.Matches(hm, &rOk); matched {
		t.Fatal("single matching X-Mode=strict should pass")
	}
	rSmuggle := policy.FromHTTP("POST", "/api/items", http.Header{"X-Mode": []string{"strict", "bypass"}})
	if matched, _ := policy.Matches(hm, &rSmuggle); !matched {
		t.Fatal("multi-header X-Mode=[strict, bypass] must match not_equals_digest")
	}

	absMatch := &contract.CompiledMatch{
		Language: contract.PolicyLanguageV2,
		Methods:  []string{"POST"},
		Headers: []contract.CompiledCondition{
			{Name: "x-csrf", Op: "absent"},
		},
		OnIndeterminate: "match",
	}
	rMissing := policy.FromHTTP("POST", "/api/items", http.Header{})
	if matched, _ := policy.Matches(absMatch, &rMissing); !matched {
		t.Fatal("missing X-Csrf must match absent")
	}
	rPresent := policy.FromHTTP("POST", "/api/items", http.Header{"X-Csrf": []string{"tok"}})
	if matched, _ := policy.Matches(absMatch, &rPresent); matched {
		t.Fatal("present X-Csrf must not match absent")
	}
}
