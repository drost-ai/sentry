package contract

import (
	"encoding/json"
	"strings"
	"testing"
)

// A path compared without regard to case is a language of its own, so that
// a gateway that does not know it refuses the policy and does not enforce
// less than was asked.
func TestACaseInsensitivePathIsItsOwnLanguage(t *testing.T) {
	path := func(folded bool) *PathMatch {
		return &PathMatch{Op: "prefix", Value: "/api/", ASCIICaseInsensitive: folded}
	}
	body := func() *CompiledBody {
		return &CompiledBody{Representation: "payload_bytes.v1", Matcher: BodyMatcherVersion, Mode: "pre_forward", MaxInspectBytes: 1024,
			OnIndeterminate: BodyIndeterminateDeny, Literals: []CompiledLiteral{{Base64: "YXR0YWNrLXN0cmluZw=="}}}
	}
	for _, c := range []struct {
		name string
		m    CompiledMatch
		want string
	}{
		{"v3 with such a path", CompiledMatch{Language: PolicyLanguageV3, Path: path(true), OnIndeterminate: "match"}, ""},
		{"v3 with such a path and a body clause", CompiledMatch{Language: PolicyLanguageV3, Path: path(true), Body: body(), OnIndeterminate: "match"}, ""},
		{"v3 without one", CompiledMatch{Language: PolicyLanguageV3, Path: path(false), OnIndeterminate: "match"}, "used only with a case-insensitive path"},
		{"v3 with no path", CompiledMatch{Language: PolicyLanguageV3, Methods: []string{"GET"}, OnIndeterminate: "match"}, "used only with a case-insensitive path"},
		{"v1 with such a path", CompiledMatch{Language: PolicyLanguageVersion, Path: path(true), OnIndeterminate: "match"}, "is request-predicate v3"},
		{"v2 with such a path", CompiledMatch{Language: PolicyLanguageV2, Path: path(true), Body: body(), OnIndeterminate: "match"}, "is request-predicate v3"},
		{"v1 as before", CompiledMatch{Language: PolicyLanguageVersion, Path: path(false), OnIndeterminate: "match"}, ""},
		{"a language nobody knows", CompiledMatch{Language: "drost.sentry.request-predicate.v4", Path: path(true), OnIndeterminate: "match"}, "unsupported policy language"},
	} {
		err := c.m.Validate()
		if (err == nil) != (c.want == "") || err != nil && !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v, want %q", c.name, err, c.want)
		}
	}
	// The option is left out where it is not asked for: a policy without it reads as it always did.
	plain, _ := json.Marshal(PathMatch{Op: "exact", Value: "/a"})
	asked, _ := json.Marshal(PathMatch{Op: "exact", Value: "/a", ASCIICaseInsensitive: true})
	if string(plain) != `{"op":"exact","value":"/a"}` || string(asked) != `{"op":"exact","value":"/a","ascii_case_insensitive":true}` {
		t.Errorf("encoded as %s and %s", plain, asked)
	}
	// A request may ask it of a path it gives, and the path is still held to what any path is.
	ok := RequestPredicate{Methods: []string{"GET"}, Route: &RouteSelector{Path: &PathMatch{Op: "prefix", Value: "/API/", ASCIICaseInsensitive: true}}}
	if err := ok.Validate(); err != nil {
		t.Errorf("a case-insensitive prefix: %v", err)
	}
	bad := RequestPredicate{Methods: []string{"GET"}, Route: &RouteSelector{Path: &PathMatch{Op: "prefix", Value: "/API", ASCIICaseInsensitive: true}}}
	if err := bad.Validate(); err == nil || !strings.Contains(err.Error(), "must end with /") {
		t.Errorf("a prefix that does not end with /: %v", err)
	}
	if got := ASCIILower("/API/CafÉ/x"); got != "/api/cafÉ/x" {
		t.Errorf("ASCIILower: %q", got)
	}
}
