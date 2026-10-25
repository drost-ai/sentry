package contract

import (
	"strings"
	"testing"
	"unicode/utf8"
)

func TestCanonicalPath(t *testing.T) {
	cases := []struct {
		raw       string
		canonical string
		reason    string
	}{
		{"/", "/", ""},
		{"/api/search", "/api/search", ""},
		{"/api/search/", "/api/search/", ""},
		{"/api//search", "/api/search", ""},
		{"/api/./search", "/api/search", ""},
		{"/api/x/../search", "/api/search", ""},
		{"/../../etc/passwd", "/etc/passwd", ""},
		{"/api/%73earch", "/api/search", ""},
		{"/api/%2e%2e/admin", "/admin", ""},
		{"/caf%C3%A9", "/café", ""},
		{"/api/..", "/", ""},
		{"/a/b/..", "/a/", ""},
		{"*", "*", ""},
		{"/api%2fsearch", "", ReasonEncodedSlash},
		{"/api%2Fsearch", "", ReasonEncodedSlash},
		{"/api%5csearch", "", ReasonEncodedBackslash},
		{"/api\\search", "", ReasonBackslash},
		{"/api/%00", "", ReasonNUL},
		{"/api/%0a", "", ReasonControl},
		{"/api/%zz", "", ReasonInvalidEscape},
		{"/api/%4", "", ReasonInvalidEscape},
		{"/api/%252e%252e/admin", "", ReasonDoubleEncoding},
		{"/api;jsessionid=1/search", "", ReasonPathParameter},
		{"/%ff%fe", "", ReasonInvalidUTF8},
		{"api/search", "", ReasonNotOriginForm},
		{"/" + strings.Repeat("a", MaxCanonicalInput), "", ReasonTooLong},
	}
	for _, tc := range cases {
		got := CanonicalPath(tc.raw)
		if tc.reason != "" {
			if got.Determinate || got.Reason != tc.reason {
				t.Errorf("%q: got %+v, want indeterminate %s", tc.raw, got, tc.reason)
			}
			continue
		}
		if !got.Determinate || got.Canonical != tc.canonical {
			t.Errorf("%q: got %+v, want %q", tc.raw, got, tc.canonical)
		}
	}
}

func TestCanonicalPathIsIdempotent(t *testing.T) {
	for _, raw := range []string{"/a//b/./c/../d", "/x/%41", "/", "/a/b/"} {
		first := CanonicalPath(raw)
		second := CanonicalPath(first.Canonical)
		if !second.Determinate || second.Canonical != first.Canonical {
			t.Errorf("%q: %q then %+v", raw, first.Canonical, second)
		}
	}
}

func TestPathMatches(t *testing.T) {
	if !PathMatches("prefix", "/api/", "/api/search") || PathMatches("prefix", "/api/", "/apix") || PathMatches("prefix", "/api/", "/api") {
		t.Fatal("prefix semantics wrong")
	}
	if !PathMatches("exact", "/api/search", "/api/search") || PathMatches("exact", "/api/search", "/api/search/") {
		t.Fatal("exact semantics wrong")
	}
	if PathMatches("regex", ".*", "/x") {
		t.Fatal("unknown operator must not match")
	}
}

func TestRequestTargetPath(t *testing.T) {
	for uri, want := range map[string][2]string{
		"/a/b?x=1":                     {"/a/b", "x=1"},
		"/a?":                          {"/a", ""},
		"http://example.invalid/a?q=2": {"/a", "q=2"},
		"*":                            {"*", ""},
	} {
		path, query, ok := RequestTargetPath(uri)
		if !ok || path != want[0] || query != want[1] {
			t.Errorf("%q -> %q %q %v", uri, path, query, ok)
		}
	}
	if _, _, ok := RequestTargetPath("relative"); ok {
		t.Fatal("relative request-target accepted")
	}
}

func TestCanonicalQuery(t *testing.T) {
	got := CanonicalQuery("a=1&b=two+words&a=%33&flag&=empty")
	if !got.Determinate {
		t.Fatalf("indeterminate: %+v", got)
	}
	want := []QueryParam{{"a", "1"}, {"b", "two words"}, {"a", "3"}, {"flag", ""}, {"", "empty"}}
	if len(got.Params) != len(want) {
		t.Fatalf("params = %+v", got.Params)
	}
	for i := range want {
		if got.Params[i] != want[i] {
			t.Errorf("param %d = %+v, want %+v", i, got.Params[i], want[i])
		}
	}
	for raw, reason := range map[string]string{
		"a=1;b=2":                                ReasonSemicolon,
		"a=%zz":                                  ReasonInvalidEscape,
		"%00=1":                                  ReasonNUL,
		strings.Repeat("a=1&", MaxQueryParams+1): ReasonTooManyParams,
		strings.Repeat("a", MaxCanonicalInput+1): ReasonTooLong,
	} {
		got := CanonicalQuery(raw)
		if got.Determinate || got.Reason != reason {
			t.Errorf("%.30q: got %+v want %s", raw, got, reason)
		}
	}
}

// FuzzCanonicalPath checks invariants on arbitrary input: no panic, a
// determinate result is canonical (a fixed point), starts with '/' and is
// valid UTF-8 without escapes.
func FuzzCanonicalPath(f *testing.F) {
	for _, seed := range []string{"/", "/a/../b", "/%2e%2e/", "/a%2fb", "//", "/a;b", "/%c3%a9", "*", "/a/./b/"} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, raw string) {
		got := CanonicalPath(raw)
		if !got.Determinate {
			if got.Reason == "" {
				t.Fatalf("indeterminate without reason for %q", raw)
			}
			return
		}
		if got.Canonical == "*" {
			return
		}
		if !strings.HasPrefix(got.Canonical, "/") || !utf8.ValidString(got.Canonical) || strings.Contains(got.Canonical, "//") {
			t.Fatalf("bad canonical %q from %q", got.Canonical, raw)
		}
		for _, seg := range strings.Split(got.Canonical, "/") {
			if seg == "." || seg == ".." {
				t.Fatalf("dot segment survived in %q", got.Canonical)
			}
		}
		again := CanonicalPath(got.Canonical)
		if strings.ContainsAny(got.Canonical, "%;\\") {
			// A decoded literal '%', ';' or '\' makes re-canonicalization
			// indeterminate, which is the conservative outcome.
			return
		}
		if !again.Determinate || again.Canonical != got.Canonical {
			t.Fatalf("not a fixed point: %q -> %q -> %+v", raw, got.Canonical, again)
		}
	})
}

// FuzzCanonicalQuery checks the query decoder never panics and bounds output.
func FuzzCanonicalQuery(f *testing.F) {
	for _, seed := range []string{"a=1", "a=1&a=2", "%zz", "a;b", "&&&", "=x"} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, raw string) {
		got := CanonicalQuery(raw)
		if len(got.Params) > MaxQueryParams {
			t.Fatalf("too many params: %d", len(got.Params))
		}
		if !got.Determinate && got.Reason == "" {
			t.Fatalf("indeterminate without reason for %q", raw)
		}
	})
}
