package features

import (
	"testing"
)

func TestShapeClassesAndFlags(t *testing.T) {
	cases := map[string]struct {
		class string
		flags string
	}{
		"":                 {"empty", ""},
		"12345":            {"digits", ""},
		"deadBEEF":         {"hex", ""},
		"hello":            {"alpha", ""},
		"xyz123":           {"alnum", ""},
		"abc123":           {"hex", ""},
		"eyJhbGciOi-_":     {"base64url", ""},
		"two words":        {"printable", ""},
		"multi\nline text": {"printable", ""},
		"café":             {"printable", ""},
		"a\x00b":           {"binary", ""},
		"1.1.1.1;id":       {"printable", "shell"},
		"$(whoami)":        {"printable", "shell"},
		"../../etc/passwd": {"printable", "traversal"},
		"%2e%2e%2f":        {"printable", "traversal,percent"},
		"' or 1=1--":       {"printable", "sql"},
		"<script>alert(1)": {"printable", "markup,shell"},
	}
	for v, want := range cases {
		s := Shape(v)
		if s.Class != want.class || s.Length != len(v) {
			t.Errorf("%q: class %s length %d", v, s.Class, s.Length)
		}
		flags := ""
		add := func(ok bool, name string) {
			if ok {
				if flags != "" {
					flags += ","
				}
				flags += name
			}
		}
		add(s.MarkupMeta, "markup")
		add(s.ShellMeta, "shell")
		add(s.PathTraversal, "traversal")
		add(s.SQLMeta, "sql")
		add(s.PercentEncoded, "percent")
		if flags != want.flags {
			t.Errorf("%q: flags %q, want %q", v, flags, want.flags)
		}
	}
}
