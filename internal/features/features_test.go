package features

import (
	"strings"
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

// FuzzBodyProjection: fragment extents stay inside the prefix, cover the
// detector's match, and respect the literal bounds; form splitting never
// exceeds its field bound and every field is a verbatim piece of the data.
func FuzzBodyProjection(f *testing.F) {
	f.Add([]byte("a=1&cmd=ls;cat /etc/passwd&x=..%2F..%2Fy"), true)
	f.Add([]byte("q=1' OR 1=1 --&p=<script>"), false)
	f.Add([]byte("\xff;\x00&&=%zz&=&"), true)
	f.Fuzz(func(t *testing.T, data []byte, whole bool) {
		for _, tr := range fragmentTraits {
			for _, loc := range tr.re.FindAllIndex(data, 8) {
				start, end := extendFragment(data, loc[0], loc[1])
				if start < 0 || end > len(data) || start > loc[0] || end-start > maxFragmentBytes {
					t.Fatalf("%s fragment [%d,%d) for match %v in %d bytes", tr.trait, start, end, loc, len(data))
				}
				if loc[1]-loc[0] <= maxFragmentBytes && end < loc[1] {
					t.Fatalf("fragment [%d,%d) drops part of match %v", start, end, loc)
				}
			}
		}
		pairs, _ := splitForm(string(data), whole)
		if len(pairs) > maxFields {
			t.Fatalf("%d form fields", len(pairs))
		}
		for _, p := range pairs {
			if p.raw == "" || !strings.Contains(string(data), p.raw) || strings.Contains(p.raw, "&") {
				t.Fatalf("form field %q not verbatim", p.raw)
			}
		}
	})
}
