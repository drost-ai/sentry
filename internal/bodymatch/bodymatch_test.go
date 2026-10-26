package bodymatch

import (
	"bytes"
	"encoding/base64"
	"strings"
	"testing"
	"time"

	"github.com/drost-ai/sentry/internal/contract"
)

func clause(max int64, pattern string, literals ...string) *contract.CompiledBody {
	b := &contract.CompiledBody{Representation: contract.RepresentationPayloadBytes, Matcher: contract.BodyMatcherVersion, Mode: contract.InspectModePreForward,
		Pattern: pattern, MaxInspectBytes: max, OnIndeterminate: contract.BodyIndeterminateDeny}
	for _, l := range literals {
		fold := strings.HasPrefix(l, "i:")
		l = strings.TrimPrefix(l, "i:")
		b.Literals = append(b.Literals, contract.CompiledLiteral{Base64: base64.StdEncoding.EncodeToString([]byte(l)), CaseInsensitive: fold})
	}
	return b
}

func mustNew(t *testing.T, b *contract.CompiledBody) *Matcher {
	t.Helper()
	m, err := New(b)
	if err != nil {
		t.Fatal(err)
	}
	return m
}

func TestOutcomes(t *testing.T) {
	type tc struct {
		name    string
		m       *contract.CompiledBody
		body    Body
		outcome string
		reason  string
	}
	end := func(s string) Body { return Body{Prefix: []byte(s), Complete: true, Stop: contract.InspectStopEnd} }
	cut := func(s, stop string) Body { return Body{Prefix: []byte(s), Stop: stop} }
	for _, c := range []tc{
		{"literal found", clause(64, "", "DROP TABLE"), end("x=1; DROP TABLE users"), contract.InspectMatch, ""},
		{"literal absent", clause(64, "", "DROP TABLE"), end("x=1"), contract.InspectNoMatch, ""},
		{"literal is case sensitive", clause(64, "", "DROP TABLE"), end("drop table"), contract.InspectNoMatch, ""},
		{"ascii fold literal", clause(64, "", "i:DROP table"), end("Drop TABLE users"), contract.InspectMatch, ""},
		{"fold is ascii only", clause(64, "", "i:straße"), end("STRASSE"), contract.InspectNoMatch, ""},
		{"binary literal", clause(64, "", "\x00\xff\x10\x80"), end("ab\x00\xff\x10\x80cd"), contract.InspectMatch, ""},
		{"any literal", clause(64, "", "aaaa", "bbbb"), end("xxbbbbxx"), contract.InspectMatch, ""},
		{"pattern", clause(64, `union\s+select`), end("1 UNION  SELECT"), contract.InspectNoMatch, ""},
		{"pattern match", clause(64, `(?i)union\s+select`), end("1 UNION  SELECT"), contract.InspectMatch, ""},
		{"pattern over invalid utf8", clause(64, `union`), end("union\xff"), contract.InspectIndeterminate, contract.InspectInvalidUTF8},
		{"literal wins over invalid utf8", clause(64, `nope`, "\xffab\xfe"), end("\xffab\xfe"), contract.InspectMatch, ""},
		{"rune cut at the limit is not invalid", clause(6, `zz`), Body{Prefix: []byte("abcde\xc3\xa9"), Stop: contract.InspectStopLimit}, contract.InspectIndeterminate, contract.InspectOverBudget},
		{"rune cut at end of complete body is invalid", clause(64, `zz`), end("abcde\xc3"), contract.InspectIndeterminate, contract.InspectInvalidUTF8},
		{"over budget no match", clause(8, "", "evil"), end("0123456789evil"), contract.InspectIndeterminate, contract.InspectOverBudget},
		{"match inside budget of a longer body", clause(8, "", "evil"), end("012evil789xxxx"), contract.InspectMatch, ""},
		{"literal split by the limit", clause(10, "", "evil"), end("01234567evil"), contract.InspectIndeterminate, contract.InspectOverBudget},
		{"client aborted", clause(64, "", "evil"), cut("partial", contract.InspectStopAborted), contract.InspectIndeterminate, contract.InspectBodyIncomplete},
		{"client idled", clause(64, "", "evil"), cut("partial", contract.InspectStopDeadline), contract.InspectIndeterminate, contract.InspectBodyIncomplete},
		{"aborted after a match", clause(64, "", "evil"), cut("..evil", contract.InspectStopAborted), contract.InspectMatch, ""},
		{"memory budget", clause(64, "", "evil"), cut("", contract.InspectStopResources), contract.InspectIndeterminate, contract.InspectResourcesExhausted},
		{"not read", clause(64, "", "evil"), cut("", contract.InspectStopNotRead), contract.InspectIndeterminate, contract.InspectNotInspected},
		{"end anchor at incomplete end", clause(8, `evil$`), end("1234evil5678"), contract.InspectIndeterminate, contract.InspectOverBudget},
		{"end anchor at complete end", clause(64, `evil$`), end("1234evil"), contract.InspectMatch, ""},
		{"word boundary at incomplete end", clause(8, `\bevil\b`), end("1234 evilness"), contract.InspectIndeterminate, contract.InspectOverBudget},
		{"word boundary inside", clause(10, `\bevil\b`), end("12 evil xxxxxxx"), contract.InspectMatch, ""},
		{"unanchored match at incomplete end", clause(8, `evil`), end("1234evil5678"), contract.InspectMatch, ""},
		{"empty body", clause(64, "", "evil"), end(""), contract.InspectNoMatch, ""},
	} {
		res := mustNew(t, c.m).Match(&c.body)
		if res.Outcome != c.outcome || res.Reason != c.reason {
			t.Errorf("%s: got %s/%s, want %s/%s", c.name, res.Outcome, res.Reason, c.outcome, c.reason)
		}
	}
}

func TestContentEncoding(t *testing.T) {
	m := mustNew(t, clause(64, "", "evil"))
	for enc, inspectable := range map[string]bool{"": true, "identity": true, "Identity, identity": true, "gzip": false, "identity, br": false, "x-custom": false} {
		b := Body{Prefix: []byte("evil"), Complete: true}
		if enc != "" {
			b.ContentEncoding = []string{enc}
		}
		res := m.Match(&b)
		if inspectable != (res.Outcome == contract.InspectMatch) || !inspectable && res.Reason != contract.InspectEncodingUnsupported {
			t.Errorf("Content-Encoding %q: %+v", enc, res)
		}
	}
	b := Body{Prefix: []byte("evil"), Complete: true, ContentEncoding: []string{"identity", "gzip"}}
	if res := m.Match(&b); res.Reason != contract.InspectEncodingUnsupported {
		t.Errorf("second header line ignored: %+v", res)
	}
}

// A literal arriving in pieces matches once the pieces are contiguous in the
// inspected prefix, wherever the reads split it.
func TestSplitLiteral(t *testing.T) {
	m := mustNew(t, clause(1<<10, `id=\d+;\s*rm`, "i:<script>"))
	body := []byte("a=1&b=<SCRIPT>alert(1)</script>&id=42; rm -rf")
	for split := 1; split < len(body); split++ {
		var buf bytes.Buffer
		buf.Write(body[:split])
		buf.Write(body[split:])
		if res := m.Match(&Body{Prefix: buf.Bytes(), Complete: true}); res.Outcome != contract.InspectMatch {
			t.Fatalf("split at %d: %+v", split, res)
		}
	}
}

func TestRejectsBeforeInstall(t *testing.T) {
	for name, b := range map[string]*contract.CompiledBody{
		"no matcher version": func() *contract.CompiledBody { c := clause(64, "", "evil"); c.Matcher = ""; return c }(),
		"other version": func() *contract.CompiledBody {
			c := clause(64, "", "evil")
			c.Matcher = "drost.sentry.body-matcher.v9"
			return c
		}(),
		"backreference":       clause(64, `(a)\1`),
		"lookbehind":          clause(64, `(?<=a)b`),
		"cost":                clause(1<<20, `[a-z]{1,100}x`),
		"short literal":       clause(64, "", "abc"),
		"streaming mode":      func() *contract.CompiledBody { c := clause(64, "", "evil"); c.Mode = "streaming"; return c }(),
		"other encoding":      func() *contract.CompiledBody { c := clause(64, "", "evil"); c.Representation = "json.v1"; return c }(),
		"no literal or regex": clause(64, ""),
	} {
		if _, err := New(b); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
}

// The worst case allowed by the cost bound stays bounded: the most expensive
// accepted pattern at the 1 MiB ceiling and at the 64 KiB default.
func TestBoundedCost(t *testing.T) {
	if testing.Short() || raceEnabled {
		t.Skip("timing")
	}
	for _, c := range []struct {
		max     int64
		pattern string
	}{
		{contract.CeilingMaxInspectBytes, `(?s)(a*a*){2}x`},
		{contract.DefaultMaxInspectBytes, `(a|aa){0,35}b`},
		{contract.DefaultMaxInspectBytes, `(?s)(.*a){50}x`},
	} {
		b := clause(c.max, c.pattern)
		m := mustNew(t, b)
		body := Body{Prefix: bytes.Repeat([]byte("a"), int(c.max)), Complete: true}
		start := time.Now()
		res := m.Match(&body)
		took := time.Since(start)
		t.Logf("pattern %q over %d bytes: %s in %v", c.pattern, c.max, res.Outcome, took)
		if took > time.Second {
			t.Fatalf("matching took %v", took)
		}
	}
}

// FuzzMatch compiles arbitrary clauses and evaluates them over arbitrary
// bodies: anything New accepts evaluates without panicking to a declared
// outcome, a found literal is always a match, and a complete body is never
// over budget.
func FuzzMatch(f *testing.F) {
	f.Add("union\\s+select", "evil", false, int64(64), []byte("1 union select evil"), true, uint8(0))
	f.Add("\\bx$", "\xff\xfe\x00\x01", true, int64(8), []byte("ab\xff\xfe\x00\x01\xc3"), false, uint8(1))
	f.Add("(?i)é+", "ÉÉÉÉ", true, int64(3), []byte("éééé"), false, uint8(2))
	stops := []string{contract.InspectStopLimit, contract.InspectStopDeadline, contract.InspectStopAborted, contract.InspectStopResources, contract.InspectStopNotRead}
	f.Fuzz(func(t *testing.T, pattern, literal string, fold bool, max int64, body []byte, complete bool, stop uint8) {
		c := clause(max, pattern)
		if literal != "" {
			c.Literals = []contract.CompiledLiteral{{Base64: base64.StdEncoding.EncodeToString([]byte(literal)), CaseInsensitive: fold}}
		}
		c.PatternCaseInsensitive = fold
		m, err := New(c)
		if err != nil {
			return
		}
		b := Body{Prefix: body, Complete: complete, Stop: contract.InspectStopEnd}
		if !complete {
			b.Stop = stops[int(stop)%len(stops)]
		}
		res := m.Match(&b)
		switch res.Outcome {
		case contract.InspectMatch, contract.InspectNoMatch:
			if res.Reason != "" {
				t.Fatalf("reason %q on %s", res.Reason, res.Outcome)
			}
		case contract.InspectIndeterminate:
			if res.Reason == "" {
				t.Fatal("indeterminate without a reason")
			}
		default:
			t.Fatalf("outcome %q", res.Outcome)
		}
		w := body
		if int64(len(w)) > max {
			w = w[:max]
		}
		if literal != "" && !fold && bytes.Contains(w, []byte(literal)) && res.Outcome != contract.InspectMatch {
			t.Fatalf("literal present but %+v", res)
		}
		if complete && int64(len(body)) <= max && res.Reason == contract.InspectOverBudget {
			t.Fatal("complete body within the bound reported over budget")
		}
		if res.Outcome == contract.InspectNoMatch && (!complete || int64(len(body)) > max) {
			t.Fatal("no_match on an incomplete body")
		}
	})
}

// FuzzCheckPattern: the pattern check never panics, and whatever it accepts
// compiles within the instruction and cost bounds.
func FuzzCheckPattern(f *testing.F) {
	for _, p := range []string{`a{100}`, `((a{100}){100}){100}`, `(a)\1`, `[[:alpha:]]+`, `(?i)\p{Greek}+`, `x*?y+?`, `(?U)a+`} {
		f.Add(p, false, int64(1024))
	}
	f.Fuzz(func(t *testing.T, pattern string, fold bool, max int64) {
		if pattern == "" || max < 1 || max > contract.CeilingMaxInspectBytes {
			return
		}
		if contract.CheckBodyPattern(pattern, fold, max) != nil {
			return
		}
		c := clause(max, pattern)
		c.PatternCaseInsensitive = fold
		if _, err := New(c); err != nil {
			t.Fatalf("accepted pattern %q does not build: %v", pattern, err)
		}
	})
}

// BenchmarkLiterals: eight literals, four of them case-insensitive, over a
// 1 MiB body that contains none of them.
func BenchmarkLiterals(b *testing.B) {
	m, err := New(clause(contract.CeilingMaxInspectBytes, "", "evil-0001", "evil-0002", "evil-0003", "evil-0004", "i:EVIL-0005", "i:EVIL-0006", "i:EVIL-0007", "i:EVIL-0008"))
	if err != nil {
		b.Fatal(err)
	}
	prefix := bytes.Repeat([]byte("name=benign&note=hello+world&"), contract.CeilingMaxInspectBytes/29)
	b.SetBytes(int64(len(prefix)))
	for b.Loop() {
		body := Body{Prefix: prefix, Complete: true}
		if m.Match(&body).Outcome != contract.InspectNoMatch {
			b.Fatal("matched")
		}
	}
}
