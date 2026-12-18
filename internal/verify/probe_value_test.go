package verify

import (
	"net/http"
	"net/url"
	"regexp"
	"testing"

	"github.com/drost-ai/sentry/internal/contract"
	"github.com/drost-ai/sentry/internal/policy"
)

// A probe for a header condition carries a value made from the condition's
// pattern. A class written as what it leaves out begins at NUL, and that was
// the character the generator took: no client sends it in a header, the probe
// failed before it left, and a policy that was enforced on the wire was
// recorded as one whose verification failed.
func TestAProbeValueIsOneAClientCanSend(t *testing.T) {
	for _, pattern := range []string{
		`(^|,)[[:space:]]*["']?[^/[:space:];,"']+/[^[:space:];,"']*svg`,
		`^[^/]+/x$`,
		`[^a-zA-Z0-9]`,
		`[\x00-\x1f]x`,
		`a[^b]c`,
		`(?i)[^[:cntrl:]]+`,
	} {
		got, err := value(nil, "t", contract.FieldCondition{Name: "content-type", Op: "regex", Value: pattern})
		if err != nil {
			t.Errorf("%s: %v", pattern, err)
			continue
		}
		if !regexp.MustCompile(pattern).MatchString(got) {
			t.Errorf("%s: the probe value %q does not match", pattern, got)
		}
		// Where the pattern leaves the choice, the value is one a header can carry. Where it asks for a control
		// character outright, none can, and the header's probe is said to be impossible: not sent and failed.
		if sendable := sendableHeaderValue(got); sendable == (pattern == `[\x00-\x1f]x`) {
			t.Errorf("%s: the probe value %q, sendable in a header: %v", pattern, got, sendable)
		}
	}
	if probeRune([]rune{0, '.', '0', 0x10ffff}) != 'a' || probeRune([]rune{0, 0x1f, '!', '!'}) != '!' || probeRune([]rune{0, 0x20}) != ' ' || probeRune([]rune{0, 8}) != 0 {
		t.Error("a letter or digit first, then other printable ASCII, then a space, then whatever the class begins with")
	}
	if !sendableHeaderValue("a\tb c") || sendableHeaderValue("a\x00b") || sendableHeaderValue("a\x7fb") || sendableHeaderValue("a\nb") {
		t.Error("a header value holds no control character but a tab")
	}
}

// A canonical path may hold spaces, non-ASCII UTF-8, or decoded reserved bytes.
// Its probe URI must be the exact percent-encoded request-target that net/http
// sends on the wire, so the probe signature matches r.RequestURI at the gateway
// and canonicalises back to the selector's path.
func TestAProbePathIsEncodedAsSentOnTheWire(t *testing.T) {
	for _, path := range []string{
		"/media/users/u1/photos/p1/x.svg ",
		"/files/My Photo (1) \xce\xb1.pdf",
		"/items/a?b#c;d/100%off",
	} {
		p := probeRequest{method: "GET", path: path, query: url.Values{"k": {"v 1"}}, headers: http.Header{}}
		uri := p.uri()
		req, err := http.NewRequest("GET", "http://gateway.local"+uri, nil)
		if err != nil {
			t.Fatalf("%q -> uri %q: NewRequest failed: %v", path, uri, err)
		}
		if got := req.URL.RequestURI(); got != uri {
			t.Fatalf("%q: signed uri %q differs from wire RequestURI %q", path, uri, got)
		}
		match := &contract.CompiledMatch{Path: &contract.PathMatch{Op: "exact", Value: path}}
		if out := predicateOutcome(contract.TargetConfig{}, match, p); out != policy.Match {
			t.Fatalf("%q: wire uri %q evaluated to %v, want Match", path, uri, out)
		}
	}
}
