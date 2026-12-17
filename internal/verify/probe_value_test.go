package verify

import (
	"regexp"
	"testing"

	"github.com/drost-ai/sentry/internal/contract"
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
