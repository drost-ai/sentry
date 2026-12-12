package verify

import (
	"testing"
)

// A probe asks about one policy. The gateway answers with the first policy
// that denies a request, and names every policy that does: each case here is
// one answer, judged for a probe about po_b at revision 3.
func TestAProbeIsJudgedByThePolicyItAsksAbout(t *testing.T) {
	const self, other = "deny; policy=po_b; revision=3", "deny; policy=po_a; revision=2"
	deny := probeRequest{kind: "match", expected: "deny", expect: "policy=po_b; revision=3", policy: "po_b", revision: 3}
	pass := probeRequest{kind: "control", expected: "pass", policy: "po_b", revision: 3}
	for _, c := range []struct {
		name     string
		probe    probeRequest
		status   int
		origin   string
		decision string
		deniedBy []string
		want     bool
	}{
		// Expected to be denied.
		{"its own policy answers", deny, 403, "sentry", self, []string{"po_b@3"}, true},
		{"its own policy answers, from a gateway that names no others", deny, 403, "sentry", self, nil, true},
		{"another policy answers first, and its own denies too", deny, 403, "sentry", other, []string{"po_a@2, po_b@3"}, true},
		{"the same, in two header lines", deny, 403, "sentry", other, []string{"po_a@2", "po_b@3"}, true},
		{"another policy answers, and its own does not deny", deny, 403, "sentry", other, []string{"po_a@2"}, false},
		{"another policy answers, and its own denies at an older revision", deny, 403, "sentry", other, []string{"po_a@2, po_b@2"}, false},
		{"another policy answers, from a gateway that names no others", deny, 403, "sentry", other, nil, false},
		{"it is not denied", deny, 204, "sentry", "probe_pass_not_forwarded", nil, false},
		{"the application answers", deny, 403, "", "", []string{"po_b@3"}, false},
		{"the gateway refuses the probe", deny, 403, "sentry", "probe_rejected", []string{"po_b@3"}, false},
		{"a server error", deny, 503, "sentry", self, []string{"po_b@3"}, false},
		// Expected to pass.
		{"nothing denies it", pass, 204, "sentry", "probe_pass_not_forwarded", nil, true},
		{"another policy denies it, and its own does not", pass, 403, "sentry", other, []string{"po_a@2"}, true},
		{"another policy answers first, and its own denies too", pass, 403, "sentry", other, []string{"po_a@2, po_b@3"}, false},
		{"its own policy denies it at another revision", pass, 403, "sentry", other, []string{"po_a@2, po_b@4"}, false},
		{"its own policy answers", pass, 403, "sentry", self, []string{"po_b@3"}, false},
		{"another policy denies it, from a gateway that names no others", pass, 403, "sentry", other, nil, false},
		{"another policy denies it, and the header is empty", pass, 403, "sentry", other, []string{""}, false},
		{"the application answers", pass, 403, "", "", []string{"po_a@2"}, false},
		{"the gateway refuses the probe", pass, 403, "sentry", "probe_rejected", []string{"po_a@2"}, false},
		{"forwarded", pass, 200, "", "", nil, false},
	} {
		if got := c.probe.answered(c.status, c.origin, c.decision, c.deniedBy); got != c.want {
			t.Errorf("%s probe, %s: passed %v, want %v", c.probe.expected, c.name, got, c.want)
		}
	}
	// A probe that asks about no policy in particular is judged by the answer alone.
	if (probeRequest{expected: "pass"}).answered(403, "sentry", other, []string{"po_a@2"}) {
		t.Error("a pass probe about no policy passed on a denial")
	}
}
