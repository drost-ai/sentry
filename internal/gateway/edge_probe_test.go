package gateway_test

import (
	"bytes"
	"fmt"
	"io"
	"net/http"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/drost-ai/sentry/internal/contract"
	"github.com/drost-ai/sentry/internal/probe"
	"github.com/drost-ai/sentry/internal/seal"
	"github.com/drost-ai/sentry/internal/testenv"
)

// probeCase is one request carrying (or not) the reserved probe header.
type probeCase struct {
	name    string
	method  string
	path    string
	body    []byte
	headers func(marker string) http.Header
	status  int
	// disposition and reason are the recorded outcome; forwarded means the
	// application must have received the request.
	disposition, reason string
	forwarded           bool
}

// EC-14 EL-01: the probe header is reserved. A request carrying it is
// either an authenticated probe or rejected by Sentry, over HTTP/1.1 and
// HTTP/2, with or without a body or an assumed source, and its evidence is
// kept; it never reaches the application. Ordinary requests are unchanged.
func TestProbeHeaderIsReservedAndFailedProbesNeverReachTheApplication(t *testing.T) {
	e := newTLSEdge(t)
	env := e.env
	key := mustKey(t, env)
	rotated := filepath.Join(t.TempDir(), "rotated.key")
	if _, err := seal.GenerateKeyFile(rotated, "rotated.key"); err != nil {
		t.Fatal(err)
	}
	other, err := seal.LoadKeyFile(rotated)
	if err != nil {
		t.Fatal(err)
	}
	signed := func(k *seal.Key, target, uri string, at time.Time) string {
		return probe.Sign(k, contract.NewID("pb"), "pass", "GET", uri, target, at)
	}
	one := func(v string) func(string) http.Header {
		return func(string) http.Header { return http.Header{probe.Header: {v}} }
	}
	// fresh signs at send time, so each protocol's request has its own probe.
	fresh := func(k *seal.Key, target, uri string, skew time.Duration) func(string) http.Header {
		return func(string) http.Header {
			return http.Header{probe.Header: {signed(k, target, uri, time.Now().Add(skew))}}
		}
	}
	const uri = "/api/items/1"
	now := time.Now()
	replayed := signed(key, testenv.Target, uri, now)
	cases := []probeCase{
		{name: "ordinary", headers: func(string) http.Header { return http.Header{} }, status: 200, disposition: contract.DispositionForwarded, forwarded: true},
		{name: "valid-no-policy", headers: fresh(key, testenv.Target, uri, 0), status: 204, disposition: contract.DispositionProbe},
		{name: "replay-first", headers: one(replayed), status: 204, disposition: contract.DispositionProbe},
		{name: "replay-second", headers: one(replayed), status: 403, disposition: contract.DispositionProbeRejected, reason: "probe_rejected_replayed"},
		{name: "expired", headers: fresh(key, testenv.Target, uri, -2*probe.MaxAge), status: 403, disposition: contract.DispositionProbeRejected, reason: "probe_rejected_expired"},
		{name: "future", headers: fresh(key, testenv.Target, uri, 2*probe.MaxAge), status: 403, disposition: contract.DispositionProbeRejected, reason: "probe_rejected_expired"},
		{name: "rotated-key", headers: fresh(other, testenv.Target, uri, 0), status: 403, disposition: contract.DispositionProbeRejected, reason: "probe_rejected_authentication_failed"},
		{name: "other-target", headers: fresh(key, "other-web", uri, 0), status: 403, disposition: contract.DispositionProbeRejected, reason: "probe_rejected_authentication_failed"},
		{name: "other-uri", headers: fresh(key, testenv.Target, "/api/items/2", 0), status: 403, disposition: contract.DispositionProbeRejected, reason: "probe_rejected_authentication_failed"},
		{name: "malformed", headers: one("v1.not-a-probe"), status: 403, disposition: contract.DispositionProbeRejected, reason: "probe_rejected_malformed"},
		{name: "empty", headers: one(""), status: 403, disposition: contract.DispositionProbeRejected, reason: "probe_rejected_malformed"},
		{name: "two-values", headers: func(string) http.Header {
			return http.Header{probe.Header: {signed(key, testenv.Target, uri, now), signed(key, testenv.Target, uri, now)}}
		}, status: 403, disposition: contract.DispositionProbeRejected, reason: "probe_rejected_malformed"},
		{name: "lowercase-name", headers: func(string) http.Header {
			return http.Header{"sentry-probe": {signed(other, testenv.Target, uri, now)}}
		}, status: 403, disposition: contract.DispositionProbeRejected, reason: "probe_rejected_authentication_failed"},
		{name: "source-forged", headers: one(probe.SignWithSource(other, contract.NewID("pb"), "deny", "GET", uri, testenv.Target, "203.0.113.9", now)),
			status: 403, disposition: contract.DispositionProbeRejected, reason: "probe_rejected_authentication_failed"},
		{name: "body-expired", method: "POST", path: "/upload", body: bytes.Repeat([]byte("probe-body "), 400), headers: func(string) http.Header {
			return http.Header{probe.Header: {probe.Sign(key, contract.NewID("pb"), "pass", "POST", "/upload", testenv.Target, now.Add(-10*time.Minute))}, "Content-Type": {"text/plain"}}
		}, status: 403, disposition: contract.DispositionProbeRejected, reason: "probe_rejected_expired"},
	}
	rejected := int64(0)
	for _, h2 := range []bool{false, true} {
		proto := map[bool]string{false: "HTTP/1.1", true: "HTTP/2.0"}[h2]
		c, _ := e.client(h2)
		var markers []string
		for _, pc := range cases {
			if pc.method == "" {
				pc.method, pc.path = "GET", uri
			}
			marker := fmt.Sprintf("probe-%s-%t", pc.name, h2)
			if pc.name == "replay-first" || pc.name == "replay-second" {
				if h2 {
					continue // the probe was already used over HTTP/1.1
				}
			}
			markers = append(markers, marker)
			if pc.disposition == contract.DispositionProbeRejected {
				rejected++
			}
			var body io.Reader
			if pc.body != nil {
				body = bytes.NewReader(pc.body)
			}
			req, _ := http.NewRequest(pc.method, e.url(pc.path), body)
			for k, v := range pc.headers(marker) {
				req.Header[k] = v
			}
			req.Header.Set("X-Fixture-Marker", marker)
			resp, err := c.Do(req)
			if err != nil {
				t.Fatalf("%s: %v", marker, err)
			}
			io.Copy(io.Discard, resp.Body)
			resp.Body.Close()
			if resp.StatusCode != pc.status || resp.Proto != proto {
				t.Fatalf("%s: status %d %s, want %d %s", marker, resp.StatusCode, resp.Proto, pc.status, proto)
			}
			if pc.disposition == contract.DispositionProbeRejected && (resp.Header.Get("Sentry-Origin") != "sentry" || resp.Header.Get("Sentry-Decision") != "probe_rejected") {
				t.Fatalf("%s: rejection not answered by Sentry: %v", marker, resp.Header)
			}
		}
		recs := recordsByMarkers(t, env, markers, 30*time.Second)
		for _, pc := range cases {
			marker := fmt.Sprintf("probe-%s-%t", pc.name, h2)
			rec, ok := recs[marker]
			if !ok {
				continue
			}
			got := len(env.Received(marker))
			if (got > 0) != pc.forwarded {
				t.Fatalf("%s: the application received %d requests (forwarded %t expected)", marker, got, pc.forwarded)
			}
			h := rec.HTTP
			if h.Decision.Disposition != pc.disposition || h.Request.Proto != proto || h.Upstream.Attempted != pc.forwarded {
				t.Fatalf("%s: disposition %q proto %s attempted %t", marker, h.Decision.Disposition, h.Request.Proto, h.Upstream.Attempted)
			}
			if pc.reason != "" && (h.Response.SentryReason != pc.reason || h.Response.Origin != contract.OriginSentry || h.Probe != nil) {
				t.Fatalf("%s: reason %q origin %q probe %+v", marker, h.Response.SentryReason, h.Response.Origin, h.Probe)
			}
			if pc.body != nil {
				// Sentry answers a refused request at once and then drains
				// its body within bounds. A client that has the answer may
				// stop sending (Go's HTTP/2 client resets the stream), so the
				// body arrives whole or cut short, depending on timing. Either
				// way none of it is forwarded, and the record says which.
				b := h.Request.Body
				whole := b.Received == int64(len(pc.body)) && b.Complete && b.Termination == contract.TermEarlyBlockDrain
				cut := b.Received < int64(len(pc.body)) && !b.Complete && b.Termination != contract.TermEOF && b.Termination != contract.TermEarlyBlockDrain
				if cut {
					t.Logf("%s: refused body cut short: received %d of %d, termination %q", marker, b.Received, len(pc.body), b.Termination)
				}
				if b.Forwarded != 0 || !whole && !cut {
					t.Fatalf("%s: body received %d forwarded %d complete %v termination %q", marker, b.Received, b.Forwarded, b.Complete, b.Termination)
				}
			}
		}
	}
	if n := env.Gateway.Capture.Stats.ProbesRejected.Load(); n != rejected {
		t.Fatalf("%d rejected probes counted", n)
	}
}

// EL-01: a request with the probe header is rejected before upstream even
// when capture is unavailable and the policy forwards uncaptured traffic.
func TestFailedProbeIsRejectedWhenCaptureIsUnavailable(t *testing.T) {
	var fail atomic.Bool
	env := testenv.Start(t, testenv.Options{FailWrites: &fail})
	fail.Store(true)
	for i, h := range []string{"v1.garbage", probe.Sign(mustKey(t, env), contract.NewID("pb"), "pass", "GET", "/api/items/1", testenv.Target, time.Now().Add(-time.Hour))} {
		req, _ := http.NewRequest("GET", env.GatewayURL()+"/api/items/1", nil)
		req.Header.Set(probe.Header, h)
		req.Header.Set("X-Fixture-Marker", "uncaptured-probe")
		resp, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != 403 || resp.Header.Get("Sentry-Decision") != "probe_rejected" {
			t.Fatalf("request %d: status %d %q", i, resp.StatusCode, resp.Header.Get("Sentry-Decision"))
		}
	}
	if got := env.Received("uncaptured-probe"); len(got) != 0 {
		t.Fatalf("the application received %d failed probes", len(got))
	}
	env.WaitFor("gap record", 10*time.Second, func() bool { return len(gapEvents(env)) > 0 })
	obs, _, _ := env.Store().Observation(gapEvents(env)[0].Subject.ID)
	if obs.Gap.RejectedRequests != 2 || obs.Gap.ForwardedRequests != 0 {
		t.Fatalf("gap %+v", obs.Gap)
	}
}

func mustKey(t *testing.T, env *testenv.Env) *seal.Key {
	t.Helper()
	k, err := seal.LoadKeyFile(filepath.Join(env.Dir, "secrets", "probe.key"))
	if err != nil {
		t.Fatal(err)
	}
	return k
}
