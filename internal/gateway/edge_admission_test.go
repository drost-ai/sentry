package gateway_test

import (
	"bytes"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/drost-ai/sentry/internal/contract"
	"github.com/drost-ai/sentry/internal/fixture"
	"github.com/drost-ai/sentry/internal/gateway"
	"github.com/drost-ai/sentry/internal/probe"
	"github.com/drost-ai/sentry/internal/testenv"
)

// sendVia sends one request to addr and returns its status and headers.
func sendVia(t *testing.T, addr, method, path string, body []byte, headers map[string]string) (int, http.Header) {
	t.Helper()
	var r io.Reader
	if body != nil {
		r = bytes.NewReader(body)
	}
	req, _ := http.NewRequest(method, "http://"+addr+path, r)
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	c := &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{Proxy: nil, DisableKeepAlives: true}}
	resp, err := c.Do(req)
	if err != nil {
		t.Fatalf("%s %s via %s: %v", method, path, addr, err)
	}
	io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	return resp.StatusCode, resp.Header
}

// EC-14 EL-02: an l7_trusted listener admits only requests from a trusted
// proxy that presents the origin token. Everything else is answered by
// Sentry and never reaches the application, and its evidence is kept;
// attribution is a separate question (an admitted request without a usable
// assertion is forwarded with an unresolved identity).
func TestL7ListenerAdmitsOnlyAuthenticatedProxyRequests(t *testing.T) {
	dir := t.TempDir()
	os.MkdirAll(filepath.Join(dir, "secrets"), 0o700)
	token, tokenFile := originToken(t, dir)
	env := testenv.Start(t, testenv.Options{
		Listeners: []gateway.ListenerConfig{
			{ID: "edge-l7", Kind: contract.ListenerL7Trusted, Listen: "127.0.0.1:18110", TrustedProxies: []string{"127.0.0.1/32"}, OriginAuthTokenFile: tokenFile},
			// 127.0.0.1 is not a trusted proxy of this listener.
			{ID: "edge-l7-foreign", Kind: contract.ListenerL7Trusted, Listen: "127.0.0.1:18111", TrustedProxies: []string{"192.0.2.2/32"}, OriginAuthTokenFile: tokenFile},
		},
		Trust: &gateway.TrustConfig{RuleID: edgeRule, Revision: 1},
	})
	proxy, err := fixture.NewL7Proxy("127.0.0.1:0", "http://"+env.ListenerAddr("edge-l7"), token, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { proxy.Close() })
	l7, foreign := env.ListenerAddr("edge-l7"), env.ListenerAddr("edge-l7-foreign")
	body := bytes.Repeat([]byte("unauthenticated-body "), 200)
	for _, tc := range []struct {
		marker, mode, addr, method string
		body                       []byte
		headers                    map[string]string
		// status 200 means admitted and forwarded; 403 refused by Sentry
		status       int
		reason, auth string
		identity     string // resolution method, or the unresolved reason
	}{
		{marker: "l7-append", mode: fixture.AssertAppend, addr: proxy.Addr(), status: 200, auth: contract.OriginAuthVerified, identity: contract.MethodTrustedL7Header},
		{marker: "l7-drop", mode: fixture.AssertDrop, addr: proxy.Addr(), status: 200, auth: contract.OriginAuthVerified, identity: contract.UnresolvedAssertionMissing},
		{marker: "l7-two-lines", mode: fixture.AssertTwoLines, addr: proxy.Addr(), status: 200, auth: contract.OriginAuthVerified, identity: contract.UnresolvedAssertionViolation},
		{marker: "l7-no-token", mode: fixture.AssertNoToken, addr: proxy.Addr(), status: 403, reason: "origin_auth_missing", auth: contract.OriginAuthMissing, identity: contract.UnresolvedOriginAuth},
		{marker: "l7-bad-token", mode: fixture.AssertBadToken, addr: proxy.Addr(), status: 403, reason: "origin_auth_invalid", auth: contract.OriginAuthInvalid, identity: contract.UnresolvedOriginAuth},
		{marker: "l7-bad-token-body", mode: fixture.AssertBadToken, addr: proxy.Addr(), method: "POST", body: body, status: 403, reason: "origin_auth_invalid", auth: contract.OriginAuthInvalid, identity: contract.UnresolvedOriginAuth},
		// Around the proxy: a trusted address without the token, and an
		// untrusted peer even with the token and an assertion.
		{marker: "direct-no-token", addr: l7, headers: map[string]string{"X-Forwarded-For": "203.0.113.9"}, status: 403, reason: "origin_auth_missing", auth: contract.OriginAuthMissing, identity: contract.UnresolvedOriginAuth},
		{marker: "untrusted-peer", addr: foreign, headers: map[string]string{listenerOriginHeader: token, "X-Forwarded-For": "203.0.113.9"}, status: 403, reason: "origin_untrusted_peer", identity: contract.MethodDirect},
	} {
		if tc.mode != "" {
			proxy.SetMode(tc.mode)
		}
		method, path := tc.method, "/upload"
		if method == "" {
			method, path = "GET", "/api/items/1"
		}
		h := map[string]string{markerHeader: tc.marker}
		for k, v := range tc.headers {
			h[k] = v
		}
		status, rh := sendVia(t, tc.addr, method, path, tc.body, h)
		if status != tc.status {
			t.Fatalf("%s: status %d, want %d", tc.marker, status, tc.status)
		}
		received := len(env.Received(tc.marker))
		if (received > 0) != (tc.status == 200) {
			t.Fatalf("%s: the application received %d requests", tc.marker, received)
		}
		rec := edgeRecordByMarker(t, env, tc.marker)
		hr := rec.HTTP
		id := hr.ClientIdentity
		gotIdentity := id.Method
		if !id.Resolved() {
			gotIdentity = id.Reason
		}
		if hr.Connection.OriginAuth != tc.auth || gotIdentity != tc.identity || hr.Request.Headers[listenerOriginHeader] != nil {
			t.Fatalf("%s: origin_auth %q identity %+v", tc.marker, hr.Connection.OriginAuth, id)
		}
		if tc.status == 200 {
			if hr.Decision.Disposition != contract.DispositionForwarded {
				t.Fatalf("%s: disposition %q", tc.marker, hr.Decision.Disposition)
			}
			continue
		}
		if rh.Get("Sentry-Origin") != "sentry" || rh.Get("Sentry-Decision") != "origin_not_admitted" {
			t.Fatalf("%s: refusal not answered by Sentry: %v", tc.marker, rh)
		}
		if hr.Decision.Disposition != contract.DispositionOriginRejected || hr.Response.SentryReason != tc.reason || hr.Upstream.Attempted || hr.Request.Body.Forwarded != 0 {
			t.Fatalf("%s: disposition %q reason %q attempted %t forwarded %d", tc.marker, hr.Decision.Disposition, hr.Response.SentryReason, hr.Upstream.Attempted, hr.Request.Body.Forwarded)
		}
		if tc.body != nil && hr.Request.Body.Received != int64(len(tc.body)) {
			t.Fatalf("%s: body received %d of %d", tc.marker, hr.Request.Body.Received, len(tc.body))
		}
	}
	if n := env.Gateway.Capture.Stats.OriginRejected.Load(); n != 5 {
		t.Fatalf("%d origin rejections counted", n)
	}
	// A verification probe needs no origin admission: it is authenticated
	// by the probe key and never forwarded.
	sig := probe.Sign(mustKey(t, env), contract.NewID("pb"), "pass", "GET", "/api/items/1", testenv.Target, time.Now())
	if status, rh := sendVia(t, l7, "GET", "/api/items/1", nil, map[string]string{probe.Header: sig, markerHeader: "l7-probe"}); status != 204 || rh.Get("Sentry-Decision") != "probe_pass_not_forwarded" {
		t.Fatalf("probe through the L7 listener: %d %v", status, rh)
	}
	if len(env.Received("l7-probe")) != 0 {
		t.Fatal("a probe reached the application")
	}
}

const listenerOriginHeader = "Sentry-Origin-Auth"
