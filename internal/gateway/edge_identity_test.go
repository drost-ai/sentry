package gateway_test

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/base64"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/drost-ai/sentry/internal/contract"
	"github.com/drost-ai/sentry/internal/fixture"
	"github.com/drost-ai/sentry/internal/gateway"
	"github.com/drost-ai/sentry/internal/testenv"
)

const (
	markerHeader = "X-Fixture-Marker"
	edgeRule     = "edge-local"
)

func originToken(t *testing.T, dir string) (string, string) {
	t.Helper()
	b := make([]byte, 32)
	rand.Read(b)
	token := base64.RawURLEncoding.EncodeToString(b)
	path := filepath.Join(dir, "secrets", "origin.token")
	if err := os.WriteFile(path, []byte(token), 0o600); err != nil {
		t.Fatal(err)
	}
	return token, path
}

// edgeEnv starts a gateway with a direct, a restricted PROXY v2 and a
// trusted L7 listener (only 127.0.0.1 is an allowed sender and trusted
// proxy), plus the two edge fixtures in front of the proxy listeners.
func edgeEnv(t *testing.T) (*testenv.Env, *fixture.ProxyV2Sender, *fixture.L7Proxy, string) {
	t.Helper()
	dir := t.TempDir()
	os.MkdirAll(filepath.Join(dir, "secrets"), 0o700)
	token, tokenFile := originToken(t, dir)
	env := testenv.Start(t, testenv.Options{
		Listeners: []gateway.ListenerConfig{
			{ID: "edge", Kind: contract.ListenerDirect, Listen: "127.0.0.1:18100"},
			{ID: "edge-proxy", Kind: contract.ListenerProxyV2, Listen: "127.0.0.1:18101", AllowedSenders: []string{"127.0.0.1/32"}, ProxyHeaderTimeoutMS: 500},
			{ID: "edge-l7", Kind: contract.ListenerL7Trusted, Listen: "127.0.0.1:18102", TrustedProxies: []string{"127.0.0.1/32"}, OriginAuthTokenFile: tokenFile},
		},
		Trust: &gateway.TrustConfig{RuleID: edgeRule, Revision: 1},
	})
	sender, err := fixture.NewProxyV2Sender("127.0.0.1:0", env.ListenerAddr("edge-proxy"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { sender.Close() })
	proxy, err := fixture.NewL7Proxy("127.0.0.1:0", "http://"+env.ListenerAddr("edge-l7"), token, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { proxy.Close() })
	return env, sender, proxy, token
}

// sendFrom sends one GET from a chosen local source address.
func sendFrom(t *testing.T, source, addr, path string, headers map[string]string) int {
	t.Helper()
	tr := &http.Transport{Proxy: nil, DisableKeepAlives: true, DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return testenv.DialFrom(source, addr)
	}}
	req, _ := http.NewRequest("GET", "http://"+addr+path, nil)
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := (&http.Client{Transport: tr, Timeout: 10 * time.Second}).Do(req)
	if err != nil {
		t.Fatalf("send %s via %s from %q: %v", path, addr, source, err)
	}
	io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	return resp.StatusCode
}

// recordByMarker waits for the committed record carrying marker.
func edgeRecordByMarker(t *testing.T, env *testenv.Env, marker string) *contract.ProducerRecord {
	t.Helper()
	var found *contract.ProducerRecord
	env.WaitFor("record "+marker, 10*time.Second, func() bool {
		for _, ev := range env.Events(contract.EventObservationRecorded) {
			rec, _, err := env.Store().RawRecord(ev.Subject.ID)
			if err == nil && rec.HTTP != nil && rec.Stage() != contract.StageOpen && rec.HTTP.Request.Headers[markerHeader] != nil && rec.HTTP.Request.Headers[markerHeader][0] == marker {
				found = rec
				return true
			}
		}
		return false
	})
	return found
}

func connectionRecords(env *testenv.Env) []contract.ProducerRecord {
	var out []contract.ProducerRecord
	for _, ev := range env.Events(contract.EventObservationRecorded) {
		if rec, _, err := env.Store().RawRecord(ev.Subject.ID); err == nil && rec.Kind == contract.KindConnection {
			out = append(out, *rec)
		}
	}
	return out
}

// EC-03: real peers are kept, and qualified proxies resolve the actual
// client address, distinctly for two actual IPv4 sources, directly and
// through a restricted PROXY v2 sender and an authenticated L7 proxy.
// Forged assertions from untrusted or unauthenticated peers never resolve.
func TestClientIdentityThroughDirectAndQualifiedProxies(t *testing.T) {
	env, sender, proxy, token := edgeEnv(t)
	sources := []string{"127.0.0.1"}
	if second := testenv.SecondSourceIP(); second != "" {
		sources = append(sources, second)
	} else {
		t.Log("host has no second IPv4 source address; the two-source part runs in the Linux Compose fixture")
	}
	forged := map[string]string{"X-Forwarded-For": "203.0.113.9", "Forwarded": "for=203.0.113.9"}
	keys := map[string]map[string]bool{"direct": {}, "proxy": {}, "l7": {}}
	for i, src := range sources {
		for _, path := range []struct{ name, addr, method string }{
			{"direct", env.ListenerAddr("edge"), contract.MethodDirect},
			{"proxy", sender.Addr(), contract.MethodProxyProtocolV2},
			{"l7", proxy.Addr(), contract.MethodTrustedL7Header},
		} {
			marker := fmt.Sprintf("%s-%d", path.name, i)
			h := map[string]string{markerHeader: marker}
			for k, v := range forged {
				h[k] = v
			}
			if code := sendFrom(t, src, path.addr, "/api/items/1", h); code != 200 {
				t.Fatalf("%s from %s: %d", path.name, src, code)
			}
			rec := edgeRecordByMarker(t, env, marker)
			id, conn := rec.HTTP.ClientIdentity, rec.HTTP.Connection
			if rec.Format != contract.FormatProducerRecordV2 || id.Method != path.method || id.IP != src || !id.Resolved() || id.TrustRule != edgeRule || id.TrustRevision != 1 {
				t.Fatalf("%s from %s: identity %+v", path.name, src, id)
			}
			if path.name != "direct" && conn.PeerIP != "127.0.0.1" {
				t.Fatalf("%s: transport peer %s is not the proxy", path.name, conn.PeerIP)
			}
			if path.name == "l7" && (conn.OriginAuth != contract.OriginAuthVerified || !strings.HasSuffix(rec.HTTP.ForwardedClaims["X-Forwarded-For"][0], src)) {
				t.Fatalf("l7: origin_auth %q claims %v", conn.OriginAuth, rec.HTTP.ForwardedClaims)
			}
			if rec.HTTP.Request.Headers["Sentry-Origin-Auth"] != nil {
				t.Fatal("origin token header recorded")
			}
			// The forged assertion stays a claim. The L7 proxy (like
			// httputil.ReverseProxy) drops an inbound Forwarded header, so
			// there the forged value survives as the left element of its
			// X-Forwarded-For line.
			claim := strings.Join(rec.HTTP.ForwardedClaims["Forwarded"], "")
			if path.name == "l7" {
				claim = strings.Join(rec.HTTP.ForwardedClaims["X-Forwarded-For"], "")
			}
			if !strings.Contains(claim, "203.0.113.9") || id.IP == "203.0.113.9" {
				t.Fatalf("%s: forged claim not kept as a claim: %v", path.name, rec.HTTP.ForwardedClaims)
			}
			keys[path.name][contract.SourceKey(id, conn.ConnectionID)] = true
		}
	}
	for name, ks := range keys {
		if len(ks) != len(sources) {
			t.Errorf("%s: %d distinct source keys for %d sources: %v", name, len(ks), len(sources), ks)
		}
	}

	// A trusted proxy address without the origin token is not a trusted
	// proxy: shared addresses alone are not authentication.
	sendFrom(t, "127.0.0.1", env.ListenerAddr("edge-l7"), "/a", map[string]string{markerHeader: "l7-no-token", "X-Forwarded-For": "203.0.113.9"})
	rec := edgeRecordByMarker(t, env, "l7-no-token")
	if id := rec.HTTP.ClientIdentity; id.Resolved() || id.Reason != contract.UnresolvedOriginAuth || rec.HTTP.Connection.OriginAuth != contract.OriginAuthMissing ||
		contract.SourceKey(id, rec.HTTP.Connection.ConnectionID) != "unresolved:"+rec.HTTP.Connection.ConnectionID {
		t.Fatalf("unauthenticated trusted address: %+v", id)
	}
	// The proxy misbehaving: each case is unresolved, never the proxy IP.
	for mode, reason := range map[string]string{
		fixture.AssertDrop: contract.UnresolvedAssertionMissing, fixture.AssertTwoLines: contract.UnresolvedAssertionViolation,
		fixture.AssertNoToken: contract.UnresolvedOriginAuth, fixture.AssertBadToken: contract.UnresolvedOriginAuth,
	} {
		proxy.SetMode(mode)
		sendFrom(t, "127.0.0.1", proxy.Addr(), "/a", map[string]string{markerHeader: "l7-" + mode})
		rec := edgeRecordByMarker(t, env, "l7-"+mode)
		if id := rec.HTTP.ClientIdentity; id.Resolved() || id.Reason != reason || id.IP != "" {
			t.Errorf("proxy mode %s: %+v", mode, id)
		}
	}
	proxy.SetMode(fixture.AssertAppend)
	sender.SetMode(fixture.SenderLocal)
	sendFrom(t, "127.0.0.1", sender.Addr(), "/a", map[string]string{markerHeader: "proxy-local"})
	if id := edgeRecordByMarker(t, env, "proxy-local").HTTP.ClientIdentity; id.Resolved() || id.Reason != contract.UnresolvedProxyLocal {
		t.Errorf("LOCAL command: %+v", id)
	}

	// Refused and malformed PROXY connections become connection records,
	// visible through the platform, and never reach the upstream.
	sender.SetMode(fixture.SenderBroken)
	if c, err := testenv.DialFrom("127.0.0.1", sender.Addr()); err == nil {
		fmt.Fprintf(c, "GET /broken HTTP/1.1\r\nHost: x\r\n%s: proxy-broken\r\n\r\n", markerHeader)
		c.SetReadDeadline(time.Now().Add(3 * time.Second))
		io.ReadAll(c)
		c.Close()
	}
	want := []string{contract.ConnProxyInvalid}
	if len(sources) > 1 {
		// An address that is not an allowed sender, even sending a valid
		// PROXY header claiming any client, is refused.
		if c, err := testenv.DialFrom(sources[1], env.ListenerAddr("edge-proxy")); err == nil {
			c.Write([]byte("\r\n\r\n\x00\r\nQUIT\n!\x11\x00\x0c\xc0\x00\x02\x09\xc0\x00\x02\x14\x00\x01\x01\xbb"))
			c.SetReadDeadline(time.Now().Add(3 * time.Second))
			io.ReadAll(c)
			c.Close()
		}
		want = append(want, contract.ConnSenderNotAllowed)
	}
	env.WaitFor("connection records", 10*time.Second, func() bool {
		got := map[string]bool{}
		for _, r := range connectionRecords(env) {
			got[r.Conn.Outcome] = true
		}
		for _, w := range want {
			if !got[w] {
				return false
			}
		}
		return true
	})
	for _, r := range connectionRecords(env) {
		if r.Conn.Outcome == contract.ConnSenderNotAllowed && (r.Conn.PeerIP != sources[1] || r.Conn.ClientIdentity.Resolved()) {
			t.Errorf("refused sender record %+v", r.Conn)
		}
	}
	if got := env.Received("proxy-broken"); len(got) != 0 {
		t.Fatalf("a malformed PROXY connection reached the upstream: %v", got)
	}

	// The origin token is a credential: it is in no state file or log.
	env.StopGateway()
	for _, dir := range []string{"platform-state", "gateway-state"} {
		filepath.Walk(filepath.Join(env.Dir, dir), func(p string, info os.FileInfo, err error) error {
			if err == nil && !info.IsDir() {
				if data, _ := os.ReadFile(p); strings.Contains(string(data), token) {
					t.Errorf("origin token found in %s", p)
				}
			}
			return nil
		})
	}
	if strings.Contains(env.GatewayLogs.String(), token) || strings.Contains(env.PlatformLogs.String(), token) {
		t.Error("origin token in logs")
	}
}

// Failed TLS handshakes on a direct TLS listener are connection records,
// retrievable through the public observation projection, and no HTTP
// transaction is fabricated for them.
func TestFailedHandshakesBecomeConnectionObservations(t *testing.T) {
	dir := t.TempDir()
	pki := testenv.NewPKI(t, filepath.Join(dir, "pki"))
	env := testenv.Start(t, testenv.Options{Listeners: []gateway.ListenerConfig{
		{ID: "edge-tls", Kind: contract.ListenerDirect, Listen: "127.0.0.1:18110", TLS: &gateway.TLSConfig{CertFile: pki.ServerCert, KeyFile: pki.ServerKey}, HandshakeTimeoutMS: 500},
	}})
	c, _ := net.Dial("tcp", env.GatewayAddr)
	c.Write([]byte("GET / HTTP/1.1\r\nHost: x\r\n\r\n"))
	c.SetReadDeadline(time.Now().Add(2 * time.Second))
	io.ReadAll(c)
	c.Close()
	old := pki.ClientConfig()
	old.MinVersion, old.MaxVersion = tls.VersionTLS10, tls.VersionTLS11
	if _, err := tls.Dial("tcp", env.GatewayAddr, old); err == nil {
		t.Fatal("old TLS accepted")
	}
	// A valid TLS request still works and is an HTTP transaction.
	tr := &http.Transport{TLSClientConfig: pki.ClientConfig()}
	resp, err := (&http.Client{Transport: tr}).Get("https://" + env.GatewayAddr + "/api/items/1")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	tr.CloseIdleConnections()
	if resp.StatusCode != 200 {
		t.Fatalf("valid TLS request: %d", resp.StatusCode)
	}
	env.WaitObservations(3, 10*time.Second)
	env.WaitFor("connection observations", 10*time.Second, func() bool { return len(connectionRecords(env)) >= 2 })
	outcomes := map[string]string{}
	for _, r := range connectionRecords(env) {
		outcomes[r.Conn.Outcome] = r.Conn.TLS.Error
		obs, found, _ := env.Store().Observation(r.Identity.EvidenceID())
		if !found || obs.Kind != contract.KindConnection || obs.Connection == nil || obs.Connection.TLSOutcome != "failed" || obs.HTTP != nil || obs.Source.Key != "peer:127.0.0.1" {
			t.Errorf("projection %+v", obs)
		}
	}
	if outcomes[contract.ConnNotTLS] != "not_tls" || outcomes[contract.ConnHandshakeFailed] != "client_offered_unsupported_versions" {
		t.Fatalf("outcomes %v", outcomes)
	}
	https := 0
	for _, ev := range env.Events(contract.EventObservationRecorded) {
		if rec, _, _ := env.Store().RawRecord(ev.Subject.ID); rec.HTTP != nil {
			https++
		}
	}
	if https != 1 {
		t.Fatalf("%d HTTP transactions recorded, want 1", https)
	}
}

func TestGatewayConfigV2Listeners(t *testing.T) {
	base := func() *gateway.Config {
		return &gateway.Config{Format: gateway.ConfigFormatV2, Installation: "local-test", Target: "demo-web", Producer: "gw-1",
			Upstream: "http://127.0.0.1:18081", PlatformURL: "http://127.0.0.1:18080", StateDir: "s", SpoolKeyFile: "k", ProducerTokenFile: "t",
			CaptureFailurePolicy: contract.CaptureAvailabilityPreferred, Trust: &gateway.TrustConfig{RuleID: "edge-l7", Revision: 2},
			Listeners: []gateway.ListenerConfig{
				{ID: "edge", Kind: contract.ListenerDirect, Listen: "127.0.0.1:18443"},
				{ID: "edge-l7", Kind: contract.ListenerL7Trusted, Listen: "127.0.0.1:18444", TrustedProxies: []string{"127.0.0.1/32"}, OriginAuthTokenFile: "origin.token"},
			}}
	}
	if err := base().Validate(); err != nil {
		t.Fatalf("valid v2 config rejected: %v", err)
	}
	for name, mutate := range map[string]func(*gateway.Config){
		"v2 with listen":      func(c *gateway.Config) { c.Listen = "127.0.0.1:18445" },
		"no listeners":        func(c *gateway.Config) { c.Listeners = nil },
		"proxy without trust": func(c *gateway.Config) { c.Trust = nil },
		"duplicate id":        func(c *gateway.Config) { c.Listeners[1].ID = "edge" },
		"duplicate address":   func(c *gateway.Config) { c.Listeners[1].Listen = c.Listeners[0].Listen },
		"l7 without token":    func(c *gateway.Config) { c.Listeners[1].OriginAuthTokenFile = "" },
		"bad cidr":            func(c *gateway.Config) { c.Listeners[1].TrustedProxies = []string{"127.0.0.1"} },
		"public listener":     func(c *gateway.Config) { c.Listeners[0].Listen = "0.0.0.0:18443" },
		"v1 with listeners":   func(c *gateway.Config) { c.Format = gateway.ConfigFormat; c.Listen = "127.0.0.1:18445" },
		"top-level proxies":   func(c *gateway.Config) { c.TrustedProxies = []string{"127.0.0.1/32"} },
		"bad trust rule":      func(c *gateway.Config) { c.Trust.RuleID = "Edge" },
	} {
		c := base()
		mutate(c)
		if err := c.Validate(); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// Records an E01 gateway sealed (producer-record v1) and that were still in
// its spool at the upgrade deliver through the E02 producer and keep their
// v1 format and meaning.
func TestE01SpoolRecordsDeliverAfterUpgrade(t *testing.T) {
	env := testenv.Start(t, testenv.Options{})
	env.StopGateway()
	data, err := os.ReadFile(filepath.Join("..", "contract", "testdata", "e01", "producer-record.v1.http.json"))
	if err != nil {
		t.Fatal(err)
	}
	var rec contract.ProducerRecord
	if err := contract.DecodeBytes(data, &rec); err != nil {
		t.Fatal(err)
	}
	// The E01 record without its bodies (the blobs belong to the original
	// spool): an E01-shaped v1 record as an E01 gateway sealed it.
	rec.Blobs = []contract.BlobRef{}
	for _, b := range []*contract.BodyAccounting{&rec.HTTP.Request.Body, &rec.HTTP.Response.Body} {
		b.Retained, b.SHA256, b.Part = 0, "", ""
	}
	rec.Completeness = contract.Completeness{Status: contract.CompletenessIncomplete, Reasons: []string{"fixture_without_bodies"}}
	env.StartGateway()
	seq, err := env.Gateway.Spool.Seal(env.Gateway.Spool.NewCapture(), rec)
	if err != nil {
		t.Fatal(err)
	}
	var got *contract.ProducerRecord
	env.WaitFor("v1 record delivered", 10*time.Second, func() bool {
		for _, ev := range env.Events(contract.EventObservationRecorded) {
			r, _, err := env.Store().RawRecord(ev.Subject.ID)
			if err == nil && r.Identity.Sequence == seq && r.Identity.Epoch == env.Gateway.Spool.Epoch() {
				got = r
				return true
			}
		}
		return false
	})
	if got.Format != contract.FormatProducerRecord || got.HTTP.ClientIdentity.Method != contract.MethodDirect || got.HTTP.ClientIdentity.Resolution != "" {
		t.Fatalf("delivered %s identity %+v", got.Format, got.HTTP.ClientIdentity)
	}
	obs, _, _ := env.Store().Observation(got.Identity.EvidenceID())
	if obs.Source.Key != "peer:"+got.HTTP.Connection.PeerIP || obs.Source.Resolution != contract.MethodDirect || obs.Source.ClientIP != got.HTTP.Connection.PeerIP {
		t.Fatalf("v1 projection %+v", obs.Source)
	}
}
