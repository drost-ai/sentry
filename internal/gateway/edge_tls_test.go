package gateway_test

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	mrand "math/rand"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/drost-ai/sentry/internal/contract"
	"github.com/drost-ai/sentry/internal/fixture"
	"github.com/drost-ai/sentry/internal/gateway"
	"github.com/drost-ai/sentry/internal/testenv"
)

// tlsEdge is a direct TLS edge (HTTP/2 + HTTP/1.1 through ALPN) and, where a
// test needs one, a plaintext listener.
type tlsEdge struct {
	env *testenv.Env
	pki *testenv.PKI
}

func newTLSEdge(t *testing.T, extra ...gateway.ListenerConfig) *tlsEdge {
	t.Helper()
	dir := t.TempDir()
	pki := testenv.NewPKI(t, filepath.Join(dir, "pki"))
	listeners := append([]gateway.ListenerConfig{{ID: "edge-tls", Kind: contract.ListenerDirect, Listen: "127.0.0.1:18200",
		TLS: &gateway.TLSConfig{CertFile: pki.ServerCert, KeyFile: pki.ServerKey, ReloadCheckMS: 50}}}, extra...)
	env := testenv.Start(t, testenv.Options{Listeners: listeners, ProbeCAFile: pki.CAFile})
	return &tlsEdge{env: env, pki: pki}
}

// client returns an HTTP client for the TLS listener: HTTP/2 when h2,
// otherwise HTTP/1.1, over a single connection.
func (e *tlsEdge) client(h2 bool) (*http.Client, *http.Transport) {
	tr := &http.Transport{Proxy: nil, TLSClientConfig: e.pki.ClientConfig(), ForceAttemptHTTP2: h2, MaxConnsPerHost: 1, DisableCompression: true}
	if !h2 {
		tr.TLSClientConfig.NextProtos = []string{"http/1.1"}
	}
	c := &http.Client{Transport: tr, Timeout: 60 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	return c, tr
}

func (e *tlsEdge) url(path string) string { return "https://" + e.env.ListenerAddr("edge-tls") + path }

func randomBytes(n int) []byte {
	b := make([]byte, n)
	rand.Read(b)
	return b
}

func sum(b []byte) string {
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}

// EC-05: many concurrent HTTP/2 streams on one connection keep distinct
// requests, bodies, identities and policy outcomes.
func TestHTTP2ConcurrentStreamsStayDistinct(t *testing.T) {
	e := newTLSEdge(t)
	c, tr := e.client(true)
	defer tr.CloseIdleConnections()
	const n = 100
	bodies := make([][]byte, n)
	var wg sync.WaitGroup
	errs := make(chan error, n)
	for i := 0; i < n; i++ {
		bodies[i] = randomBytes(mrand.Intn(64 << 10))
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			req, _ := http.NewRequest("POST", e.url("/upload"), bytes.NewReader(bodies[i]))
			req.Header.Set(markerHeader, fmt.Sprintf("h2-%03d", i))
			resp, err := c.Do(req)
			if err != nil {
				errs <- err
				return
			}
			defer resp.Body.Close()
			var out struct {
				Bytes  int64  `json:"bytes"`
				SHA256 string `json:"sha256"`
			}
			json.NewDecoder(resp.Body).Decode(&out)
			if resp.Proto != "HTTP/2.0" || out.SHA256 != sum(bodies[i]) || out.Bytes != int64(len(bodies[i])) {
				errs <- fmt.Errorf("stream %d: proto %s upstream saw %d bytes %s", i, resp.Proto, out.Bytes, out.SHA256)
			}
		}(i)
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatal(err)
	}
	seqs, conns := map[int]bool{}, map[string]bool{}
	// Delivery is serial (about five 64 KiB records a second on the
	// development Mac, far fewer under the race detector): wait for all of
	// them under one budget.
	markers := make([]string, n)
	for i := range markers {
		markers[i] = fmt.Sprintf("h2-%03d", i)
	}
	recs := recordsByMarkers(t, e.env, markers, 5*time.Minute)
	for i := 0; i < n; i++ {
		rec := recs[markers[i]]
		h := rec.HTTP
		if h.Request.Proto != "HTTP/2.0" || h.Connection.TLS == nil || h.Connection.TLS.NegotiatedALPN != "h2" || h.Request.Body.Received != int64(len(bodies[i])) ||
			h.Request.Body.Forwarded != h.Request.Body.Received || !h.Request.Body.Complete {
			t.Fatalf("stream %d record: proto %s body %+v tls %+v", i, h.Request.Proto, h.Request.Body, h.Connection.TLS)
		}
		if len(bodies[i]) > 0 {
			if got := e.env.Body(rec.Identity.EvidenceID(), contract.PartRequestBody); !bytes.Equal(got, bodies[i]) {
				t.Fatalf("stream %d: retained body differs", i)
			}
		}
		seqs[h.StreamSeq], conns[h.Connection.ConnectionID] = true, true
	}
	if len(seqs) != n || len(conns) != 1 {
		t.Fatalf("%d distinct stream sequences on %d connections", len(seqs), len(conns))
	}
}

// Policy decisions are per stream: a deny matching a header blocks exactly
// the streams carrying it on a shared HTTP/2 connection.
func TestHTTP2PolicyOutcomesArePerStream(t *testing.T) {
	e := newTLSEdge(t)
	env := e.env
	c, tr := e.client(true)
	defer tr.CloseIdleConnections()
	cfg := contract.TargetConfig{Format: contract.FormatTargetConfig, Target: "demo-web",
		Routes: []contract.RouteDef{{ID: "search", Op: "exact", Path: "/api/search"}}, ProtectedRoutes: []contract.RouteDef{},
		Limits:  contract.TargetLimits{MaxActiveControls: 8, MaxActionsPerHour: 100, MaxTotalImpactFraction: 0.9, MinBaselineSamples: 3, MaxBaselineAgeSeconds: 3600, BaselineWindowSeconds: 3600, MaxBaselineSamples: 5000},
		Samples: []contract.CanarySample{}, ProbeBaseURL: e.url(""), CaptureFailure: contract.CaptureAvailabilityPreferred}
	if err := env.AdminClient().Do(context.Background(), "PUT", "/v1/admin/targets/demo-web", cfg, nil); err != nil {
		t.Fatal(err)
	}
	spec := contract.GrantSpec{Principal: env.Principals["defender"].PrincipalID, Targets: []string{"demo-web"}, Capabilities: []string{contract.CapActionPreview, contract.CapRequestDeny},
		Modes: []string{contract.ModeEnforce}, Constraints: contract.GrantConstraints{MaxDurationSeconds: 3600, MaxConcurrentActions: 5, MaxActionsPerHour: 50, MaxImpactFraction: 0.9,
			OnInsufficientBaseline: "deny", MinEvidenceDurability: contract.DurabilityLocalDurable, MaxEvidenceAgeSeconds: 3600, MaxPredicateConditions: 4}}
	var g contract.Grant
	if err := env.AdminClient().Do(context.Background(), "POST", "/v1/admin/grants", spec, &g); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 6; i++ {
		resp, err := c.Get(e.url(fmt.Sprintf("/api/search?q=base%d", i)))
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
	}
	ids := env.WaitTransactions(6, 10*time.Second)
	enf := &enforcement{env: env, grant: g, cite: ids[5]}
	a := enf.act(t, contract.ActionRequestDeny, contract.ModeEnforce, 600, markerDeny(), nil)
	enf.waitState(t, a.ActionID, contract.StateApplied, contract.StateVerified)
	var wg sync.WaitGroup
	results := make([]int, 50)
	for i := 0; i < 50; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			req, _ := http.NewRequest("GET", e.url(fmt.Sprintf("/api/search?q=s%d", i)), nil)
			req.Header.Set(markerHeader, fmt.Sprintf("pol-%02d", i))
			if i%2 == 1 {
				req.Header.Set("X-Synthetic-Scanner", "1")
			}
			resp, err := c.Do(req)
			if err != nil {
				t.Error(err)
				return
			}
			io.Copy(io.Discard, resp.Body)
			resp.Body.Close()
			results[i] = resp.StatusCode
		}(i)
	}
	wg.Wait()
	for i, code := range results {
		want := 200
		if i%2 == 1 {
			want = 403
		}
		rec := recordByMarker(t, env, fmt.Sprintf("pol-%02d", i))
		denied := rec.HTTP.Decision.Disposition == contract.DispositionDenied
		if code != want || denied != (want == 403) || rec.HTTP.Request.Proto != "HTTP/2.0" {
			t.Fatalf("stream %d: status %d disposition %s", i, code, rec.HTTP.Decision.Disposition)
		}
		if got := env.Received(fmt.Sprintf("pol-%02d", i)); (len(got) == 1) != (want == 200) {
			t.Fatalf("stream %d: upstream received %d", i, len(got))
		}
	}
}

// Real client and upstream behavior over TLS, for HTTP/1.1 and HTTP/2:
// redirects, compressed and large binary payloads, trailers both ways, SSE,
// Host/scheme forwarding, and the Alt-Svc posture.
func TestTLSSemanticParity(t *testing.T) {
	e := newTLSEdge(t)
	for _, h2 := range []bool{false, true} {
		name, proto := "h1", "HTTP/1.1"
		if h2 {
			name, proto = "h2", "HTTP/2.0"
		}
		t.Run(name, func(t *testing.T) {
			c, tr := e.client(h2)
			defer tr.CloseIdleConnections()
			get := func(path, marker string) (*http.Response, []byte) {
				req, _ := http.NewRequest("GET", e.url(path), nil)
				req.Header.Set(markerHeader, marker)
				resp, err := c.Do(req)
				if err != nil {
					t.Fatal(err)
				}
				body, err := io.ReadAll(resp.Body)
				resp.Body.Close()
				if err != nil {
					t.Fatalf("%s: incomplete response: %v", path, err)
				}
				if resp.Proto != proto {
					t.Fatalf("%s: proto %s", path, resp.Proto)
				}
				if v := resp.Header.Values("Alt-Svc"); len(v) > 0 {
					t.Fatalf("%s: client received Alt-Svc %v", path, v)
				}
				return resp, body
			}
			// Redirect: passed through unchanged, not followed.
			resp, _ := get("/redirect?to=7", name+"-redirect")
			if resp.StatusCode != 302 || resp.Header.Get("Location") != "/api/items/7" {
				t.Fatalf("redirect %d %q", resp.StatusCode, resp.Header.Get("Location"))
			}
			// Precompressed body: relayed and retained as the encoded bytes.
			resp, body := get("/gzip", name+"-gzip")
			if resp.Header.Get("Content-Encoding") != "gzip" || len(body) < 18 || body[0] != 0x1f || body[1] != 0x8b {
				t.Fatalf("gzip relayed as %q (%d bytes)", resp.Header.Get("Content-Encoding"), len(body))
			}
			rec := recordByMarker(t, e.env, name+"-gzip")
			if got := e.env.Body(rec.Identity.EvidenceID(), contract.PartResponseBody); !bytes.Equal(got, body) {
				t.Fatal("retained gzip bytes differ from the relayed bytes")
			}
			// An upstream Alt-Svc is removed and the removal recorded.
			resp, _ = get("/altsvc", name+"-altsvc")
			rec = recordByMarker(t, e.env, name+"-altsvc")
			wantModifications := "removed_alt_svc"
			if !h2 {
				wantModifications += ",removed_content_length_for_durable_completion"
				if resp.ContentLength != -1 || strings.Join(resp.TransferEncoding, ",") != "chunked" {
					t.Fatalf("HTTP/1.1 did not use guarded chunked framing: length %d, transfer encoding %v", resp.ContentLength, resp.TransferEncoding)
				}
			}
			if strings.Join(rec.HTTP.Response.Modifications, ",") != wantModifications || rec.HTTP.Response.Headers["Alt-Svc"] != nil {
				t.Fatalf("alt-svc modifications %v headers %v", rec.HTTP.Response.Modifications, rec.HTTP.Response.Headers)
			}
			// SSE: the first event arrives before the stream ends.
			req, _ := http.NewRequest("GET", e.url("/events?count=5&interval_ms=150"), nil)
			req.Header.Set(markerHeader, name+"-sse")
			start := time.Now()
			resp, err := c.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			br := bufio.NewReader(resp.Body)
			line, _ := br.ReadString('\n')
			firstAfter := time.Since(start)
			rest, _ := io.ReadAll(br)
			resp.Body.Close()
			if !strings.HasPrefix(line, "id: 0") || firstAfter > 500*time.Millisecond || time.Since(start) < 600*time.Millisecond {
				t.Fatalf("sse first event %q after %s, total %s", line, firstAfter, time.Since(start))
			}
			rec = recordByMarker(t, e.env, name+"-sse")
			if got := e.env.Body(rec.Identity.EvidenceID(), contract.PartResponseBody); len(got) != len(line)+len(rest) {
				t.Fatalf("sse retained %d bytes, relayed %d", len(got), len(line)+len(rest))
			}
			// Large binary upload with request trailers; response trailers.
			payload := randomBytes(4 << 20)
			req, _ = http.NewRequest("POST", e.url("/upload/trailers"), io.NopCloser(bytes.NewReader(payload)))
			req.ContentLength = -1
			req.Trailer = http.Header{"X-Client-Digest": nil}
			req.Header.Set(markerHeader, name+"-trailers")
			go func() {}()
			body2 := &trailerBody{r: bytes.NewReader(payload), req: req, value: sum(payload)}
			req.Body = body2
			resp, err = c.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			var out struct {
				Bytes    int64             `json:"bytes"`
				Trailers map[string]string `json:"trailers"`
			}
			json.NewDecoder(resp.Body).Decode(&out)
			io.Copy(io.Discard, resp.Body)
			resp.Body.Close()
			if out.Bytes != int64(len(payload)) || out.Trailers["X-Client-Digest"] != sum(payload) || resp.Trailer.Get("X-Fixture-Body-Bytes") != fmt.Sprint(len(payload)) {
				t.Fatalf("trailers: upstream %+v response trailer %v", out, resp.Trailer)
			}
			rec = recordByMarker(t, e.env, name+"-trailers")
			if rec.HTTP.Request.Trailers["X-Client-Digest"] == nil || rec.HTTP.Response.Trailers["X-Fixture-Body-Bytes"] == nil || rec.HTTP.Request.Body.Received != int64(len(payload)) {
				t.Fatalf("recorded trailers req %v resp %v body %+v", rec.HTTP.Request.Trailers, rec.HTTP.Response.Trailers, rec.HTTP.Request.Body)
			}
			if !bytes.Equal(e.env.Body(rec.Identity.EvidenceID(), contract.PartRequestBody), payload) {
				t.Fatal("retained upload differs")
			}
			// Host and scheme as the upstream saw them.
			got := e.env.Received(name + "-redirect")
			if len(got) != 1 || got[0].Host != e.env.ListenerAddr("edge-tls") || got[0].Proto != "HTTP/1.1" {
				t.Fatalf("upstream view %+v", got)
			}
		})
	}
}

// trailerBody sets a request trailer once the body is exhausted.
type trailerBody struct {
	r     io.Reader
	req   *http.Request
	value string
}

func (b *trailerBody) Read(p []byte) (int, error) {
	n, err := b.r.Read(p)
	if err == io.EOF {
		b.req.Trailer.Set("X-Client-Digest", b.value)
	}
	return n, err
}

func (b *trailerBody) Close() error { return nil }

// Upgrades work over TLS HTTP/1.1; CONNECT is refused; an h2c upgrade offer
// is removed before forwarding; cleartext HTTP/2 is never served; the
// listener does not advertise extended CONNECT.
func TestUpgradesAndRefusedProtocols(t *testing.T) {
	e := newTLSEdge(t, gateway.ListenerConfig{ID: "edge-plain", Kind: contract.ListenerDirect, Listen: "127.0.0.1:18201"})
	conn, err := tls.Dial("tcp", e.env.ListenerAddr("edge-tls"), e.pki.ClientConfig("http/1.1"))
	if err != nil {
		t.Fatal(err)
	}
	fmt.Fprintf(conn, "GET /echo-upgrade HTTP/1.1\r\nHost: localhost\r\nUpgrade: sentry-echo\r\nConnection: Upgrade\r\n%s: tls-upgrade\r\n\r\n", markerHeader)
	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, nil)
	if err != nil || resp.StatusCode != 101 {
		t.Fatalf("upgrade over TLS: %v %v", resp, err)
	}
	fmt.Fprintf(conn, "hello\nbye\n")
	l1, _ := br.ReadString('\n')
	l2, _ := br.ReadString('\n')
	conn.Close()
	if l1 != "echo: hello\n" || l2 != "bye\n" {
		t.Fatalf("echo %q %q", l1, l2)
	}
	if rec := recordByMarker(t, e.env, "tls-upgrade"); rec.HTTP.Upgrade == nil || rec.HTTP.Connection.TLS == nil || rec.HTTP.Upgrade.ClientToServer.Received != 10 {
		t.Fatalf("upgrade record %+v", rec.HTTP.Upgrade)
	}

	// CONNECT over HTTP/1.1 and HTTP/2 is answered by Sentry.
	plain := e.env.ListenerAddr("edge-plain")
	c, _ := net.Dial("tcp", plain)
	fmt.Fprintf(c, "CONNECT 127.0.0.1:22 HTTP/1.1\r\nHost: 127.0.0.1:22\r\n%s: connect-h1\r\n\r\n", markerHeader)
	resp, err = http.ReadResponse(bufio.NewReader(c), nil)
	c.Close()
	if err != nil || resp.StatusCode != 405 || resp.Header.Get("Sentry-Origin") != "sentry" {
		t.Fatalf("CONNECT: %v %v", resp, err)
	}
	if rec := recordByMarker(t, e.env, "connect-h1"); rec.HTTP.Decision.Disposition != contract.DispositionProtocolRefused || rec.HTTP.Upstream.Attempted {
		t.Fatalf("CONNECT record %+v", rec.HTTP.Decision)
	}
	if len(e.env.Received("connect-h1")) != 0 {
		t.Fatal("CONNECT reached the upstream")
	}

	// h2c upgrade offer: forwarded without it, recorded as a modification.
	req, _ := http.NewRequest("GET", "http://"+plain+"/api/items/1", nil)
	req.Header.Set("Upgrade", "h2c")
	req.Header.Set("Connection", "Upgrade, HTTP2-Settings")
	req.Header.Set("HTTP2-Settings", "AAMAAABkAAQAoAAAAAIAAAAA")
	req.Header.Set(markerHeader, "h2c-offer")
	r2, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	r2.Body.Close()
	if r2.StatusCode != 200 {
		t.Fatalf("h2c offer: %d", r2.StatusCode)
	}
	got := e.env.Received("h2c-offer")
	rec := recordByMarker(t, e.env, "h2c-offer")
	if len(got) != 1 || got[0].Upgrade != "" || strings.Join(rec.HTTP.Request.Modifications, ",") != "removed_h2c_upgrade" || rec.HTTP.Request.Headers["Upgrade"] == nil {
		t.Fatalf("h2c offer: upstream %+v modifications %v", got, rec.HTTP.Request.Modifications)
	}

	// Prior-knowledge cleartext HTTP/2 is not served.
	c, _ = net.Dial("tcp", plain)
	c.Write([]byte("PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n\x00\x00\x00\x04\x00\x00\x00\x00\x00"))
	c.SetReadDeadline(time.Now().Add(2 * time.Second))
	reply, _ := io.ReadAll(c)
	c.Close()
	if bytes.Contains(reply, []byte{0x00, 0x00, 0x00, 0x04, 0x00}) || bytes.HasPrefix(reply, []byte{0x00}) {
		t.Fatalf("server spoke HTTP/2 over cleartext: %q", reply)
	}

	// The TLS listener's HTTP/2 SETTINGS do not enable extended CONNECT.
	tc, err := tls.Dial("tcp", e.env.ListenerAddr("edge-tls"), e.pki.ClientConfig("h2"))
	if err != nil {
		t.Fatal(err)
	}
	tc.Write([]byte("PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n\x00\x00\x00\x04\x00\x00\x00\x00\x00"))
	tc.SetReadDeadline(time.Now().Add(2 * time.Second))
	var hdr [9]byte
	if _, err := io.ReadFull(tc, hdr[:]); err != nil || hdr[3] != 0x04 {
		t.Fatalf("no SETTINGS frame: %v %x", err, hdr)
	}
	payload := make([]byte, int(hdr[0])<<16|int(hdr[1])<<8|int(hdr[2]))
	io.ReadFull(tc, payload)
	tc.Close()
	for i := 0; i+6 <= len(payload); i += 6 {
		if binary.BigEndian.Uint16(payload[i:]) == 0x8 && binary.BigEndian.Uint32(payload[i+2:]) == 1 {
			t.Fatal("SETTINGS_ENABLE_CONNECT_PROTOCOL advertised")
		}
	}
}

func handshakeSerial(t *testing.T, addr string, cfg *tls.Config) string {
	t.Helper()
	c, err := tls.Dial("tcp", addr, cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	return c.ConnectionState().PeerCertificates[0].SerialNumber.String()
}

// Supplied certificates reload when their files change; a broken
// replacement is refused and the previous certificate keeps serving.
// Client certificates are verified per policy and recorded by fingerprint.
func TestCertificateReloadAndClientCertificates(t *testing.T) {
	dir := t.TempDir()
	pki := testenv.NewPKI(t, filepath.Join(dir, "pki"))
	other := testenv.NewPKI(t, filepath.Join(dir, "other"))
	env := testenv.Start(t, testenv.Options{ProbeCAFile: pki.CAFile, Listeners: []gateway.ListenerConfig{
		{ID: "edge-tls", Kind: contract.ListenerDirect, Listen: "127.0.0.1:18210", TLS: &gateway.TLSConfig{CertFile: pki.ServerCert, KeyFile: pki.ServerKey, ReloadCheckMS: 20}},
		{ID: "edge-mtls", Kind: contract.ListenerDirect, Listen: "127.0.0.1:18211", TLS: &gateway.TLSConfig{CertFile: pki.ServerCert, KeyFile: pki.ServerKey, ClientAuth: "require", ClientCAFile: pki.CAFile}, HandshakeTimeoutMS: 1000},
	}})
	addr := env.ListenerAddr("edge-tls")
	first := handshakeSerial(t, addr, pki.ClientConfig())
	cert, key := pki.Issue(t, "rotated", true, time.Now().Add(24*time.Hour))
	certPEM, _ := os.ReadFile(cert)
	keyPEM, _ := os.ReadFile(key)
	time.Sleep(30 * time.Millisecond)
	os.WriteFile(pki.ServerCert, certPEM, 0o600)
	os.WriteFile(pki.ServerKey, keyPEM, 0o600)
	var second string
	env.WaitFor("certificate reload", 5*time.Second, func() bool { second = handshakeSerial(t, addr, pki.ClientConfig()); return second != first })
	time.Sleep(30 * time.Millisecond)
	os.WriteFile(pki.ServerCert, []byte("-----BEGIN CERTIFICATE-----\nbroken\n-----END CERTIFICATE-----\n"), 0o600)
	time.Sleep(60 * time.Millisecond)
	if third := handshakeSerial(t, addr, pki.ClientConfig()); third != second {
		t.Fatalf("broken replacement served: %s", third)
	}
	if env.Gateway.CertStats.Reloads.Load() < 1 || env.Gateway.CertStats.ReloadErrors.Load() < 1 {
		t.Fatalf("reloads %d errors %d", env.Gateway.CertStats.Reloads.Load(), env.Gateway.CertStats.ReloadErrors.Load())
	}

	mtls := env.ListenerAddr("edge-mtls")
	if _, err := tls.Dial("tcp", mtls, pki.ClientConfig()); err == nil {
		// TLS 1.3 reports the server's refusal on the first read.
		c, _ := tls.Dial("tcp", mtls, pki.ClientConfig())
		if c != nil {
			c.Write([]byte("GET / HTTP/1.1\r\nHost: x\r\n\r\n"))
			if _, err := c.Read(make([]byte, 1)); err == nil {
				t.Fatal("request without a client certificate served")
			}
		}
	}
	foreign := pki.ClientConfig()
	foreign.Certificates = []tls.Certificate{other.Client}
	if c, err := tls.Dial("tcp", mtls, foreign); err == nil {
		c.Write([]byte("GET / HTTP/1.1\r\nHost: x\r\n\r\n"))
		if _, err := c.Read(make([]byte, 1)); err == nil {
			t.Fatal("certificate from another CA accepted")
		}
	}
	good := pki.ClientConfig()
	good.Certificates = []tls.Certificate{pki.Client}
	tr := &http.Transport{TLSClientConfig: good}
	req, _ := http.NewRequest("GET", "https://"+mtls+"/api/items/1", nil)
	req.Header.Set(markerHeader, "mtls")
	resp, err := (&http.Client{Transport: tr}).Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	tr.CloseIdleConnections()
	rec := recordByMarker(t, env, "mtls")
	leaf := sha256.Sum256(pki.Client.Certificate[0])
	if ti := rec.HTTP.Connection.TLS; ti == nil || !ti.ClientCertPresent || !ti.ClientCertVerified || ti.ClientCertSHA256 != hex.EncodeToString(leaf[:]) {
		t.Fatalf("client certificate record %+v", rec.HTTP.Connection.TLS)
	}
	env.WaitFor("refused client certificates", 10*time.Second, func() bool {
		errorsSeen := map[string]bool{}
		for _, r := range connectionRecords(env) {
			if r.Conn.TLS != nil {
				errorsSeen[r.Conn.TLS.Error] = true
			}
		}
		return len(errorsSeen) >= 2
	})
	// Custody: neither the server key nor the client certificate is in any
	// state file or log; only the fingerprint is recorded.
	env.StopGateway()
	needles := []string{strings.Split(string(keyPEM), "\n")[1], base64.StdEncoding.EncodeToString(pki.Client.Certificate[0])[:40]}
	for _, d := range []string{"platform-state", "gateway-state"} {
		filepath.Walk(filepath.Join(env.Dir, d), func(p string, info os.FileInfo, err error) error {
			if err == nil && !info.IsDir() {
				data, _ := os.ReadFile(p)
				for _, n := range needles {
					if strings.Contains(string(data), n) {
						t.Errorf("TLS key or client certificate material in %s", p)
					}
				}
			}
			return nil
		})
	}
	for _, n := range needles {
		if strings.Contains(env.GatewayLogs.String(), n) {
			t.Error("TLS key or client certificate material in the gateway log")
		}
	}
}

// startTLSUpstream serves the fixture application over TLS (optionally
// requiring client certificates from the CA).
func startTLSUpstream(t *testing.T, pki *testenv.PKI, requireClient bool) string {
	t.Helper()
	cert, err := tls.LoadX509KeyPair(pki.ServerCert, pki.ServerKey)
	if err != nil {
		t.Fatal(err)
	}
	cfg := &tls.Config{Certificates: []tls.Certificate{cert}}
	if requireClient {
		cfg.ClientAuth, cfg.ClientCAs = tls.RequireAndVerifyClientCert, pki.Pool
	}
	ln, err := tls.Listen("tcp", "127.0.0.1:0", cfg)
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: fixture.New().Handler()}
	go srv.Serve(ln)
	t.Cleanup(func() { srv.Close() })
	return "https://" + ln.Addr().String()
}

// An https upstream is verified (never skipped): with the configured CA it
// works, without it the gateway answers 502 itself; mTLS to the upstream
// presents the configured client certificate.
func TestVerifiedUpstreamTLS(t *testing.T) {
	dir := t.TempDir()
	pki := testenv.NewPKI(t, filepath.Join(dir, "pki"))
	for _, tc := range []struct {
		name      string
		mtls      bool
		upstream  *gateway.UpstreamTLS
		status    int
		errorPart string
	}{
		{"verified", false, &gateway.UpstreamTLS{CAFile: pki.CAFile}, 200, ""},
		{"unknown authority", false, nil, 502, "certificate"},
		{"mtls", true, &gateway.UpstreamTLS{CAFile: pki.CAFile, ClientCertFile: pki.ClientCert, ClientKeyFile: pki.ClientKey}, 200, ""},
		{"mtls without client certificate", true, &gateway.UpstreamTLS{CAFile: pki.CAFile}, 502, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			up := startTLSUpstream(t, pki, tc.mtls)
			env := testenv.Start(t, testenv.Options{UpstreamOverride: up, UpstreamTLS: tc.upstream})
			resp := send(t, env, "GET", "/api/items/1", "up-"+strings.ReplaceAll(tc.name, " ", "-"))
			if resp.StatusCode != tc.status {
				t.Fatalf("status %d", resp.StatusCode)
			}
			rec := recordByMarker(t, env, "up-"+strings.ReplaceAll(tc.name, " ", "-"))
			if tc.status == 502 && (rec.HTTP.Response.Origin != contract.OriginSentry || !strings.Contains(rec.HTTP.Upstream.Error, tc.errorPart)) {
				t.Fatalf("upstream failure record %+v %+v", rec.HTTP.Response.Origin, rec.HTTP.Upstream)
			}
		})
	}
}

// HTTP/2 resets, slow peers and partial consumption keep honest accounting
// and release their resources.
func TestHTTP2ResetsAndSlowPeers(t *testing.T) {
	e := newTLSEdge(t)
	c, tr := e.client(true)
	defer tr.CloseIdleConnections()
	// Client resets an upload midway.
	pr, pw := io.Pipe()
	ctx, cancel := context.WithCancel(context.Background())
	req, _ := http.NewRequestWithContext(ctx, "POST", e.url("/upload"), pr)
	req.Header.Set(markerHeader, "h2-reset")
	done := make(chan struct{})
	go func() { c.Do(req); close(done) }()
	pw.Write(randomBytes(256 << 10))
	time.Sleep(200 * time.Millisecond)
	cancel()
	pw.CloseWithError(io.ErrUnexpectedEOF)
	<-done
	rec := recordByMarker(t, e.env, "h2-reset")
	if b := rec.HTTP.Request.Body; b.Complete || b.Received < 64<<10 || b.Received > 256<<10 || rec.Completeness.Status != contract.CompletenessIncomplete {
		t.Fatalf("reset upload record %+v %v", b, rec.Completeness)
	}
	// Slow reader of a large download.
	resp, err := c.Get(e.url("/download?size=4194304"))
	if err != nil {
		t.Fatal(err)
	}
	n := int64(0)
	buf := make([]byte, 64<<10)
	for {
		m, err := resp.Body.Read(buf)
		n += int64(m)
		if err != nil {
			break
		}
		if n < 1<<20 {
			time.Sleep(5 * time.Millisecond)
		}
	}
	resp.Body.Close()
	if n != 4<<20 {
		t.Fatalf("slow reader got %d bytes", n)
	}
	// Upstream consumes only a prefix over HTTP/2.
	req, _ = http.NewRequest("POST", e.url("/upload/prefix?read=1000"), bytes.NewReader(randomBytes(2<<20)))
	req.Header.Set(markerHeader, "h2-prefix")
	resp, err = c.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	rec = recordByMarker(t, e.env, "h2-prefix")
	if b := rec.HTTP.Request.Body; resp.StatusCode != 413 || b.Forwarded >= b.Received || b.Retained != b.Received {
		t.Fatalf("prefix record %+v status %d", b, resp.StatusCode)
	}
}

// Shutdown lets an in-flight HTTP/2 stream finish and records it.
func TestGracefulShutdownFinishesHTTP2Stream(t *testing.T) {
	e := newTLSEdge(t)
	c, tr := e.client(true)
	defer tr.CloseIdleConnections()
	req, _ := http.NewRequest("GET", e.url("/events?count=8&interval_ms=150"), nil)
	req.Header.Set(markerHeader, "h2-shutdown")
	resp, err := c.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	br := bufio.NewReader(resp.Body)
	br.ReadString('\n')
	stopped := make(chan struct{})
	go func() { e.env.StopGateway(); close(stopped) }()
	rest, _ := io.ReadAll(br)
	resp.Body.Close()
	<-stopped
	if !bytes.Contains(rest, []byte("synthetic event 7")) {
		t.Fatalf("stream cut by shutdown: %q", rest)
	}
	e.env.StartGateway()
	if rec := recordByMarker(t, e.env, "h2-shutdown"); !rec.HTTP.Response.Body.Complete {
		t.Fatalf("shutdown record %+v", rec.HTTP.Response.Body)
	}
	_ = x509.NewCertPool
}

// Pipelined HTTP/1.1 requests on one keep-alive TLS connection stay separate
// transactions, answered in order, with consecutive stream sequences.
func TestHTTP1PipeliningKeepsRequestBoundaries(t *testing.T) {
	e := newTLSEdge(t)
	c, err := tls.Dial("tcp", e.env.ListenerAddr("edge-tls"), e.pki.ClientConfig("http/1.1"))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	var batch bytes.Buffer
	for i := 0; i < 3; i++ {
		body := strings.Repeat(fmt.Sprint(i), 10+i)
		fmt.Fprintf(&batch, "POST /upload HTTP/1.1\r\nHost: localhost\r\n%s: pipe-%d\r\nContent-Length: %d\r\n\r\n%s", markerHeader, i, len(body), body)
	}
	c.Write(batch.Bytes())
	br := bufio.NewReader(c)
	for i := 0; i < 3; i++ {
		resp, err := http.ReadResponse(br, nil)
		if err != nil {
			t.Fatal(err)
		}
		var out struct {
			Bytes int `json:"bytes"`
		}
		json.NewDecoder(resp.Body).Decode(&out)
		resp.Body.Close()
		if out.Bytes != 10+i {
			t.Fatalf("response %d answered %d bytes", i, out.Bytes)
		}
	}
	conn := ""
	for i := 0; i < 3; i++ {
		rec := recordByMarker(t, e.env, fmt.Sprintf("pipe-%d", i))
		if rec.HTTP.StreamSeq != i+1 || rec.HTTP.Request.Body.Received != int64(10+i) || (conn != "" && rec.HTTP.Connection.ConnectionID != conn) {
			t.Fatalf("pipelined %d: seq %d body %+v conn %s", i, rec.HTTP.StreamSeq, rec.HTTP.Request.Body, rec.HTTP.Connection.ConnectionID)
		}
		conn = rec.HTTP.Connection.ConnectionID
	}
}
