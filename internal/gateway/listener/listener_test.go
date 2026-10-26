package listener

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/drost-ai/sentry/internal/contract"
)

func l7Meta(peer string) *Meta {
	spec := &Spec{ID: "edge-l7", Kind: contract.ListenerL7Trusted, TrustedProxies: []netip.Prefix{netip.MustParsePrefix("192.0.2.2/32")},
		OriginAuthDigest: DigestToken("origin-secret-token"), TrustRule: "edge-l7", TrustRevision: 3}
	spec.defaults()
	ap := netip.MustParseAddrPort(peer)
	return &Meta{Peer: ap, spec: spec, identity: contract.ClientIdentity{Method: contract.MethodDirect, TrustRule: "edge-l7", TrustRevision: 3, IP: ap.Addr().String(), Port: int(ap.Port()), Resolution: contract.ResolutionResolved}}
}

func TestResolveTrustedL7(t *testing.T) {
	good := func() http.Header {
		return http.Header{OriginAuthHeader: {"origin-secret-token"}, "X-Forwarded-For": {"203.0.113.99, 198.51.100.7"}}
	}
	for name, tc := range map[string]struct {
		peer   string
		h      http.Header
		method string
		ip     string
		reason string
		auth   string
		admit  bool
	}{
		"trusted proxy, single line":   {"192.0.2.2:5000", good(), contract.MethodTrustedL7Header, "198.51.100.7", "", "verified", true},
		"port on the element":          {"192.0.2.2:5000", http.Header{OriginAuthHeader: {"origin-secret-token"}, "X-Forwarded-For": {"198.51.100.7:4711"}}, contract.MethodTrustedL7Header, "198.51.100.7", "", "verified", true},
		"ipv6 with port":               {"192.0.2.2:5000", http.Header{OriginAuthHeader: {"origin-secret-token"}, "X-Forwarded-For": {"[2001:db8::9]:4711"}}, contract.MethodTrustedL7Header, "2001:db8::9", "", "verified", true},
		"mapped v4":                    {"192.0.2.2:5000", http.Header{OriginAuthHeader: {"origin-secret-token"}, "X-Forwarded-For": {"::ffff:198.51.100.8"}}, contract.MethodTrustedL7Header, "198.51.100.8", "", "verified", true},
		"untrusted peer, not admitted": {"192.0.2.66:5000", good(), contract.MethodDirect, "192.0.2.66", "", "", false},
		"missing token":                {"192.0.2.2:5000", http.Header{"X-Forwarded-For": {"198.51.100.7"}}, contract.MethodNone, "", contract.UnresolvedOriginAuth, "missing", false},
		"wrong token":                  {"192.0.2.2:5000", http.Header{OriginAuthHeader: {"guess"}, "X-Forwarded-For": {"198.51.100.7"}}, contract.MethodNone, "", contract.UnresolvedOriginAuth, "invalid", false},
		"two tokens":                   {"192.0.2.2:5000", http.Header{OriginAuthHeader: {"origin-secret-token", "x"}, "X-Forwarded-For": {"198.51.100.7"}}, contract.MethodNone, "", contract.UnresolvedOriginAuth, "invalid", false},
		"no assertion":                 {"192.0.2.2:5000", http.Header{OriginAuthHeader: {"origin-secret-token"}}, contract.MethodNone, "", contract.UnresolvedAssertionMissing, "verified", true},
		"two lines":                    {"192.0.2.2:5000", http.Header{OriginAuthHeader: {"origin-secret-token"}, "X-Forwarded-For": {"198.51.100.7", "198.51.100.8"}}, contract.MethodNone, "", contract.UnresolvedAssertionViolation, "verified", true},
		"obfuscated":                   {"192.0.2.2:5000", http.Header{OriginAuthHeader: {"origin-secret-token"}, "X-Forwarded-For": {"198.51.100.7, unknown"}}, contract.MethodNone, "", contract.UnresolvedAssertionInvalid, "verified", true},
		"zone":                         {"192.0.2.2:5000", http.Header{OriginAuthHeader: {"origin-secret-token"}, "X-Forwarded-For": {"fe80::1%eth0"}}, contract.MethodNone, "", contract.UnresolvedAssertionInvalid, "verified", true},
		"unspecified":                  {"192.0.2.2:5000", http.Header{OriginAuthHeader: {"origin-secret-token"}, "X-Forwarded-For": {"0.0.0.0"}}, contract.MethodNone, "", contract.UnresolvedAssertionInvalid, "verified", true},
		"trailing comma":               {"192.0.2.2:5000", http.Header{OriginAuthHeader: {"origin-secret-token"}, "X-Forwarded-For": {"198.51.100.7,"}}, contract.MethodNone, "", contract.UnresolvedAssertionInvalid, "verified", true},
	} {
		m := l7Meta(tc.peer)
		id, auth, admitted := Resolve(m, tc.h)
		if id.Method != tc.method || id.IP != tc.ip || id.Reason != tc.reason || auth != tc.auth || admitted != tc.admit {
			t.Errorf("%s: %+v auth=%q admitted=%t", name, id, auth, admitted)
		}
		if id.Resolved() && id.IP == "192.0.2.2" {
			t.Errorf("%s: resolved to the proxy address", name)
		}
		if tc.h.Get(OriginAuthHeader) != "" {
			t.Errorf("%s: origin token left in the request", name)
		}
		if id.Method != contract.MethodDirect && (id.TrustRule != "edge-l7" || id.TrustRevision != 3) {
			t.Errorf("%s: trust rule %s/%d", name, id.TrustRule, id.TrustRevision)
		}
	}
}

// A very long attacker-built forwarding line costs linear time: only the
// rightmost element, appended by the trusted proxy, is parsed.
func TestResolveLongForwardingLine(t *testing.T) {
	line := strings.Repeat("203.0.113.1, ", 4000) + "198.51.100.7"
	m := l7Meta("192.0.2.2:1")
	start := time.Now()
	id, _, _ := Resolve(m, http.Header{OriginAuthHeader: {"origin-secret-token"}, "X-Forwarded-For": {line}})
	if id.IP != "198.51.100.7" || time.Since(start) > 50*time.Millisecond {
		t.Fatalf("%+v in %s", id, time.Since(start))
	}
}

func FuzzParseXFFElement(f *testing.F) {
	for _, s := range []string{"198.51.100.7", "198.51.100.7:80", "[2001:db8::1]:443", "2001:db8::1", "::ffff:1.2.3.4", "unknown", "", "1.2.3.4%x", "[::1]"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		addr, port, ok := ParseXFFElement(s)
		if !ok {
			return
		}
		if !usableClient(addr) || addr.Is4In6() || port < 0 || port > 65535 {
			t.Fatalf("%q -> %s %d", s, addr, port)
		}
	})
}

type testPKI struct {
	pool   *x509.CertPool
	server tls.Certificate
	client tls.Certificate
}

func newTestPKI(t testing.TB) *testPKI {
	caKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	caTmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "listener test CA"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	caDER, _ := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	ca, _ := x509.ParseCertificate(caDER)
	issue := func(server bool) tls.Certificate {
		key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		tmpl := &x509.Certificate{SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: "test"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
		if server {
			tmpl.ExtKeyUsage, tmpl.IPAddresses, tmpl.DNSNames = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, []net.IP{net.ParseIP("127.0.0.1")}, []string{"localhost"}
		} else {
			tmpl.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}
		}
		der, _ := x509.CreateCertificate(rand.Reader, tmpl, ca, &key.PublicKey, caKey)
		return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
	}
	p := &testPKI{pool: x509.NewCertPool(), server: issue(true), client: issue(false)}
	p.pool.AddCert(ca)
	return p
}

type served struct {
	mu      sync.Mutex
	reqs    []string
	records []contract.ConnectionRecord
}

func (s *served) rec(r contract.ConnectionRecord) {
	s.mu.Lock()
	s.records = append(s.records, r)
	s.mu.Unlock()
}

func (s *served) snapshot() ([]string, []contract.ConnectionRecord) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.reqs...), append([]contract.ConnectionRecord(nil), s.records...)
}

// serve runs net/http over a Listener and records, per request, the
// identity and connection metadata the handler sees.
func serve(t *testing.T, spec Spec) (string, *served, *Listener) {
	t.Helper()
	out := &served{}
	reg := NewRegistry(out.rec)
	raw, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	l := New(raw, spec, reg, out.rec)
	srv := &http.Server{ReadHeaderTimeout: 500 * time.Millisecond, ConnContext: reg.ConnContext, ConnState: reg.ConnState, Protocols: new(http.Protocols),
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			m := FromContext(r.Context())
			if m == nil {
				http.Error(w, "no meta", 500)
				return
			}
			id, auth, admitted := Resolve(m, r.Header)
			seq := m.NextStream()
			line := fmt.Sprintf("%s %s %s %s/%s seq=%d auth=%s tls=%v", r.Proto, m.Listener.Kind, id.Method, id.IP, id.Reason, seq, auth, r.TLS != nil)
			if !admitted {
				line += " not-admitted"
			}
			out.mu.Lock()
			out.reqs = append(out.reqs, line)
			out.mu.Unlock()
			io.WriteString(w, line)
		})}
	srv.Protocols.SetHTTP1(true)
	srv.Protocols.SetHTTP2(true)
	go srv.Serve(l)
	t.Cleanup(func() { srv.Close(); l.Close() })
	return raw.Addr().String(), out, l
}

func waitRecords(t *testing.T, s *served, n int) []contract.ConnectionRecord {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if _, recs := s.snapshot(); len(recs) >= n {
			return recs
		}
		time.Sleep(10 * time.Millisecond)
	}
	_, recs := s.snapshot()
	t.Fatalf("want %d connection records, have %d: %+v", n, len(recs), recs)
	return nil
}

func TestProxyV2ListenerResolvesTheAssertedSource(t *testing.T) {
	addr, _, _ := serve(t, Spec{ID: "edge-proxy", Kind: contract.ListenerProxyV2, AllowedSenders: []netip.Prefix{netip.MustParsePrefix("127.0.0.1/32")}, TrustRule: "edge-proxy", TrustRevision: 1, ProxyHeaderTimeout: 300 * time.Millisecond})
	c, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.Write(EncodeProxyV2(netip.MustParseAddrPort("198.51.100.7:40000"), netip.MustParseAddrPort("192.0.2.20:443")))
	// The application bytes after the header are intact, including a
	// forged forwarding header that must stay a claim.
	fmt.Fprintf(c, "GET /a HTTP/1.1\r\nHost: x\r\nX-Forwarded-For: 203.0.113.66\r\n\r\n")
	resp, err := http.ReadResponse(bufio.NewReader(c), nil)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	if !strings.Contains(string(body), "proxy_v2 proxy_protocol_v2 198.51.100.7/ seq=1") {
		t.Fatalf("handler saw %q", body)
	}
}

func TestProxyV2ListenerRefusesBadSenders(t *testing.T) {
	// No local peer is allowed, so every connection is refused before a
	// byte is parsed.
	addr, out, l := serve(t, Spec{ID: "edge-proxy", Kind: contract.ListenerProxyV2, AllowedSenders: []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")}, TrustRule: "edge-proxy", TrustRevision: 1})
	c, _ := net.Dial("tcp", addr)
	c.Write(EncodeProxyV2(netip.MustParseAddrPort("198.51.100.7:1"), netip.MustParseAddrPort("192.0.2.20:443")))
	c.Read(make([]byte, 1))
	c.Close()
	recs := waitRecords(t, out, 1)
	if recs[0].Outcome != contract.ConnSenderNotAllowed || recs[0].Proxy.Outcome != contract.ProxySenderNotAllowed || recs[0].ClientIdentity.Resolved() || recs[0].PeerIP != "127.0.0.1" {
		t.Fatalf("record %+v", recs[0])
	}
	if reqs, _ := out.snapshot(); len(reqs) != 0 || l.Stats.SenderRefused.Load() != 1 {
		t.Fatalf("requests %v refused %d", reqs, l.Stats.SenderRefused.Load())
	}
}

func TestProxyV2ListenerBoundsTheHeader(t *testing.T) {
	addr, out, _ := serve(t, Spec{ID: "edge-proxy", Kind: contract.ListenerProxyV2, AllowedSenders: []netip.Prefix{netip.MustParsePrefix("127.0.0.1/32")}, TrustRule: "edge-proxy", TrustRevision: 1,
		ProxyHeaderTimeout: 200 * time.Millisecond, MaxProxyHeaderBytes: 64})
	cases := []struct {
		name    string
		send    []byte
		outcome string
	}{
		{"plain http instead of a header", []byte("GET / HTTP/1.1\r\nHost: x\r\n\r\n"), contract.ProxyInvalid},
		{"truncated", EncodeProxyV2(netip.MustParseAddrPort("198.51.100.7:1"), netip.MustParseAddrPort("192.0.2.20:443"))[:20], contract.ProxyTimeout},
		{"oversized", header(0x21, 0x11, append(inet4("198.51.100.7", "192.0.2.20", 1, 2), make([]byte, 100)...)), contract.ProxyOversized},
		{"silent", nil, contract.ProxyTimeout},
	}
	for i, tc := range cases {
		c, _ := net.Dial("tcp", addr)
		c.Write(tc.send)
		start := time.Now()
		c.SetReadDeadline(time.Now().Add(2 * time.Second))
		n, _ := c.Read(make([]byte, 1))
		c.Close()
		if n != 0 || time.Since(start) > time.Second {
			t.Fatalf("%s: connection not refused promptly (%d bytes, %s)", tc.name, n, time.Since(start))
		}
		recs := waitRecords(t, out, i+1)
		r := recs[i]
		if r.Outcome != contract.ConnProxyInvalid || r.Proxy.Outcome != tc.outcome || r.ClientIdentity.Reason != contract.UnresolvedProxyInvalid {
			t.Errorf("%s: %+v proxy %+v", tc.name, r, r.Proxy)
		}
	}
	if reqs, _ := out.snapshot(); len(reqs) != 0 {
		t.Fatalf("malformed headers reached the handler: %v", reqs)
	}
}

func TestProxyV2LocalCommandIsUnresolved(t *testing.T) {
	addr, out, _ := serve(t, Spec{ID: "edge-proxy", Kind: contract.ListenerProxyV2, AllowedSenders: []netip.Prefix{netip.MustParsePrefix("127.0.0.1/32")}, TrustRule: "edge-proxy", TrustRevision: 1})
	c, _ := net.Dial("tcp", addr)
	defer c.Close()
	c.Write(header(0x20, 0x00, nil))
	fmt.Fprintf(c, "GET /health HTTP/1.1\r\nHost: x\r\n\r\n")
	resp, err := http.ReadResponse(bufio.NewReader(c), nil)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	reqs, _ := out.snapshot()
	if len(reqs) != 1 || !strings.Contains(reqs[0], "none /proxy_local_command") {
		t.Fatalf("%v", reqs)
	}
}

// TLS terminated by the listener hands net/http the *tls.Conn itself, so
// HTTP/2 negotiates and the handler sees TLS state; failed handshakes never
// reach net/http and become connection records.
func TestTLSListenerKeepsHTTP2AndRecordsFailures(t *testing.T) {
	p := newTestPKI(t)
	cfg := &tls.Config{Certificates: []tls.Certificate{p.server}, NextProtos: []string{"h2", "http/1.1"}, MinVersion: tls.VersionTLS12}
	addr, out, _ := serve(t, Spec{ID: "edge", Kind: contract.ListenerDirect, TLS: cfg, HandshakeTimeout: 500 * time.Millisecond})
	tr := &http.Transport{TLSClientConfig: &tls.Config{RootCAs: p.pool, ServerName: "localhost"}, ForceAttemptHTTP2: true}
	defer tr.CloseIdleConnections()
	client := &http.Client{Transport: tr}
	var wg sync.WaitGroup
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			resp, err := client.Get("https://" + addr + "/h2")
			if err != nil {
				t.Error(err)
				return
			}
			io.Copy(io.Discard, resp.Body)
			resp.Body.Close()
		}()
	}
	wg.Wait()
	reqs, _ := out.snapshot()
	seqs := map[string]bool{}
	for _, r := range reqs {
		if !strings.HasPrefix(r, "HTTP/2.0 direct direct 127.0.0.1/") || !strings.HasSuffix(r, "tls=true") {
			t.Fatalf("request %q", r)
		}
		seqs[r[strings.Index(r, "seq="):]] = true
	}
	if len(reqs) != 20 || len(seqs) != 20 {
		t.Fatalf("%d requests with %d distinct stream sequences", len(reqs), len(seqs))
	}

	// Plaintext to the TLS port, a client offering only TLS 1.0/1.1, and a
	// stalled handshake.
	c, _ := net.Dial("tcp", addr)
	c.Write([]byte("GET / HTTP/1.1\r\nHost: x\r\n\r\n"))
	c.Read(make([]byte, 1))
	c.Close()
	if _, err := tls.Dial("tcp", addr, &tls.Config{RootCAs: p.pool, ServerName: "localhost", MinVersion: tls.VersionTLS10, MaxVersion: tls.VersionTLS11}); err == nil {
		t.Fatal("old TLS accepted")
	}
	c, _ = net.Dial("tcp", addr)
	c.Read(make([]byte, 1))
	c.Close()
	// Wait for these three outcomes themselves: the concurrent HTTP/2
	// clients above may also have left a connection without a request.
	wanted := []string{"not_tls/not_tls", "tls_handshake_failed/client_offered_unsupported_versions", "tls_handshake_failed/handshake_timeout"}
	got := map[string]string{}
	deadline := time.Now().Add(5 * time.Second)
	for {
		_, recs := out.snapshot()
		for _, r := range recs {
			if r.TLS != nil {
				got[r.Outcome+"/"+r.TLS.Error] = r.TLS.Outcome
			}
		}
		missing := 0
		for _, want := range wanted {
			if got[want] != "failed" {
				missing++
			}
		}
		if missing == 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("connection records %v lack one of %v", got, wanted)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func TestConnectionsWithoutRequestsAreRecorded(t *testing.T) {
	p := newTestPKI(t)
	cfg := &tls.Config{Certificates: []tls.Certificate{p.server}, NextProtos: []string{"http/1.1"}}
	addr, out, _ := serve(t, Spec{ID: "edge", Kind: contract.ListenerDirect, TLS: cfg})
	clientCfg := &tls.Config{RootCAs: p.pool, ServerName: "localhost", NextProtos: []string{"http/1.1"}}
	// Handshake, then nothing.
	c, err := tls.Dial("tcp", addr, clientCfg)
	if err != nil {
		t.Fatal(err)
	}
	c.Close()
	// Handshake, then bytes the parser rejects.
	c, _ = tls.Dial("tcp", addr, clientCfg)
	c.Write([]byte("GET /\x00 HTTP/9\r\n\r\n"))
	io.ReadAll(c)
	c.Close()
	// A served request records nothing.
	c, _ = tls.Dial("tcp", addr, clientCfg)
	fmt.Fprintf(c, "GET / HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
	io.ReadAll(c)
	c.Close()
	recs := waitRecords(t, out, 2)
	time.Sleep(200 * time.Millisecond)
	_, recs = out.snapshot()
	outcomes := map[string]int{}
	for _, r := range recs {
		outcomes[r.Outcome]++
		if r.TLS == nil || r.TLS.Outcome != "completed" || r.Requests != 0 {
			t.Errorf("record %+v", r)
		}
	}
	if len(recs) != 2 || outcomes[contract.ConnNoRequest] != 1 || outcomes[contract.ConnNoRequestParsed] != 1 {
		t.Fatalf("outcomes %v", outcomes)
	}
}

func TestSpecValidation(t *testing.T) {
	good := Spec{ID: "edge-l7", Kind: contract.ListenerL7Trusted, TrustedProxies: []netip.Prefix{netip.MustParsePrefix("192.0.2.2/32")}, OriginAuthDigest: DigestToken("t"), TrustRule: "edge-l7", TrustRevision: 1}
	if err := good.Validate(); err != nil {
		t.Fatal(err)
	}
	for name, mutate := range map[string]func(s *Spec){
		"no proxies":        func(s *Spec) { s.TrustedProxies = nil },
		"no token":          func(s *Spec) { s.OriginAuthDigest = nil },
		"direct trust rule": func(s *Spec) { s.TrustRule = contract.DirectTrustRule },
		"bad kind":          func(s *Spec) { s.Kind = "ingress" },
		"proxy no senders":  func(s *Spec) { s.Kind = contract.ListenerProxyV2 },
		"direct with peers": func(s *Spec) { s.Kind = contract.ListenerDirect },
	} {
		s := good
		mutate(&s)
		if err := s.Validate(); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
	_ = context.Background
}
