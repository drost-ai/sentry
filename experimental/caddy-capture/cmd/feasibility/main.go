// Command feasibility runs the EC-02 pre/post-TLS capture feasibility
// prototype. It starts three local stacks in front of one harmless upstream
// and drives the same owner-controlled synthetic cases through each:
//
//	caddy        Caddy v2 (pinned) with a raw listener wrapper before the
//	             "tls" placeholder, a plain wrapper after it, and a semantic
//	             HTTP middleware, reverse proxying to the upstream.
//	stdlib       The accepted Sentry design: net/http with a raw wrapper
//	             before crypto/tls; *tls.Conn handed to http.Server so
//	             standard-library HTTP/2 applies.
//	stdlib-post  net/http with Caddy's technique: a wrapper above the TLS
//	             listener, TLS state recovered through ConnContext, HTTP/2
//	             served as prior-knowledge h2c over the decrypted connection.
//
// It prints a JSON report. All traffic is loopback and synthetic.
package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"encoding/json"
	"encoding/pem"
	"flag"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/caddyserver/caddy/v2"
	_ "github.com/caddyserver/caddy/v2/modules/caddyhttp/reverseproxy"
	_ "github.com/caddyserver/caddy/v2/modules/caddytls"
	_ "github.com/caddyserver/caddy/v2/modules/filestorage"

	"github.com/drost-ai/sentry/experimental/caddy-capture/probe"
)

type pki struct {
	dir                string
	pool               *x509.CertPool
	serverCert, client tls.Certificate
	certFile, keyFile  string
	caFile             string
}

func newPKI(dir string) *pki {
	caKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	caTmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "feasibility test CA"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	caDER, _ := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	ca, _ := x509.ParseCertificate(caDER)
	issue := func(cn string, server bool) (tls.Certificate, []byte, []byte) {
		key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		tmpl := &x509.Certificate{SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: cn}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour)}
		if server {
			tmpl.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
			tmpl.IPAddresses = []net.IP{net.ParseIP("127.0.0.1")}
			tmpl.DNSNames = []string{"localhost"}
		} else {
			tmpl.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}
		}
		der, _ := x509.CreateCertificate(rand.Reader, tmpl, ca, &key.PublicKey, caKey)
		keyDER, _ := x509.MarshalECPrivateKey(key)
		certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
		keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
		c, _ := tls.X509KeyPair(certPEM, keyPEM)
		return c, certPEM, keyPEM
	}
	p := &pki{dir: dir, pool: x509.NewCertPool()}
	p.pool.AddCert(ca)
	var certPEM, keyPEM []byte
	p.serverCert, certPEM, keyPEM = issue("localhost", true)
	p.client, _, _ = issue("feasibility-client", false)
	p.certFile, p.keyFile, p.caFile = filepath.Join(dir, "server.crt"), filepath.Join(dir, "server.key"), filepath.Join(dir, "ca.crt")
	os.WriteFile(p.certFile, certPEM, 0o600)
	os.WriteFile(p.keyFile, keyPEM, 0o600)
	os.WriteFile(p.caFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER}), 0o600)
	return p
}

// upstream is the harmless origin: it echoes request facts and streams on
// /slow until the client goes away.
func upstream() (string, func()) {
	mux := http.NewServeMux()
	mux.HandleFunc("/slow", func(w http.ResponseWriter, r *http.Request) {
		for i := 0; i < 30; i++ {
			select {
			case <-r.Context().Done():
				return
			case <-time.After(100 * time.Millisecond):
			}
			fmt.Fprintf(w, "chunk %d\n", i)
			http.NewResponseController(w).Flush()
		}
	})
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		n, _ := io.Copy(io.Discard, r.Body)
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Alt-Svc", `h3=":443"; ma=60`) // an upstream advertisement the edge must decide about
		json.NewEncoder(w).Encode(map[string]any{"path": r.URL.Path, "stream": r.Header.Get("X-Stream"), "body_bytes": n})
	})
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	srv := &http.Server{Handler: mux}
	go srv.Serve(ln)
	return ln.Addr().String(), func() { srv.Close() }
}

func freePort() string {
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	defer ln.Close()
	return ln.Addr().String()
}

type stack struct {
	name  string
	addr  string
	rec   *probe.Recorder
	close func()
}

func caddyStack(p *pki, up string, protocols []string) (*stack, error) {
	rec := probe.NewRecorder("caddy")
	name := fmt.Sprintf("caddy-%d", time.Now().UnixNano())
	probe.Register(name, rec)
	addr := freePort()
	cfg := map[string]any{
		"admin":   map[string]any{"disabled": true},
		"logging": map[string]any{"logs": map[string]any{"default": map[string]any{"level": "ERROR"}}},
		"storage": map[string]any{"module": "file_system", "root": filepath.Join(p.dir, "caddy-storage")},
		"apps": map[string]any{
			"tls": map[string]any{"certificates": map[string]any{"load_files": []any{map[string]any{"certificate": p.certFile, "key": p.keyFile, "tags": []any{"feasibility"}}}}},
			"http": map[string]any{"servers": map[string]any{"probe": map[string]any{
				"listen":              []any{addr},
				"protocols":           protocols,
				"read_header_timeout": "1s",
				"automatic_https":     map[string]any{"disable": true},
				"listener_wrappers":   []any{map[string]any{"wrapper": "sentry_raw_probe", "recorder": name}, map[string]any{"wrapper": "tls"}, map[string]any{"wrapper": "sentry_plain_probe", "recorder": name}},
				"tls_connection_policies": []any{map[string]any{
					"certificate_selection": map[string]any{"any_tag": []any{"feasibility"}},
					"client_authentication": map[string]any{"mode": "verify_if_given", "ca": map[string]any{"provider": "file", "pem_files": []any{p.caFile}}},
				}},
				"routes": []any{map[string]any{"handle": []any{
					map[string]any{"handler": "sentry_semantic_probe", "recorder": name},
					map[string]any{"handler": "reverse_proxy", "upstreams": []any{map[string]any{"dial": up}}, "flush_interval": -1},
				}}},
			}}},
		},
	}
	data, _ := json.Marshal(cfg)
	if err := caddy.Load(data, true); err != nil {
		return nil, err
	}
	return &stack{name: "caddy " + strings.Join(protocols, ","), addr: addr, rec: rec, close: func() { caddy.Stop() }}, nil
}

func stdlibStack(p *pki, up string, post bool) *stack {
	name := "stdlib"
	if post {
		name = "stdlib-post"
	}
	rec := probe.NewRecorder(name)
	upURL, _ := url.Parse("http://" + up)
	proxy := &httputil.ReverseProxy{Rewrite: func(pr *httputil.ProxyRequest) { pr.SetURL(upURL); pr.Out.Host = pr.In.Host }, FlushInterval: -1}
	srv := &http.Server{Handler: probe.Handler(rec, proxy), ReadHeaderTimeout: time.Second, Protocols: new(http.Protocols)}
	srv.Protocols.SetHTTP1(true)
	srv.Protocols.SetHTTP2(true)
	tlsCfg := &tls.Config{Certificates: []tls.Certificate{p.serverCert}, NextProtos: []string{"h2", "http/1.1"}, ClientAuth: tls.VerifyClientCertIfGiven, ClientCAs: p.pool, MinVersion: tls.VersionTLS12}
	raw, _ := net.Listen("tcp", "127.0.0.1:0")
	var ln net.Listener = probe.Listener{Listener: raw, R: rec, Layer: probe.PreTLS}
	ln = tls.NewListener(ln, tlsCfg)
	if post {
		ln = probe.Listener{Listener: ln, R: rec, Layer: probe.PostTLS}
		srv.Protocols.SetUnencryptedHTTP2(true)
		srv.ConnContext = probe.ConnContext
	}
	go srv.Serve(ln)
	return &stack{name: name, addr: raw.Addr().String(), rec: rec, close: func() { srv.Close() }}
}

// CaseResult is one case on one stack.
type CaseResult struct {
	Case   string          `json:"case"`
	Client map[string]any  `json:"client"`
	Conns  []probe.ConnObs `json:"connections"`
	Reqs   []probe.ReqObs  `json:"requests"`
}

func (s *stack) run(name string, fn func(s *stack) map[string]any) CaseResult {
	before, _ := s.rec.Snapshot()
	seen := map[string]bool{}
	for _, c := range before {
		seen[fmt.Sprintf("%d/%s", c.Conn, c.Layer)] = true
	}
	beforeReqs := 0
	_, rs := s.rec.Snapshot()
	beforeReqs = len(rs)
	client := fn(s)
	time.Sleep(1500 * time.Millisecond)
	conns, reqs := s.rec.Snapshot()
	out := CaseResult{Case: name, Client: client}
	for _, c := range conns {
		if !seen[fmt.Sprintf("%d/%s", c.Conn, c.Layer)] {
			c.AcceptedAt, c.ClosedAt = time.Time{}, time.Time{}
			out.Conns = append(out.Conns, c)
		}
	}
	out.Reqs = reqs[beforeReqs:]
	return out
}

// transport dials the stack's address but names the host localhost, so the
// Host header matches the certificate and TLS server name.
func transport(p *pki, s *stack, h2 bool) *http.Transport {
	tr := &http.Transport{TLSClientConfig: clientTLS(p, nil), ForceAttemptHTTP2: h2, MaxConnsPerHost: 1,
		DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, network, s.addr)
		}}
	if !h2 {
		tr.TLSClientConfig.NextProtos = []string{"http/1.1"}
	}
	return tr
}

func hostURL(s *stack, path string) string {
	_, port, _ := net.SplitHostPort(s.addr)
	return "https://localhost:" + port + path
}

func clientTLS(p *pki, alpn []string) *tls.Config {
	return &tls.Config{RootCAs: p.pool, ServerName: "localhost", NextProtos: alpn}
}

func h1OK(p *pki) func(s *stack) map[string]any {
	return func(s *stack) map[string]any {
		c, err := tls.Dial("tcp", s.addr, clientTLS(p, []string{"http/1.1"}))
		if err != nil {
			return map[string]any{"error": err.Error()}
		}
		defer c.Close()
		fmt.Fprintf(c, "POST /h1 HTTP/1.1\r\nHost: localhost\r\nX-Stream: h1\r\nContent-Length: 5\r\nConnection: close\r\n\r\nhello")
		resp, _ := io.ReadAll(c)
		return map[string]any{"alpn": c.ConnectionState().NegotiatedProtocol, "status_line": firstLine(resp), "alt_svc": header(resp, "Alt-Svc")}
	}
}

func h2Concurrent(p *pki, n int) func(s *stack) map[string]any {
	return func(s *stack) map[string]any {
		tr := transport(p, s, true)
		defer tr.CloseIdleConnections()
		client := &http.Client{Transport: tr, Timeout: 20 * time.Second}
		var wg sync.WaitGroup
		var mu sync.Mutex
		mismatches, protos, errs := 0, map[string]int{}, 0
		sample := ""
		for i := 0; i < n; i++ {
			wg.Add(1)
			go func(i int) {
				defer wg.Done()
				tag := fmt.Sprintf("s%03d", i)
				req, _ := http.NewRequest("POST", hostURL(s, "/h2"), strings.NewReader(strings.Repeat("x", i)))
				req.Header.Set("X-Stream", tag)
				resp, err := client.Do(req)
				mu.Lock()
				defer mu.Unlock()
				if err != nil {
					errs++
					return
				}
				defer resp.Body.Close()
				var body struct {
					Stream    string `json:"stream"`
					BodyBytes int    `json:"body_bytes"`
				}
				raw, _ := io.ReadAll(resp.Body)
				json.Unmarshal(raw, &body)
				protos[resp.Proto]++
				if body.Stream != tag || body.BodyBytes != i {
					mismatches++
					if sample == "" {
						sample = fmt.Sprintf("status %d body %.120q", resp.StatusCode, raw)
					}
				}
			}(i)
		}
		wg.Wait()
		return map[string]any{"streams": n, "protos": protos, "mismatched_responses": mismatches, "errors": errs, "first_mismatch": sample}
	}
}

func h1Malformed(p *pki) func(s *stack) map[string]any {
	return func(s *stack) map[string]any {
		c, err := tls.Dial("tcp", s.addr, clientTLS(p, []string{"http/1.1"}))
		if err != nil {
			return map[string]any{"error": err.Error()}
		}
		defer c.Close()
		c.Write([]byte("GET /\x00bad HTTP/9.9\r\nHost localhost\r\n\r\n"))
		c.SetReadDeadline(time.Now().Add(2 * time.Second))
		resp, _ := io.ReadAll(c)
		return map[string]any{"status_line": firstLine(resp)}
	}
}

func h2Malformed(p *pki) func(s *stack) map[string]any {
	return func(s *stack) map[string]any {
		c, err := tls.Dial("tcp", s.addr, clientTLS(p, []string{"h2"}))
		if err != nil {
			return map[string]any{"error": err.Error()}
		}
		defer c.Close()
		var buf bytes.Buffer
		buf.WriteString("PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n")
		frame := func(typ byte, flags byte, stream uint32, payload []byte) {
			var h [9]byte
			h[0], h[1], h[2] = byte(len(payload)>>16), byte(len(payload)>>8), byte(len(payload))
			h[3], h[4] = typ, flags
			binary.BigEndian.PutUint32(h[5:], stream)
			buf.Write(h[:])
			buf.Write(payload)
		}
		frame(0x4, 0, 0, nil)                                  // SETTINGS
		frame(0x1, 0x4|0x1, 0, []byte{0x82, 0x86, 0x84, 0x41}) // HEADERS on stream 0: a protocol error
		c.Write(buf.Bytes())
		c.SetReadDeadline(time.Now().Add(2 * time.Second))
		resp, _ := io.ReadAll(c)
		goaway := false
		for i := 0; i+9 <= len(resp); {
			l := int(resp[i])<<16 | int(resp[i+1])<<8 | int(resp[i+2])
			if resp[i+3] == 0x7 {
				goaway = true
			}
			i += 9 + l
		}
		return map[string]any{"alpn": c.ConnectionState().NegotiatedProtocol, "server_bytes": len(resp), "goaway_received": goaway}
	}
}

func plaintextToTLS() func(s *stack) map[string]any {
	return func(s *stack) map[string]any {
		c, err := net.Dial("tcp", s.addr)
		if err != nil {
			return map[string]any{"error": err.Error()}
		}
		defer c.Close()
		c.Write([]byte("GET / HTTP/1.1\r\nHost: localhost\r\n\r\n"))
		c.SetReadDeadline(time.Now().Add(2 * time.Second))
		resp, _ := io.ReadAll(c)
		return map[string]any{"status_line": firstLine(resp)}
	}
}

func oldTLS(p *pki) func(s *stack) map[string]any {
	return func(s *stack) map[string]any {
		cfg := clientTLS(p, nil)
		cfg.MinVersion, cfg.MaxVersion = tls.VersionTLS10, tls.VersionTLS11
		c, err := tls.Dial("tcp", s.addr, cfg)
		if err == nil {
			c.Close()
			return map[string]any{"handshake": "completed"}
		}
		return map[string]any{"handshake": "failed", "error": classifyClient(err)}
	}
}

func untrustedClient(p *pki, present bool) func(s *stack) map[string]any {
	return func(s *stack) map[string]any {
		cfg := clientTLS(p, []string{"http/1.1"})
		if present {
			cfg.Certificates = []tls.Certificate{p.client}
		}
		c, err := tls.Dial("tcp", s.addr, cfg)
		if err != nil {
			return map[string]any{"handshake": "failed", "error": classifyClient(err)}
		}
		defer c.Close()
		fmt.Fprintf(c, "GET /cert HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
		resp, _ := io.ReadAll(c)
		return map[string]any{"status_line": firstLine(resp), "client_certificate_sent": present}
	}
}

func halfClose(p *pki) func(s *stack) map[string]any {
	return func(s *stack) map[string]any {
		c, err := tls.Dial("tcp", s.addr, clientTLS(p, []string{"http/1.1"}))
		if err != nil {
			return map[string]any{"error": err.Error()}
		}
		defer c.Close()
		fmt.Fprintf(c, "GET /half HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
		c.CloseWrite()
		c.SetReadDeadline(time.Now().Add(3 * time.Second))
		resp, _ := io.ReadAll(c)
		return map[string]any{"status_line": firstLine(resp), "response_bytes": len(resp)}
	}
}

func slowHeaders(p *pki) func(s *stack) map[string]any {
	return func(s *stack) map[string]any {
		c, err := tls.Dial("tcp", s.addr, clientTLS(p, []string{"http/1.1"}))
		if err != nil {
			return map[string]any{"error": err.Error()}
		}
		defer c.Close()
		start := time.Now()
		c.Write([]byte("GET /slowloris HTTP/1.1\r\nHost: localhost\r\n"))
		c.SetReadDeadline(time.Now().Add(5 * time.Second))
		resp, _ := io.ReadAll(c)
		return map[string]any{"closed_after_ms": time.Since(start).Milliseconds(), "status_line": firstLine(resp)}
	}
}

func cancelH2(p *pki) func(s *stack) map[string]any {
	return func(s *stack) map[string]any {
		tr := transport(p, s, true)
		defer tr.CloseIdleConnections()
		ctx, cancel := context.WithCancel(context.Background())
		req, _ := http.NewRequestWithContext(ctx, "GET", hostURL(s, "/slow"), nil)
		resp, err := (&http.Client{Transport: tr}).Do(req)
		if err != nil {
			cancel()
			return map[string]any{"error": err.Error()}
		}
		buf := make([]byte, 16)
		io.ReadFull(resp.Body, buf)
		cancel()
		resp.Body.Close()
		time.Sleep(3500 * time.Millisecond) // let the canceled handler finish and record
		return map[string]any{"proto": resp.Proto, "canceled_after_first_chunk": true}
	}
}

func overhead(p *pki, n int, h2 bool) func(s *stack) map[string]any {
	return func(s *stack) map[string]any {
		tr := transport(p, s, h2)
		defer tr.CloseIdleConnections()
		client := &http.Client{Transport: tr}
		var durs []time.Duration
		for i := 0; i < n; i++ {
			start := time.Now()
			resp, err := client.Get(hostURL(s, "/overhead"))
			if err != nil {
				return map[string]any{"error": err.Error()}
			}
			io.Copy(io.Discard, resp.Body)
			resp.Body.Close()
			durs = append(durs, time.Since(start))
		}
		sort.Slice(durs, func(i, j int) bool { return durs[i] < durs[j] })
		return map[string]any{"requests": n, "p50_us": durs[n/2].Microseconds(), "p95_us": durs[n*95/100].Microseconds(), "max_us": durs[n-1].Microseconds()}
	}
}

// sniMismatch sends a request whose Host (an IP literal) differs from the
// TLS server name.
func sniMismatch(p *pki) func(s *stack) map[string]any {
	return func(s *stack) map[string]any {
		tr := &http.Transport{TLSClientConfig: clientTLS(p, []string{"http/1.1"})}
		defer tr.CloseIdleConnections()
		resp, err := (&http.Client{Transport: tr}).Get("https://" + s.addr + "/sni")
		if err != nil {
			return map[string]any{"error": err.Error()}
		}
		resp.Body.Close()
		return map[string]any{"status": resp.StatusCode}
	}
}

func classifyClient(err error) string {
	msg := err.Error()
	for _, k := range []string{"protocol version not supported", "handshake failure", "bad certificate", "certificate required", "unknown certificate authority"} {
		if strings.Contains(msg, k) {
			return k
		}
	}
	return msg
}

func firstLine(b []byte) string {
	if i := bytes.IndexByte(b, '\n'); i >= 0 {
		return strings.TrimSpace(string(b[:i]))
	}
	if len(b) > 64 {
		b = b[:64]
	}
	return strings.TrimSpace(string(b))
}

func header(resp []byte, name string) string {
	for _, line := range strings.Split(string(resp), "\r\n") {
		if strings.HasPrefix(strings.ToLower(line), strings.ToLower(name)+":") {
			return strings.TrimSpace(line[len(name)+1:])
		}
		if line == "" {
			break
		}
	}
	return ""
}

func main() {
	out := flag.String("out", "", "write the JSON report here (default stdout)")
	flag.Parse()
	dir, _ := os.MkdirTemp("", "sentry-feasibility-")
	defer os.RemoveAll(dir)
	p := newPKI(dir)
	up, stopUp := upstream()
	defer stopUp()

	report := map[string]any{
		"format":     "drost.sentry.e02-capture-feasibility.v1",
		"go_version": runtime.Version(),
		"goos":       runtime.GOOS + "/" + runtime.GOARCH,
		"caddy":      "github.com/caddyserver/caddy/v2 v2.11.7",
		"started_at": time.Now().UTC().Format(time.RFC3339),
	}
	cases := []struct {
		name string
		fn   func(s *stack) map[string]any
	}{
		{"h1_valid", h1OK(p)},
		{"h2_50_concurrent_streams", h2Concurrent(p, 50)},
		{"h1_malformed_request", h1Malformed(p)},
		{"h2_malformed_frames", h2Malformed(p)},
		{"plaintext_to_tls_port", plaintextToTLS()},
		{"tls_version_too_old", oldTLS(p)},
		{"client_certificate_presented", untrustedClient(p, true)},
		{"no_client_certificate", untrustedClient(p, false)},
		{"tcp_half_close_after_request", halfClose(p)},
		{"slow_request_headers", slowHeaders(p)},
		{"h2_client_cancel_mid_stream", cancelH2(p)},
		{"overhead_h1_200", overhead(p, 200, false)},
		{"overhead_h2_200", overhead(p, 200, true)},
		{"sni_host_mismatch_ip_literal", sniMismatch(p)},
	}
	stacks := map[string][]CaseResult{}
	runAll := func(s *stack) {
		for _, c := range cases {
			stacks[s.name] = append(stacks[s.name], s.run(c.name, c.fn))
		}
		s.close()
	}
	runAll(stdlibStack(p, up, false))
	runAll(stdlibStack(p, up, true))
	if s, err := caddyStack(p, up, []string{"h1", "h2"}); err != nil {
		report["caddy_error"] = err.Error()
	} else {
		runAll(s)
	}
	// HTTP/3 boundary: the same Caddy server with h3 enabled advertises it.
	if s, err := caddyStack(p, up, []string{"h1", "h2", "h3"}); err != nil {
		report["caddy_h3_error"] = err.Error()
	} else {
		stacks[s.name] = append(stacks[s.name], s.run("h1_valid_with_h3_enabled", h1OK(p)))
		s.close()
	}
	report["stacks"] = stacks
	report["finished_at"] = time.Now().UTC().Format(time.RFC3339)
	data, _ := json.MarshalIndent(report, "", "  ")
	if *out != "" {
		os.WriteFile(*out, append(data, '\n'), 0o644)
		return
	}
	os.Stdout.Write(append(data, '\n'))
}
