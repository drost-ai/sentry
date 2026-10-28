package restorepath

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/drost-ai/sentry/internal/tlsfiles"
)

func writeCert(t *testing.T, dir, name string, ca *x509.Certificate, caKey *ecdsa.PrivateKey) (*x509.Certificate, *ecdsa.PrivateKey) {
	t.Helper()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: name}, DNSNames: []string{name},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth}, BasicConstraintsValid: true, IsCA: ca == nil}
	parent, signer := tmpl, key
	if ca != nil {
		parent, signer = ca, caKey
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, parent, &key.PublicKey, signer)
	if err != nil {
		t.Fatal(err)
	}
	cert, _ := x509.ParseCertificate(der)
	os.WriteFile(filepath.Join(dir, name+".crt"), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o644)
	kd, _ := x509.MarshalECPrivateKey(key)
	os.WriteFile(filepath.Join(dir, name+".key"), pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: kd}), 0o600)
	return cert, key
}

func upstream(t *testing.T) *httptest.Server {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/stream":
			w.Header().Set("Content-Type", "text/event-stream")
			for i := 0; i < 3; i++ {
				fmt.Fprintf(w, "data: %d\n\n", i)
				w.(http.Flusher).Flush()
				time.Sleep(50 * time.Millisecond)
			}
		case "/upgrade":
			c, rw, _ := w.(http.Hijacker).Hijack()
			defer c.Close()
			rw.WriteString("HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: echo\r\n\r\n")
			rw.Flush()
			line, _ := rw.ReadString('\n')
			rw.WriteString("echo " + line)
			rw.Flush()
		default:
			body, _ := io.ReadAll(r.Body)
			json.NewEncoder(w).Encode(map[string]string{"host": r.Host, "xff": r.Header.Get("X-Forwarded-For"), "proto": r.Header.Get("X-Forwarded-Proto"),
				"query": r.URL.RawQuery, "body": string(body), "cookie": r.Header.Get("Cookie")})
		}
	}))
	t.Cleanup(srv.Close)
	return srv
}

func start(t *testing.T, mutate func(*Config)) (*Server, string) {
	t.Helper()
	dir := t.TempDir()
	writeCert(t, dir, "server", nil, nil)
	up := upstream(t)
	cfg := &Config{Format: ConfigFormat, Installation: "acme", Target: "web", Listen: "127.0.0.1:0", HealthListen: "127.0.0.1:0",
		AllowedPeers: []string{"127.0.0.1/32"}, TLS: tlsfiles.Config{CertFile: "server.crt", KeyFile: "server.key"}, Upstream: up.URL}
	if mutate != nil {
		mutate(cfg)
	}
	data, _ := json.Marshal(cfg)
	path := filepath.Join(dir, "restoration.json")
	os.WriteFile(path, data, 0o600)
	loaded, err := LoadConfig(path)
	if err != nil {
		t.Fatal(err)
	}
	s, err := New(loaded, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	return s, dir
}

func client(addr string, certs ...tls.Certificate) *http.Client {
	return &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{
		TLSClientConfig: &tls.Config{InsecureSkipVerify: true, Certificates: certs}, //nolint:gosec
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "tcp", addr)
		},
		ForceAttemptHTTP2: true,
	}}
}

func TestForwardsLikeTheGateway(t *testing.T) {
	s, _ := start(t, nil)
	c := client(s.Addr().String())
	req, _ := http.NewRequest("POST", "https://app.example.test:8443/api/x?a=1;b=%zz", strings.NewReader("payload"))
	req.Header.Set("Cookie", "session=abc")
	req.Header.Set("X-Forwarded-For", "203.0.113.9")
	resp, err := c.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var got map[string]string
	json.NewDecoder(resp.Body).Decode(&got)
	if got["host"] != "app.example.test:8443" || got["proto"] != "https" || got["xff"] != "127.0.0.1" ||
		got["query"] != "a=1;b=%zz" || got["body"] != "payload" || got["cookie"] != "session=abc" {
		t.Fatalf("forwarded %v", got)
	}
	if resp.ProtoMajor != 2 {
		t.Fatalf("HTTP/2 not negotiated: %s", resp.Proto)
	}
}

func TestStreamsAndUpgrades(t *testing.T) {
	s, _ := start(t, nil)
	c := client(s.Addr().String())
	resp, err := c.Get("https://app.example.test/stream")
	if err != nil {
		t.Fatal(err)
	}
	r := bufio.NewReader(resp.Body)
	first, _ := r.ReadString('\n')
	if first != "data: 0\n" {
		t.Fatalf("stream %q", first)
	}
	resp.Body.Close()

	conn, err := tls.Dial("tcp", s.Addr().String(), &tls.Config{InsecureSkipVerify: true, NextProtos: []string{"http/1.1"}}) //nolint:gosec
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	io.WriteString(conn, "GET /upgrade HTTP/1.1\r\nHost: app.example.test\r\nConnection: Upgrade\r\nUpgrade: echo\r\n\r\n")
	br := bufio.NewReader(conn)
	status, _ := br.ReadString('\n')
	if !strings.Contains(status, "101") {
		t.Fatalf("upgrade status %q", status)
	}
	for {
		l, _ := br.ReadString('\n')
		if l == "\r\n" || l == "" {
			break
		}
	}
	io.WriteString(conn, "ping\n")
	if l, _ := br.ReadString('\n'); l != "echo ping\n" {
		t.Fatalf("upgraded stream %q", l)
	}
}

func TestRefusesPeersOtherThanTheFrontDoor(t *testing.T) {
	s, _ := start(t, func(c *Config) { c.AllowedPeers = []string{"10.213.0.10/32"} })
	_, err := client(s.Addr().String()).Get("https://app.example.test/")
	if err == nil || s.Refused.Load() == 0 {
		t.Fatalf("peer outside the allow list was served: %v", err)
	}
}

func TestRequiredClientCertificate(t *testing.T) {
	dir := t.TempDir()
	ca, caKey := writeCert(t, dir, "client-ca", nil, nil)
	writeCert(t, dir, "client", ca, caKey)
	s, sdir := start(t, func(c *Config) {
		c.TLS.ClientAuth, c.TLS.ClientCAFile = "require", filepath.Join(dir, "client-ca.crt")
	})
	_ = sdir
	if _, err := client(s.Addr().String()).Get("https://app.example.test/"); err == nil {
		t.Fatal("served a client without a certificate")
	}
	cert, err := tls.LoadX509KeyPair(filepath.Join(dir, "client.crt"), filepath.Join(dir, "client.key"))
	if err != nil {
		t.Fatal(err)
	}
	resp, err := client(s.Addr().String(), cert).Get("https://app.example.test/")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
}

func TestConfigValidation(t *testing.T) {
	base := Config{Format: ConfigFormat, Installation: "acme", Target: "web", Listen: ":9443", HealthListen: "127.0.0.1:9444",
		AllowedPeers: []string{"10.0.0.10/32"}, TLS: tlsfiles.Config{CertFile: "a", KeyFile: "b"}, Upstream: "http://gitea:3000"}
	if err := base.Validate(); err != nil {
		t.Fatal(err)
	}
	for name, mutate := range map[string]func(*Config){
		"no peers":           func(c *Config) { c.AllowedPeers = nil },
		"https upstream":     func(c *Config) { c.Upstream = "https://gitea:3000" },
		"upstream path":      func(c *Config) { c.Upstream = "http://gitea:3000/sub" },
		"ca without auth":    func(c *Config) { c.TLS.ClientCAFile = "ca.pem" },
		"require without ca": func(c *Config) { c.TLS.ClientAuth = "require" },
		"bad format":         func(c *Config) { c.Format = "x" },
	} {
		c := base
		mutate(&c)
		if c.Validate() == nil {
			t.Errorf("%s accepted", name)
		}
	}
}
