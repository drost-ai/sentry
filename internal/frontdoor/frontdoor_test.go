package frontdoor

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"math/big"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/drost-ai/sentry/internal/emergency"
	"github.com/drost-ai/sentry/internal/gateway/listener"
)

// fakeGateway reads a PROXY v2 header and answers "gw <asserted source>"
// once per connection, then echoes.
func fakeGateway(t *testing.T) net.Listener {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				res, err := listener.ReadProxyV2(c, 512)
				if err != nil {
					io.WriteString(c, "gw bad-header\n")
					return
				}
				io.WriteString(c, "gw "+res.Source.String()+"\n")
				io.Copy(c, c)
			}()
		}
	}()
	t.Cleanup(func() { ln.Close() })
	return ln
}

type certPair struct {
	cert tls.Certificate
	der  []byte
	pool *x509.CertPool
}

func selfSigned(t *testing.T, cn string) certPair {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: cn}, DNSNames: []string{cn},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth}}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	leaf, _ := x509.ParseCertificate(der)
	pool := x509.NewCertPool()
	pool.AddCert(leaf)
	return certPair{cert: tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key, Leaf: leaf}, der: der, pool: pool}
}

func (c certPair) sha() string {
	s := sha256.Sum256(c.der)
	return hex.EncodeToString(s[:])
}

// fakeDestination is a TLS server answering "rs\n" then echoing.
func fakeDestination(t *testing.T, server certPair, clientCAs *x509.CertPool, maxVersion uint16) net.Listener {
	t.Helper()
	cfg := &tls.Config{Certificates: []tls.Certificate{server.cert}, MaxVersion: maxVersion}
	if clientCAs != nil {
		cfg.ClientCAs, cfg.ClientAuth = clientCAs, tls.RequireAndVerifyClientCert
	}
	ln, err := tls.Listen("tcp", "127.0.0.1:0", cfg)
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				if err := c.(*tls.Conn).Handshake(); err != nil {
					return
				}
				io.WriteString(c, "rs\n")
				io.Copy(c, c)
			}()
		}
	}()
	t.Cleanup(func() { ln.Close() })
	return ln
}

type harness struct {
	t        *testing.T
	dir      string
	cfgPath  string
	operator *emergency.Signer
	srv      *Server
	destCert certPair
}

// holdMS is the harness front door's hold time (no holding unless a test
// sets it).
var holdMS = -1

func newHarness(t *testing.T, clientAuth string, gateways ...string) *harness {
	t.Helper()
	dir := t.TempDir()
	op, err := emergency.GenerateKey(emergency.RoleOperator, filepath.Join(dir, "operator.key"))
	if err != nil {
		t.Fatal(err)
	}
	pub, _ := json.Marshal(op.Public())
	os.WriteFile(filepath.Join(dir, "operator.pub"), pub, 0o644)
	if _, err := emergency.GenerateKey(emergency.RoleFrontDoor, filepath.Join(dir, "frontdoor.key")); err != nil {
		t.Fatal(err)
	}
	dest := selfSigned(t, "app.example.test")
	var clientCAs *x509.CertPool
	if clientAuth == "require" {
		clientCAs = selfSigned(t, "client-ca").pool
	}
	destLn := fakeDestination(t, dest, clientCAs, 0)
	var gws []Backend
	for i, g := range gateways {
		gws = append(gws, Backend{Name: "gw-" + string(rune('a'+i)), Addr: g, Weight: 100})
	}
	cfg := Config{Format: ConfigFormat, Installation: "acme", Target: "web", Listeners: []ListenerConfig{{ID: "public", Listen: "127.0.0.1:0"}},
		Gateways: gws, Destination: Destination{ID: "restoration", Addr: destLn.Addr().String(), ClientAuth: clientAuth},
		OperatorKeyFiles: []string{"operator.pub"}, ReceiptKeyFile: "frontdoor.key", StateDir: "state", ControlListen: "127.0.0.1:0", HoldMS: holdMS}
	data, _ := json.Marshal(cfg)
	h := &harness{t: t, dir: dir, cfgPath: filepath.Join(dir, "frontdoor.json"), operator: op, destCert: dest}
	os.WriteFile(h.cfgPath, data, 0o600)
	h.start()
	return h
}

func (h *harness) start() {
	h.t.Helper()
	cfg, err := LoadConfig(h.cfgPath)
	if err != nil {
		h.t.Fatal(err)
	}
	srv, err := New(cfg, nil)
	if err != nil {
		h.t.Fatal(err)
	}
	if err := srv.Start(); err != nil {
		h.t.Fatal(err)
	}
	h.srv = srv
	liveServer.Store(srv)
	h.t.Cleanup(func() { srv.Close() })
}

func (h *harness) restart() {
	h.t.Helper()
	h.srv.Close()
	// Rebind the client listener to a fresh port.
	h.start()
}

func (h *harness) activation(gen uint64, id string, mutate func(*emergency.Activation)) string {
	h.t.Helper()
	now := time.Now().UTC()
	a := emergency.Activation{Installation: "acme", Target: "web", RestorationID: id, Generation: gen, Destination: "restoration",
		ClientAuth: h.srv.cfg.Destination.ClientAuth, CertSHA256: h.destCert.sha(), Reason: "gateway crash loop", IssuedAt: now, ExpiresAt: now.Add(10 * time.Minute), KeyID: h.operator.KeyID}
	if mutate != nil {
		mutate(&a)
	}
	tok, err := h.operator.Sign(emergency.ActivationPrefix, a)
	if err != nil {
		h.t.Fatal(err)
	}
	return tok
}

func (h *harness) retirement(gen uint64, id string) string {
	h.t.Helper()
	tok, err := h.operator.Sign(emergency.RetirementPrefix, emergency.Retirement{Installation: "acme", Target: "web", RestorationID: id, Generation: gen, RetiredAt: time.Now().UTC(), KeyID: h.operator.KeyID})
	if err != nil {
		h.t.Fatal(err)
	}
	return tok
}

// dial connects through the front door and returns the first line.
func (h *harness) dial() (net.Conn, string) {
	h.t.Helper()
	c, err := net.Dial("tcp", h.srv.ListenerAddrs()[0].String())
	if err != nil {
		h.t.Fatal(err)
	}
	c.SetReadDeadline(time.Now().Add(3 * time.Second))
	if strings.HasPrefix(h.srv.Status(context.Background(), false).Mode, "restoration") {
		// A TLS destination: the client speaks TLS end to end.
		tc := tls.Client(c, &tls.Config{InsecureSkipVerify: true}) //nolint:gosec
		line, err := bufio.NewReader(tc).ReadString('\n')
		if err != nil {
			return tc, "closed"
		}
		return tc, strings.TrimSpace(line)
	}
	line, err := bufio.NewReader(c).ReadString('\n')
	if err != nil {
		return c, "closed"
	}
	return c, strings.TrimSpace(line)
}

func (h *harness) receiptVerifier() *emergency.Verifier {
	v, err := emergency.NewVerifier(emergency.RoleFrontDoor, h.srv.Signer().Public())
	if err != nil {
		h.t.Fatal(err)
	}
	return v
}

func TestNormalPathSendsActualSourceInProxyV2(t *testing.T) {
	gw := fakeGateway(t)
	h := newHarness(t, "none", gw.Addr().String())
	c, line := h.dial()
	defer c.Close()
	if line != "gw "+c.LocalAddr().String() {
		t.Fatalf("gateway saw %q, client is %s", line, c.LocalAddr())
	}
	if h.srv.Stats.ToGateway.Load() != 1 {
		t.Fatalf("to_gateway = %d", h.srv.Stats.ToGateway.Load())
	}
}

func TestGatewayFailoverAndNoRoute(t *testing.T) {
	gw := fakeGateway(t)
	dead, _ := net.Listen("tcp", "127.0.0.1:0")
	deadAddr := dead.Addr().String()
	dead.Close()
	h := newHarness(t, "none", deadAddr, gw.Addr().String())
	for i := 0; i < 3; i++ {
		c, line := h.dial()
		c.Close()
		if !strings.HasPrefix(line, "gw 127.0.0.1:") {
			t.Fatalf("attempt %d: %q", i, line)
		}
	}
	gw.Close()
	c, line := h.dial()
	c.Close()
	if line != "closed" || h.srv.Stats.Unavailable.Load() == 0 {
		t.Fatalf("no route: %q unavailable=%d", line, h.srv.Stats.Unavailable.Load())
	}
	// Connections closed for want of a route are neither captured nor
	// served: the audit log counts them (at the latest at shutdown).
	h.srv.Close()
	file, _ := os.ReadFile(filepath.Join(h.dir, "state", "audit.jsonl"))
	entries, err := h.receiptVerifier().VerifyChain(bytes.Split(bytes.TrimSuffix(file, []byte("\n")), []byte("\n")), "")
	if err != nil {
		t.Fatal(err)
	}
	last := entries[len(entries)-1]
	var d struct {
		Closed  int    `json:"connections_closed"`
		LastErr string `json:"last_error"`
	}
	json.Unmarshal(last.Detail, &d)
	if last.Kind != emergency.AuditRouteUnavailable || d.Closed != 1 || !strings.HasPrefix(d.LastErr, "gw-") {
		t.Fatalf("route_unavailable entry %s %s", last.Kind, last.Detail)
	}
}

func TestActivationRetirementAndRestart(t *testing.T) {
	gw := fakeGateway(t)
	h := newHarness(t, "none", gw.Addr().String())
	ctx := context.Background()
	gwConn, _ := h.dial()
	defer gwConn.Close()

	id := emergency.NewRestorationID()
	act := h.activation(1, id, nil)
	if _, err := h.srv.Activate(ctx, act); err != nil {
		t.Fatal(err)
	}
	if _, err := h.srv.Activate(ctx, act); err != nil {
		t.Fatalf("same activation again: %v", err)
	}
	if _, err := h.srv.Activate(ctx, h.activation(2, emergency.NewRestorationID(), nil)); !errors.Is(err, ErrConflict) {
		t.Fatalf("second activation while open: %v", err)
	}
	rs, line := h.dial()
	if line != "rs" {
		t.Fatalf("restoration path answered %q", line)
	}
	// An established gateway connection is not moved.
	gwConn.Write([]byte("still-gw\n"))
	if l, _ := bufio.NewReader(gwConn).ReadString('\n'); l != "still-gw\n" {
		t.Fatalf("gateway connection: %q", l)
	}

	receipt, err := h.srv.Retire(h.retirement(1, id))
	if err != nil {
		t.Fatal(err)
	}
	var cl emergency.Closure
	if err := h.receiptVerifier().Open(emergency.ClosurePrefix, receipt, &cl); err != nil {
		t.Fatal(err)
	}
	if cl.Cause != emergency.CauseRetired || cl.ConnectionsClosed != 1 || cl.RestorationID != id || cl.Generation != 1 {
		t.Fatalf("closure %+v", cl)
	}
	rs.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, err := rs.Read(make([]byte, 8)); err == nil {
		t.Fatal("established restoration connection survived retirement")
	}
	if again, err := h.srv.Retire(h.retirement(1, id)); err != nil || again != receipt {
		t.Fatalf("repeated retirement: %v same=%v", err, again == receipt)
	}
	if _, err := h.srv.Activate(ctx, act); !errors.Is(err, ErrRefused) {
		t.Fatalf("stale activation after retirement: %v", err)
	}
	c, line := h.dial()
	c.Close()
	if !strings.HasPrefix(line, "gw ") {
		t.Fatalf("after retirement: %q", line)
	}

	h.restart()
	if _, err := h.srv.Activate(ctx, act); !errors.Is(err, ErrRefused) {
		t.Fatalf("stale activation after restart: %v", err)
	}
	if _, err := h.srv.Activate(ctx, h.activation(2, id, nil)); !errors.Is(err, ErrRefused) {
		t.Fatalf("reused restoration id: %v", err)
	}
	if _, err := h.srv.Activate(ctx, h.activation(2, emergency.NewRestorationID(), nil)); err != nil {
		t.Fatalf("next generation after restart: %v", err)
	}
}

func TestActiveRestorationResumesAndExpiresAcrossRestart(t *testing.T) {
	gw := fakeGateway(t)
	h := newHarness(t, "none", gw.Addr().String())
	ctx := context.Background()
	if _, err := h.srv.Activate(ctx, h.activation(1, emergency.NewRestorationID(), nil)); err != nil {
		t.Fatal(err)
	}
	h.restart()
	if st := h.srv.Status(ctx, false); st.Mode != "restoration" || st.Active == nil || st.Active.Generation != 1 {
		t.Fatalf("not resumed: %+v", st)
	}
	// An activation that expires while the front door is stopped closes at
	// start with cause expired.
	id := emergency.NewRestorationID()
	h.srv.Retire(h.retirement(1, h.srv.Status(ctx, false).Active.RestorationID))
	short := h.activation(2, id, func(a *emergency.Activation) {
		a.IssuedAt = time.Now().Add(-58 * time.Second)
		a.ExpiresAt = a.IssuedAt.Add(60 * time.Second)
	})
	if _, err := h.srv.Activate(ctx, short); err != nil {
		t.Fatal(err)
	}
	h.srv.Close()
	time.Sleep(2500 * time.Millisecond)
	h.start()
	if st := h.srv.Status(ctx, false); st.Mode != "sentry" || st.RetiredThrough != 2 {
		t.Fatalf("expired activation resumed: %+v", st)
	}
	resp := controlGet(t, h, "/v1/receipts/"+id)
	var cl emergency.Closure
	if err := h.receiptVerifier().Open(emergency.ClosurePrefix, resp["receipt"].(string), &cl); err != nil || cl.Cause != emergency.CauseExpired {
		t.Fatalf("expiry receipt %+v %v", cl, err)
	}
	if _, err := h.srv.Activate(ctx, short); !errors.Is(err, ErrRefused) {
		t.Fatalf("expired activation accepted: %v", err)
	}
}

func TestExpiryClosesEstablishedConnections(t *testing.T) {
	gw := fakeGateway(t)
	h := newHarness(t, "none", gw.Addr().String())
	id := emergency.NewRestorationID()
	short := h.activation(1, id, func(a *emergency.Activation) {
		a.IssuedAt = time.Now().Add(-59 * time.Second)
		a.ExpiresAt = a.IssuedAt.Add(60 * time.Second)
	})
	if _, err := h.srv.Activate(context.Background(), short); err != nil {
		t.Fatal(err)
	}
	c, line := h.dial()
	if line != "rs" {
		t.Fatalf("restoration: %q", line)
	}
	c.SetReadDeadline(time.Now().Add(3 * time.Second))
	if _, err := c.Read(make([]byte, 8)); err == nil || errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("connection not closed at expiry: %v", err)
	}
	if st := h.srv.Status(context.Background(), false); st.Mode != "sentry" || st.RetiredThrough != 1 {
		t.Fatalf("after expiry: %+v", st)
	}
}

func TestActivationBindings(t *testing.T) {
	gw := fakeGateway(t)
	h := newHarness(t, "none", gw.Addr().String())
	ctx := context.Background()
	other, _ := emergency.GenerateKey(emergency.RoleOperator, filepath.Join(h.dir, "other.key"))
	cases := map[string]string{
		"other installation": h.activation(1, emergency.NewRestorationID(), func(a *emergency.Activation) { a.Installation = "other" }),
		"other destination":  h.activation(1, emergency.NewRestorationID(), func(a *emergency.Activation) { a.Destination = "elsewhere" }),
		"weaker auth":        h.activation(1, emergency.NewRestorationID(), func(a *emergency.Activation) { a.ClientAuth = "require" }),
		"other certificate":  h.activation(1, emergency.NewRestorationID(), func(a *emergency.Activation) { a.CertSHA256 = strings.Repeat("ab", 32) }),
		"too long":           h.activation(1, emergency.NewRestorationID(), func(a *emergency.Activation) { a.ExpiresAt = a.IssuedAt.Add(5 * time.Hour) }),
		"expired": h.activation(1, emergency.NewRestorationID(), func(a *emergency.Activation) {
			a.IssuedAt = time.Now().Add(-2 * time.Hour)
			a.ExpiresAt = a.IssuedAt.Add(time.Hour)
		}),
	}
	tok, _ := other.Sign(emergency.ActivationPrefix, emergency.Activation{Installation: "acme", Target: "web", RestorationID: emergency.NewRestorationID(), Generation: 1,
		Destination: "restoration", ClientAuth: "none", CertSHA256: h.destCert.sha(), Reason: "x", IssuedAt: time.Now(), ExpiresAt: time.Now().Add(time.Hour), KeyID: other.KeyID})
	cases["untrusted key"] = tok
	cases["E02 token"] = "dsea1.e30.AAAA"
	for name, tok := range cases {
		if _, err := h.srv.Activate(ctx, tok); !errors.Is(err, ErrRefused) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if st := h.srv.Status(ctx, false); st.Mode != "sentry" {
		t.Fatalf("path opened: %+v", st)
	}
}

func TestRequiredClientAuthIsCheckedAtTheDestination(t *testing.T) {
	gw := fakeGateway(t)
	h := newHarness(t, "require", gw.Addr().String())
	if _, err := h.srv.Activate(context.Background(), h.activation(1, emergency.NewRestorationID(), nil)); err != nil {
		t.Fatalf("require enforced by destination: %v", err)
	}
	// A destination that does not enforce client certificates although the
	// configuration declares require is refused.
	weak := fakeDestination(t, h.destCert, nil, 0)
	h.srv.cfg.Destination.Addr = weak.Addr().String()
	if _, err := ProbeDestination(context.Background(), weak.Addr().String(), "require", time.Second); err == nil {
		t.Fatal("probe accepted a destination without client authentication")
	}
	// TLS 1.2 refuses in the handshake; the certificate is still observed.
	strict12 := fakeDestination(t, h.destCert, selfSigned(t, "ca").pool, tls.VersionTLS12)
	if fp, err := ProbeDestination(context.Background(), strict12.Addr().String(), "require", time.Second); err != nil || fp != h.destCert.sha() {
		t.Fatalf("TLS 1.2 require probe: %s %v", fp, err)
	}
}

func TestAuditLogIsSignedAndChained(t *testing.T) {
	gw := fakeGateway(t)
	h := newHarness(t, "none", gw.Addr().String())
	ctx := context.Background()
	id := emergency.NewRestorationID()
	h.srv.Activate(ctx, h.activation(1, id, nil))
	c, _ := h.dial()
	c.Close()
	time.Sleep(100 * time.Millisecond)
	h.srv.Retire(h.retirement(1, id))
	h.srv.Activate(ctx, h.activation(1, emergency.NewRestorationID(), nil)) // refused: retired
	h.restart()

	resp := controlGet(t, h, "/v1/audit?after_seq=0")
	var lines [][]byte
	for _, e := range resp["lines"].([]any) {
		lines = append(lines, []byte(e.(string)))
	}
	// The served entries are the exact file lines.
	file, _ := os.ReadFile(filepath.Join(h.dir, "state", "audit.jsonl"))
	fileLines := bytes.Split(bytes.TrimSuffix(file, []byte("\n")), []byte("\n"))
	entries, err := h.receiptVerifier().VerifyChain(fileLines, "")
	if err != nil {
		t.Fatal(err)
	}
	if len(lines) != len(fileLines) {
		t.Fatalf("served %d of %d entries", len(lines), len(fileLines))
	}
	if _, err := h.receiptVerifier().VerifyChain(lines, ""); err != nil {
		t.Fatalf("served lines do not verify: %v", err)
	}
	var kinds []string
	for _, e := range entries {
		kinds = append(kinds, e.Kind)
	}
	want := []string{emergency.AuditStarted, emergency.AuditActivationAccepted, emergency.AuditConnection, emergency.AuditRetirementAccepted, emergency.AuditClosure, emergency.AuditActivationRefused, emergency.AuditStarted}
	if strings.Join(kinds, ",") != strings.Join(want, ",") {
		t.Fatalf("audit kinds %v", kinds)
	}
	var conn map[string]any
	json.Unmarshal(entries[2].Detail, &conn)
	if conn["captured_by_sentry"] != false || conn["client_ip"] != "127.0.0.1" || conn["client_port"] == nil {
		t.Fatalf("connection entry %v", conn)
	}
	// Tampering breaks the chain.
	fileLines[2] = bytes.Replace(fileLines[2], []byte("127.0.0.1"), []byte("127.0.0.2"), 1)
	if _, err := h.receiptVerifier().VerifyChain(fileLines, ""); err == nil {
		t.Fatal("tampered audit entry verified")
	}
}

func TestTornAuditLineIsCutAndReported(t *testing.T) {
	gw := fakeGateway(t)
	h := newHarness(t, "none", gw.Addr().String())
	h.srv.Close()
	f, _ := os.OpenFile(filepath.Join(h.dir, "state", "audit.jsonl"), os.O_APPEND|os.O_WRONLY, 0o600)
	f.WriteString(`{"format":"drost.sentry.frontdoor-au`)
	f.Close()
	h.start()
	file, _ := os.ReadFile(filepath.Join(h.dir, "state", "audit.jsonl"))
	lines := bytes.Split(bytes.TrimSuffix(file, []byte("\n")), []byte("\n"))
	entries, err := h.receiptVerifier().VerifyChain(lines, "")
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(entries[len(entries)-1].Detail, []byte("truncated")) {
		t.Fatalf("recovery not reported: %s", entries[len(entries)-1].Detail)
	}
}

func controlGet(t *testing.T, h *harness, path string) map[string]any {
	t.Helper()
	resp, err := http.Get("http://" + h.srv.ControlAddr().String() + path)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var out map[string]any
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		t.Fatal(err)
	}
	return out
}

// A client connection that arrives while no gateway is reachable waits for
// one (a gateway restart) instead of being refused.
func TestHoldsConnectionsWhileTheGatewayRestarts(t *testing.T) {
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	addr := ln.Addr().String()
	ln.Close()
	holdMS = 5000
	defer func() { holdMS = -1 }()
	h := newHarness(t, "none", addr)
	go func() {
		time.Sleep(1200 * time.Millisecond)
		l, err := net.Listen("tcp", addr)
		if err != nil {
			return
		}
		t.Cleanup(func() { l.Close() })
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				res, _ := listener.ReadProxyV2(c, 512)
				io.WriteString(c, "gw "+res.Source.String()+"\n")
			}()
		}
	}()
	start := time.Now()
	c, line := h.dial()
	c.Close()
	if !strings.HasPrefix(line, "gw 127.0.0.1:") || time.Since(start) < time.Second {
		t.Fatalf("held connection: %q after %v", line, time.Since(start))
	}
	if h.srv.Stats.Held.Load() == 0 || h.srv.Stats.Unavailable.Load() != 0 {
		t.Fatalf("held %d unavailable %d", h.srv.Stats.Held.Load(), h.srv.Stats.Unavailable.Load())
	}
}
