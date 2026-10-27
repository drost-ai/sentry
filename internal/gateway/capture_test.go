package gateway_test

import (
	"bufio"
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"math/big"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/drost-ai/sentry/internal/archive"
	"github.com/drost-ai/sentry/internal/contract"
	"github.com/drost-ai/sentry/internal/fixture"
	"github.com/drost-ai/sentry/internal/gateway"
	"github.com/drost-ai/sentry/internal/store"
	"github.com/drost-ai/sentry/internal/testenv"
)

// recordCache holds records already read, by environment and evidence ID:
// committed records are immutable, and helpers that scan the journal for a
// marker would otherwise reopen every record on every poll.
var recordCache sync.Map

func record(t *testing.T, env *testenv.Env, id string) *contract.ProducerRecord {
	t.Helper()
	key := fmt.Sprintf("%p/%s", env, id)
	if rec, ok := recordCache.Load(key); ok {
		return rec.(*contract.ProducerRecord)
	}
	rec, _, err := env.Store().RawRecord(id)
	if err != nil {
		t.Fatal(err)
	}
	recordCache.Store(key, rec)
	return rec
}

func lastRecord(t *testing.T, env *testenv.Env, n int) (string, *contract.ProducerRecord) {
	t.Helper()
	ids := env.WaitObservations(n, 15*time.Second)
	return ids[n-1], record(t, env, ids[n-1])
}

func TestForwardedClaimsNeverOverrideObservedPeer(t *testing.T) {
	env := testenv.Start(t, testenv.Options{})
	req, _ := http.NewRequest("GET", env.GatewayURL()+"/api/items/7", nil)
	req.Header.Set("X-Forwarded-For", "203.0.113.9, 198.51.100.4")
	req.Header.Set("Forwarded", "for=203.0.113.9")
	req.Header.Set("X-Real-IP", "203.0.113.10")
	req.Header.Set("X-Fixture-Marker", "claims")
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	_, rec := lastRecord(t, env, 1)
	h := rec.HTTP
	if h.ClientIdentity.IP != "127.0.0.1" || h.ClientIdentity.Method != "direct" || h.Connection.PeerIP != "127.0.0.1" {
		t.Fatalf("client identity %+v peer %+v", h.ClientIdentity, h.Connection)
	}
	if got := h.ForwardedClaims["X-Forwarded-For"]; len(got) != 1 || got[0] != "203.0.113.9, 198.51.100.4" {
		t.Fatalf("claims %+v", h.ForwardedClaims)
	}
	if len(h.ForwardedClaims["Forwarded"]) != 1 || len(h.ForwardedClaims["X-Real-Ip"]) != 1 {
		t.Fatalf("claims %+v", h.ForwardedClaims)
	}
	// The upstream sees only what the gateway observed.
	got := env.Received("claims")
	if len(got) != 1 || got[0].ForwardedFor != "127.0.0.1" {
		t.Fatalf("upstream X-Forwarded-For = %+v", got)
	}
	obs, _, _ := env.Store().Observation(env.WaitObservations(1, time.Second)[0])
	if obs.Source.PeerIP != "127.0.0.1" || !obs.Source.ForwardedClaimsPresent || strings.Contains(fmt.Sprint(obs), "203.0.113.9") {
		t.Fatalf("projection %+v", obs.Source)
	}
}

func TestPrefixConsumedBodyIsDrainedAndAccounted(t *testing.T) {
	env := testenv.Start(t, testenv.Options{})
	payload := bytes.Repeat([]byte("p"), 4<<20)
	// A raw client keeps sending the whole body even though the upstream
	// answers after reading 1 KiB (a Go client would stop uploading, which
	// the gateway correctly records as a client abort).
	out := rawRequest(t, env.GatewayAddr, func(c net.Conn) {
		fmt.Fprintf(c, "POST /upload/prefix?read=1024 HTTP/1.1\r\nHost: demo-web.example\r\nContent-Length: %d\r\nX-Fixture-Marker: prefix\r\nConnection: close\r\n\r\n", len(payload))
		c.Write(payload)
	})
	if !strings.HasPrefix(out, "HTTP/1.1 413") {
		t.Fatalf("response %q", out[:min(len(out), 80)])
	}
	id, rec := lastRecord(t, env, 1)
	b := rec.HTTP.Request.Body
	t.Logf("prefix: received=%d forwarded=%d retained=%d termination=%s", b.Received, b.Forwarded, b.Retained, b.Termination)
	if got := env.Received("prefix"); len(got) != 1 || got[0].BodyBytes != 1024 {
		t.Fatalf("upstream read %+v", got)
	}
	if b.Received != int64(len(payload)) || b.Retained != b.Received || b.Forwarded >= b.Received || b.Forwarded < 1024 {
		t.Fatalf("accounting %+v", b)
	}
	if b.Termination != contract.TermPrefixDrained || !b.Complete {
		t.Fatalf("termination %+v", b)
	}
	if !bytes.Equal(env.Body(id, contract.PartRequestBody), payload) {
		t.Fatal("drained body not retained exactly")
	}
}

func TestGoClientStoppingUploadIsRecordedAsAbort(t *testing.T) {
	env := testenv.Start(t, testenv.Options{})
	payload := bytes.Repeat([]byte("q"), 8<<20)
	resp, err := client.Post(env.GatewayURL()+"/upload/prefix?read=1024", "application/octet-stream", bytes.NewReader(payload))
	if err == nil {
		io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
	}
	_, rec := lastRecord(t, env, 1)
	b := rec.HTTP.Request.Body
	if b.Received == int64(len(payload)) {
		t.Skip("client sent the whole body; nothing to check")
	}
	if b.Complete || b.Termination != contract.TermClientAborted || rec.Completeness.Status != contract.CompletenessIncomplete {
		t.Fatalf("partial upload claimed complete: %+v", b)
	}
}

// rawRequest writes raw bytes to the gateway and returns what it read.
func rawRequest(t *testing.T, addr string, write func(net.Conn)) string {
	t.Helper()
	conn, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	write(conn)
	conn.SetReadDeadline(time.Now().Add(10 * time.Second))
	out, _ := io.ReadAll(conn)
	return string(out)
}

func TestClientAbortIsRecordedIncomplete(t *testing.T) {
	env := testenv.Start(t, testenv.Options{})
	rawRequest(t, env.GatewayAddr, func(c net.Conn) {
		fmt.Fprintf(c, "POST /upload HTTP/1.1\r\nHost: demo-web.example\r\nContent-Length: 100000\r\nX-Fixture-Marker: abort\r\n\r\n")
		c.Write(bytes.Repeat([]byte("a"), 5000))
		time.Sleep(200 * time.Millisecond)
		c.(*net.TCPConn).CloseWrite()
		c.Close()
	})
	_, rec := lastRecord(t, env, 1)
	b := rec.HTTP.Request.Body
	if b.Complete || b.Termination != contract.TermClientAborted || b.Received != 5000 || b.Declared != 100000 || rec.Completeness.Status != contract.CompletenessIncomplete {
		t.Fatalf("abort accounting %+v completeness %+v", b, rec.Completeness)
	}
}

func TestDrainTimeLimitIsExplicit(t *testing.T) {
	env := testenv.Start(t, testenv.Options{GatewayLimits: gateway.Limits{DrainTimeoutMS: 300}})
	start := time.Now()
	out := rawRequest(t, env.GatewayAddr, func(c net.Conn) {
		// The upstream answers without reading; the client trickles 100
		// bytes of a declared 1 MB body and stalls without closing.
		fmt.Fprintf(c, "POST /upload/prefix?read=0 HTTP/1.1\r\nHost: demo-web.example\r\nContent-Length: 1000000\r\n\r\n")
		c.Write(bytes.Repeat([]byte("s"), 100))
		time.Sleep(1500 * time.Millisecond)
	})
	if !strings.Contains(out, "413") {
		t.Fatalf("client did not receive the upstream response: %q", out)
	}
	_, rec := lastRecord(t, env, 1)
	b := rec.HTTP.Request.Body
	if b.Termination != contract.TermDrainTimeLimit || b.Complete || b.Received != 100 {
		t.Fatalf("drain accounting %+v", b)
	}
	if !strings.Contains(strings.Join(rec.Completeness.Reasons, ","), "drain_time_limit") {
		t.Fatalf("reasons %v", rec.Completeness.Reasons)
	}
	if time.Since(start) > 10*time.Second {
		t.Fatal("hostile slow body held the connection beyond the drain limit")
	}
}

func TestStreamingResponseAndTrailers(t *testing.T) {
	env := testenv.Start(t, testenv.Options{})
	start := time.Now()
	resp, err := client.Get(env.GatewayURL() + "/stream?chunks=6&interval_ms=100")
	if err != nil {
		t.Fatal(err)
	}
	br := bufio.NewReader(resp.Body)
	first, _ := br.ReadString('\n')
	firstAt := time.Since(start)
	rest, _ := io.ReadAll(br)
	resp.Body.Close()
	total := time.Since(start)
	if first != "chunk 0\n" || firstAt > total/2 {
		t.Fatalf("stream not incremental: first %q after %v of %v", first, firstAt, total)
	}
	if resp.Trailer.Get("X-Fixture-Chunks") != "6" {
		t.Fatalf("trailer missing: %v", resp.Trailer)
	}
	id, rec := lastRecord(t, env, 1)
	if got := string(env.Body(id, contract.PartResponseBody)); got != first+string(rest) {
		t.Fatalf("captured stream %q", got)
	}
	if v := rec.HTTP.Response.Trailers["X-Fixture-Chunks"]; len(v) != 1 || v[0] != "6" {
		t.Fatalf("captured trailers %+v", rec.HTTP.Response.Trailers)
	}
	t.Logf("first chunk after %v, stream complete after %v", firstAt.Round(time.Millisecond), total.Round(time.Millisecond))
}

func TestUpgradedConnectionIsRelayedAndCaptured(t *testing.T) {
	env := testenv.Start(t, testenv.Options{})
	conn, err := net.Dial("tcp", env.GatewayAddr)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	fmt.Fprintf(conn, "GET /echo-upgrade HTTP/1.1\r\nHost: demo-web.example\r\nConnection: Upgrade\r\nUpgrade: sentry-echo\r\n\r\n")
	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, nil)
	if err != nil || resp.StatusCode != 101 {
		t.Fatalf("upgrade: %v %v", resp, err)
	}
	io.WriteString(conn, "hello\n")
	if line, _ := br.ReadString('\n'); line != "echo: hello\n" {
		t.Fatalf("echo %q", line)
	}
	io.WriteString(conn, "bye\n")
	if line, _ := br.ReadString('\n'); line != "bye\n" {
		t.Fatalf("bye %q", line)
	}
	conn.Close()
	id, rec := lastRecord(t, env, 1)
	if rec.HTTP.Upgrade == nil || rec.HTTP.Response.Status != 101 || rec.HTTP.Upgrade.Protocol != "sentry-echo" {
		t.Fatalf("upgrade record %+v status %d", rec.HTTP.Upgrade, rec.HTTP.Response.Status)
	}
	if got := string(env.Body(id, contract.PartUpgradeClient)); got != "hello\nbye\n" {
		t.Fatalf("client->server %q", got)
	}
	if got := string(env.Body(id, contract.PartUpgradeServer)); got != "echo: hello\nbye\n" {
		t.Fatalf("server->client %q", got)
	}
}

func TestStalledBodyIsBoundedByIdleTimeout(t *testing.T) {
	env := testenv.Start(t, testenv.Options{GatewayLimits: gateway.Limits{BodyIdleTimeoutMS: 300}})
	start := time.Now()
	out := rawRequest(t, env.GatewayAddr, func(c net.Conn) {
		// The upstream needs 10 bytes; the client sends 5 and stalls. The
		// upstream transport buffers small writes, so without the idle limit
		// this would pin both connections indefinitely.
		fmt.Fprintf(c, "POST /upload/prefix?read=10 HTTP/1.1\r\nHost: demo-web.example\r\nContent-Length: 1000\r\n\r\n")
		c.Write([]byte("12345"))
		time.Sleep(3 * time.Second)
	})
	elapsed := time.Since(start)
	_, rec := lastRecord(t, env, 1)
	b := rec.HTTP.Request.Body
	t.Logf("stalled body: %q after %v, accounting %+v", out[:min(len(out), 40)], elapsed.Round(time.Millisecond), b)
	if b.Complete || b.Received != 5 || rec.Completeness.Status != contract.CompletenessIncomplete {
		t.Fatalf("stalled body accounting %+v", b)
	}
	if b.Termination != contract.TermClientIdle {
		t.Fatalf("termination %s", b.Termination)
	}
	if !strings.HasPrefix(out, "HTTP/1.1 502") || elapsed > 6*time.Second {
		t.Fatalf("client should get a prompt Sentry 502 when its body stalls; got %q after %v", out[:min(len(out), 40)], elapsed)
	}
}

func TestUpstreamFailureIsSentryOriginated(t *testing.T) {
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	dead := ln.Addr().String()
	ln.Close()
	env := testenv.Start(t, testenv.Options{UpstreamOverride: "http://" + dead})
	resp, err := client.Get(env.GatewayURL() + "/")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != 502 || resp.Header.Get("Sentry-Origin") != "sentry" {
		t.Fatalf("status %d origin %q", resp.StatusCode, resp.Header.Get("Sentry-Origin"))
	}
	_, rec := lastRecord(t, env, 1)
	h := rec.HTTP
	if h.Response.Origin != contract.OriginSentry || h.Decision.Disposition != contract.DispositionUpstreamError || !h.Upstream.Attempted || h.Upstream.Error == "" {
		t.Fatalf("upstream failure record %+v %+v %+v", h.Response.Origin, h.Decision, h.Upstream)
	}
}

func gapEvents(env *testenv.Env) []contract.Event { return env.Events(contract.EventCaptureGap) }

func TestCaptureFailureAvailabilityPreferredForwardsAndRecordsGap(t *testing.T) {
	var fail atomic.Bool
	env := testenv.Start(t, testenv.Options{FailWrites: &fail})
	fail.Store(true)
	for i := 0; i < 3; i++ {
		req, _ := http.NewRequest("GET", env.GatewayURL()+"/api/items/1", nil)
		req.Header.Set("X-Fixture-Marker", "avail")
		resp, err := client.Do(req)
		if err != nil || resp.StatusCode != 200 {
			t.Fatalf("request %d: %v %v", i, resp, err)
		}
		resp.Body.Close()
	}
	if got := env.Received("avail"); len(got) != 3 {
		t.Fatalf("upstream received %d", len(got))
	}
	env.WaitFor("gap record", 10*time.Second, func() bool { return len(gapEvents(env)) > 0 })
	obs, _, _ := env.Store().Observation(gapEvents(env)[0].Subject.ID)
	if obs.Gap == nil || obs.Gap.Reason != "spool_write_error" || obs.Gap.ForwardedRequests != 3 || obs.Gap.RejectedRequests != 0 || obs.Completeness.Status != contract.CompletenessIncomplete {
		t.Fatalf("gap %+v completeness %+v", obs.Gap, obs.Completeness)
	}
	if n := len(env.Events(contract.EventObservationRecorded)); n != 0 {
		t.Fatalf("%d transactions claimed captured while capture was failing", n)
	}
}

func TestCaptureFailureEvidenceRequiredRejectsBeforeUpstream(t *testing.T) {
	var fail atomic.Bool
	env := testenv.Start(t, testenv.Options{FailWrites: &fail, FailurePolicy: contract.CaptureEvidenceRequired})
	fail.Store(true)
	req, _ := http.NewRequest("GET", env.GatewayURL()+"/api/items/1", nil)
	req.Header.Set("X-Fixture-Marker", "required")
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != 503 || resp.Header.Get("Sentry-Origin") != "sentry" {
		t.Fatalf("status %d", resp.StatusCode)
	}
	if got := env.Received("required"); len(got) != 0 {
		t.Fatal("request reached the upstream without durable capture")
	}
	env.WaitFor("gap record", 10*time.Second, func() bool { return len(gapEvents(env)) > 0 })
	obs, _, _ := env.Store().Observation(gapEvents(env)[0].Subject.ID)
	if obs.Gap.RejectedRequests != 1 || obs.Gap.ForwardedRequests != 0 {
		t.Fatalf("gap %+v", obs.Gap)
	}
	// Recovery: capture works again and traffic flows.
	fail.Store(false)
	resp, err = client.Get(env.GatewayURL() + "/healthz")
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("after recovery: %v %v", resp, err)
	}
	resp.Body.Close()
	env.WaitObservations(1, 10*time.Second)
}

func TestSpoolCapacityLimitIsAGapNotSilentLoss(t *testing.T) {
	env := testenv.Start(t, testenv.Options{GatewayLimits: gateway.Limits{MaxSpoolBytes: 1}})
	env.StopPlatform() // keep records in the spool so it stays full
	body := bytes.Repeat([]byte("x"), 1000)
	for i := 0; i < 3; i++ {
		resp, err := client.Post(env.GatewayURL()+"/upload", "application/octet-stream", bytes.NewReader(body))
		if err != nil || resp.StatusCode != 200 {
			t.Fatalf("request %d: %v %v", i, resp, err)
		}
		resp.Body.Close()
	}
	env.WaitFor("first capture sealed", 5*time.Second, func() bool { return env.Gateway.Spool.Stats().PendingRecords == 1 })
	if stats := env.Gateway.Spool.Stats(); stats.GapRequests != 2 {
		t.Fatalf("expected the first request captured and two gapped: %+v", stats)
	}
	env.StartPlatform()
	env.WaitFor("delivery and gap", 15*time.Second, func() bool {
		return len(env.Events(contract.EventObservationRecorded)) == 1 && len(gapEvents(env)) > 0
	})
	obs, _, _ := env.Store().Observation(gapEvents(env)[0].Subject.ID)
	if obs.Gap.Reason != "spool_capacity" || obs.Gap.ForwardedRequests != 2 {
		t.Fatalf("gap %+v", obs.Gap)
	}
}

// lossyTransport drops the platform's response to the first record commit
// after the platform has processed it, so the producer never sees the
// receipt and must retry.
type lossyTransport struct {
	base    http.RoundTripper
	dropped atomic.Bool
	// records is how many records the dropped commit carried.
	records atomic.Int64
}

func (l *lossyTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	single := strings.HasSuffix(r.URL.Path, "/v1/producer/records")
	batch := strings.HasSuffix(r.URL.Path, "/v1/producer/record-batches")
	n := int64(1)
	if batch && r.Body != nil {
		body, _ := io.ReadAll(r.Body)
		r.Body = io.NopCloser(bytes.NewReader(body))
		var b struct {
			Records []json.RawMessage `json:"records"`
		}
		json.Unmarshal(body, &b)
		n = int64(len(b.Records))
	}
	resp, err := l.base.RoundTrip(r)
	if err == nil && (single || batch) && l.dropped.CompareAndSwap(false, true) {
		l.records.Store(n)
		resp.Body.Close()
		return nil, errors.New("injected: receipt lost after commit")
	}
	return resp, err
}

// The producer's receipt is lost after the platform committed; the retry
// returns duplicate receipts and nothing is recorded twice, with batched
// delivery (E03) and with the single-record route.
func TestProducerOutageAndLostReceiptDoNotDuplicate(t *testing.T) {
	for _, serial := range []bool{false, true} {
		t.Run(fmt.Sprintf("serial=%v", serial), func(t *testing.T) { producerOutageAndLostReceipt(t, serial) })
	}
}

func producerOutageAndLostReceipt(t *testing.T, serial bool) {
	lossy := &lossyTransport{base: &http.Transport{Proxy: nil}}
	env := testenv.Start(t, testenv.Options{PlatformTransport: lossy, Delivery: &gateway.DeliverySettings{Serial: serial}})
	env.StopPlatform()
	for i := 0; i < 5; i++ {
		resp, err := client.Get(env.GatewayURL() + fmt.Sprintf("/api/items/%d", i))
		if err != nil || resp.StatusCode != 200 {
			t.Fatalf("request during platform outage: %v %v", resp, err)
		}
		resp.Body.Close()
	}
	env.WaitFor("records sealed in spool", 5*time.Second, func() bool { return env.Gateway.Spool.Stats().PendingRecords == 5 })
	env.StartPlatform()
	env.WaitFor("spool drained", 20*time.Second, func() bool { return env.Gateway.Spool.Stats().PendingRecords == 0 })
	if !lossy.dropped.Load() {
		t.Fatal("fault not injected")
	}
	if n := len(env.Events(contract.EventObservationRecorded)); n != 5 {
		t.Fatalf("%d observation events for 5 requests", n)
	}
	if got, want := env.Gateway.Producer.Stats.Duplicates.Load(), lossy.records.Load(); got != want || want < 1 {
		t.Fatalf("duplicates = %d, the lost commit carried %d records", got, want)
	}
	if env.Gateway.Producer.Stats.Batched.Load() == serial {
		t.Fatalf("batched delivery %v with serial %v", env.Gateway.Producer.Stats.Batched.Load(), serial)
	}
	// Restarting the gateway re-delivers nothing. Only transactions are
	// counted: a keep-alive connection the client dialed but never used is
	// recorded as a no_request connection when the gateway stops.
	env.StopGateway()
	env.StartGateway()
	time.Sleep(500 * time.Millisecond)
	transactions, kinds := 0, map[string]int{}
	for _, ev := range env.Events(contract.EventObservationRecorded) {
		rec := record(t, env, ev.Subject.ID)
		kinds[rec.Kind]++
		if rec.Kind == contract.KindHTTPTransaction {
			transactions++
		}
	}
	if transactions != 5 {
		t.Fatalf("gateway restart duplicated observations: %d transactions (%v)", transactions, kinds)
	}
	state, _ := env.Client("gw-1-producer").ProducerState(t.Context())
	committed := uint64(transactions + kinds[contract.KindConnection])
	if len(state.Epochs) != 1 || state.Epochs[0].CommittedCount != committed || state.Epochs[0].LastSequence != committed {
		t.Fatalf("producer state %+v", state)
	}
}

func selfSignedCert(t *testing.T, dir string) (certFile, keyFile string, pool *x509.CertPool) {
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "demo-web.example"}, DNSNames: []string{"demo-web.example"}, IPAddresses: []net.IP{net.ParseIP("127.0.0.1")},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, _ := x509.MarshalECPrivateKey(key)
	certFile, keyFile = filepath.Join(dir, "tls.crt"), filepath.Join(dir, "tls.key")
	os.WriteFile(certFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600)
	os.WriteFile(keyFile, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}), 0o600)
	cert, _ := x509.ParseCertificate(der)
	pool = x509.NewCertPool()
	pool.AddCert(cert)
	return certFile, keyFile, pool
}

func TestLocalTLSListenerRecordsObservedTLSAndOffersOnlyHTTP1(t *testing.T) {
	dir := t.TempDir()
	certFile, keyFile, pool := selfSignedCert(t, dir)
	env := testenv.Start(t, testenv.Options{TLS: &gateway.TLSConfig{CertFile: certFile, KeyFile: keyFile}})
	tlsClient := &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{Proxy: nil, ForceAttemptHTTP2: true, TLSClientConfig: &tls.Config{RootCAs: pool, ServerName: "demo-web.example", NextProtos: []string{"h2", "http/1.1"}}}}
	resp, err := tlsClient.Get(env.GatewayURL() + "/healthz")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.ProtoMajor != 1 {
		t.Fatalf("negotiated %s; HTTP/2 must not be offered", resp.Proto)
	}
	_, rec := lastRecord(t, env, 1)
	tlsInfo := rec.HTTP.Connection.TLS
	if rec.HTTP.Request.Scheme != "https" || tlsInfo == nil || tlsInfo.ServerName != "demo-web.example" || tlsInfo.Observed != "local" || tlsInfo.NegotiatedALPN == "h2" {
		t.Fatalf("tls record %+v", tlsInfo)
	}
}

func TestSensitiveContentStaysOutOfLogsAndSpoolFiles(t *testing.T) {
	env := testenv.Start(t, testenv.Options{})
	env.StopPlatform() // records stay sealed in the spool
	markers := []string{"URISECRET41a", "HDRSECRET77b", "BODYSECRET93c", "RESPSECRET12d"}
	req, _ := http.NewRequest("POST", env.GatewayURL()+"/upload?token="+markers[0], strings.NewReader("password="+markers[2]))
	req.Header.Set("Authorization", "Bearer "+markers[1])
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	resp, _ = client.Get(env.GatewayURL() + "/api/echo?msg=" + markers[3])
	resp.Body.Close()
	env.WaitFor("sealed", 5*time.Second, func() bool { return env.Gateway.Spool.Stats().PendingRecords == 2 })
	scan := func(what string, data []byte) {
		for _, m := range markers {
			if bytes.Contains(data, []byte(m)) {
				t.Errorf("%s contains %q", what, m)
			}
		}
	}
	filepath.WalkDir(filepath.Join(env.Dir, "gateway-state"), func(p string, d fs.DirEntry, err error) error {
		if err == nil && !d.IsDir() {
			data, _ := os.ReadFile(p)
			scan(p, data)
		}
		return nil
	})
	env.StartPlatform()
	ids := env.WaitObservations(2, 15*time.Second)
	for _, id := range ids {
		obs, _, _ := env.Store().Observation(id)
		scan("observation projection", []byte(fmt.Sprint(obs)))
	}
	scan("gateway logs", []byte(env.GatewayLogs.String()))
	scan("platform logs", []byte(env.PlatformLogs.String()))
	env.StopPlatform()
	filepath.WalkDir(filepath.Join(env.Dir, "platform-state"), func(p string, d fs.DirEntry, err error) error {
		if err == nil && !d.IsDir() {
			data, _ := os.ReadFile(p)
			scan(p, data)
		}
		return nil
	})
}

// TestLargeTransfersStreamWithBoundedMemory pushes a 256 MiB upload and a
// 256 MiB download through the real gateway and platform in this process
// while sampling the live heap.
func TestLargeTransfersStreamWithBoundedMemory(t *testing.T) {
	if testing.Short() {
		t.Skip("large transfer")
	}
	// The local archive adapter: the S3 protocol fixture keeps archived
	// objects in this process's memory, which the heap measurement would
	// count once the 256 MiB body is archived (it is, when the run is slow
	// enough for its 1 s segment age). The local adapter keeps the archive
	// path inside the measurement without that artifact.
	env := testenv.Start(t, testenv.Options{Archive: "local"})
	const size = 256 << 20
	var peak atomic.Uint64
	stop := make(chan struct{})
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		var ms runtime.MemStats
		for {
			select {
			case <-stop:
				return
			case <-time.After(5 * time.Millisecond):
			}
			runtime.ReadMemStats(&ms)
			if ms.HeapInuse > peak.Load() {
				peak.Store(ms.HeapInuse)
			}
		}
	}()
	runtime.GC()
	var base runtime.MemStats
	runtime.ReadMemStats(&base)
	start := time.Now()
	req, _ := http.NewRequest("POST", env.GatewayURL()+"/upload", &fixture.Pattern{Remaining: size})
	req.ContentLength = size
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	upload := time.Since(start)
	start = time.Now()
	resp, err = client.Get(env.GatewayURL() + fmt.Sprintf("/download?size=%d", size))
	if err != nil {
		t.Fatal(err)
	}
	n, _ := io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	download := time.Since(start)
	ids := env.WaitObservations(2, 120*time.Second)
	env.WaitFor("spool drained", 120*time.Second, func() bool { return env.Gateway.Spool.Stats().PendingRecords == 0 })
	// Archival of both 256 MiB bodies (segment build, multipart upload,
	// commitment checks) happens inside the measurement too.
	env.WaitFor("both records archived", 120*time.Second, func() bool {
		committed := 0
		env.Store().View(func(tx *store.Tx) error {
			for _, id := range ids {
				if c, _ := archive.GetCustody(tx, id); c != nil && c.State == contract.ArchiveCommitted {
					committed++
				}
			}
			return nil
		})
		return committed == len(ids)
	})
	close(stop)
	wg.Wait()
	if n != size {
		t.Fatalf("download %d bytes", n)
	}
	up := record(t, env, ids[0])
	down := record(t, env, ids[1])
	if up.HTTP.Request.Body.Retained != size || down.HTTP.Response.Body.Retained != size || !up.HTTP.Request.Body.Complete || !down.HTTP.Response.Body.Complete {
		t.Fatalf("accounting up=%+v down=%+v", up.HTTP.Request.Body, down.HTTP.Response.Body)
	}
	for _, check := range []struct{ id, part string }{{ids[0], contract.PartRequestBody}, {ids[1], contract.PartResponseBody}} {
		body, err := env.Store().OpenBody(check.id, check.part)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := io.Copy(io.Discard, body); err != nil || !body.Verified() {
			t.Fatalf("verify %s: %v", check.part, err)
		}
		body.Close()
	}
	growth := int64(peak.Load()) - int64(base.HeapInuse)
	t.Logf("256 MiB upload %v, 256 MiB download %v through gateway, both archived; peak heap growth %.1f MiB (gateway+platform+fixture in one process)", upload.Round(time.Millisecond), download.Round(time.Millisecond), float64(growth)/(1<<20))
	if growth > 64<<20 {
		t.Fatalf("heap grew %d bytes", growth)
	}
}
