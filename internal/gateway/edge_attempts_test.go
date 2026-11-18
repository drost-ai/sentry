package gateway_test

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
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

// v2Listener is a plain direct v2 listener (attempts and snapshots are v2).
var v2Listener = []gateway.ListenerConfig{{ID: "edge", Kind: contract.ListenerDirect, Listen: "127.0.0.1:18300"}}

// backendApp serves a fixture application on a loopback port.
func backendApp(t *testing.T) (*fixture.App, string) {
	t.Helper()
	app := fixture.New()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: app.Handler()}
	go srv.Serve(ln)
	t.Cleanup(func() { srv.Close() })
	return app, ln.Addr().String()
}

func receivedBy(app *fixture.App, marker string) []fixture.Received {
	var out []fixture.Received
	for _, r := range app.Snapshot(0) {
		if r.Marker == marker {
			out = append(out, r)
		}
	}
	return out
}

func deadAddress(t *testing.T) string {
	t.Helper()
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	addr := ln.Addr().String()
	ln.Close()
	return addr
}

func writeSnapshot(t *testing.T, path string, snap contract.EndpointSnapshot) {
	t.Helper()
	snap.Format, snap.Target, snap.Source = contract.FormatEndpointSnapshot, testenv.Target, "static"
	if snap.GeneratedAt.IsZero() {
		snap.GeneratedAt = time.Now().UTC()
	}
	data, _ := json.Marshal(snap)
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		t.Fatal(err)
	}
	os.Rename(tmp, path)
}

// EC-06: Sentry generates its own request ID after keeping client claims,
// overwrites the reserved downstream fields, and returns the ID to the
// client; client-supplied IDs never attach evidence.
func TestGeneratedRequestIDsAndClaims(t *testing.T) {
	env := testenv.Start(t, testenv.Options{Listeners: v2Listener})
	var ids []string
	for i := 0; i < 2; i++ {
		resp := send(t, env, "GET", "/api/items/1", fmt.Sprintf("rid-%d", i), "Sentry-Request-Id", "rq_forgedforgedforgedforgedfo", "X-Request-Id", "client-123", "Sentry-Attempt", "9")
		rec := recordByMarker(t, env, fmt.Sprintf("rid-%d", i))
		h := rec.HTTP
		if !contract.ValidID("rq", h.RequestID) || h.RequestID == "rq_forgedforgedforgedforgedfo" || strings.Join(h.RequestIDClaims, ",") != "rq_forgedforgedforgedforgedfo,client-123" {
			t.Fatalf("request id %s claims %v", h.RequestID, h.RequestIDClaims)
		}
		if resp.Header.Get("Sentry-Request-Id") != h.RequestID {
			t.Fatalf("client saw request id %q, record %s", resp.Header.Get("Sentry-Request-Id"), h.RequestID)
		}
		got := env.Received(fmt.Sprintf("rid-%d", i))
		if len(got) != 1 || got[0].RequestID != h.RequestID || got[0].Attempt != "1" {
			t.Fatalf("upstream saw %+v", got)
		}
		if len(h.Upstream.Attempts) != 1 || h.Upstream.Attempts[0].Connection == "" || !h.Upstream.Attempts[0].RequestWritten || h.Upstream.Attempts[0].ResponseStatus != 200 {
			t.Fatalf("attempts %+v", h.Upstream.Attempts)
		}
		obs, _, _ := env.Store().Observation(rec.Identity.EvidenceID())
		if obs.HTTP.RequestID != h.RequestID || obs.HTTP.Attempts != 1 {
			t.Fatalf("projection request id %s attempts %d", obs.HTTP.RequestID, obs.HTTP.Attempts)
		}
		ids = append(ids, h.RequestID)
	}
	if ids[0] == ids[1] {
		t.Fatal("two requests share a request id")
	}
}

// Every observed attempt is recorded: a dead endpoint is a dial failure and
// the request moves to the next endpoint; a request whose bytes were
// written is never replayed; the transport's own retry on a reused
// connection is a separate recorded attempt.
func TestEveryUpstreamAttemptIsRecorded(t *testing.T) {
	dir := t.TempDir()
	appB, addrB := backendApp(t)
	_, addrC := backendApp(t)
	snapFile := filepath.Join(dir, "endpoints.json")
	dead := deadAddress(t)
	writeSnapshot(t, snapFile, contract.EndpointSnapshot{Revision: 1, Endpoints: []contract.Endpoint{
		{ID: "ep-a", Address: dead, Ready: true, Assertions: map[string]string{"pod_uid": "pod-a"}},
		{ID: "ep-b", Address: addrB, Ready: true, Assertions: map[string]string{"pod_uid": "pod-b"}},
		{ID: "ep-c", Address: addrC, Ready: true, Assertions: map[string]string{"pod_uid": "pod-c"}},
	}})
	env := testenv.Start(t, testenv.Options{Listeners: v2Listener, EndpointsFile: snapFile, MaxAttempts: 3})
	sawFailover := false
	for i := 0; i < 6; i++ {
		marker := fmt.Sprintf("att-%d", i)
		if resp := send(t, env, "GET", "/api/items/1", marker); resp.StatusCode != 200 {
			t.Fatalf("request %d: %d", i, resp.StatusCode)
		}
		at := recordByMarker(t, env, marker).HTTP.Upstream.Attempts
		last := at[len(at)-1]
		if last.ResponseStatus != 200 || last.EndpointID == "ep-a" || last.SnapshotRevision != 1 || last.Assertions["pod_uid"] != strings.Replace(last.EndpointID, "ep-", "pod-", 1) {
			t.Fatalf("request %d attempts %+v", i, at)
		}
		if len(at) == 2 {
			sawFailover = true
			if at[0].EndpointID != "ep-a" || at[0].Connection != contract.AttemptDialFailed || at[0].RequestWritten || at[0].RetryReason != "dial_failed" || at[0].Error != "connection_refused" || at[1].Attempt != 2 {
				t.Fatalf("failover attempts %+v", at)
			}
		}
	}
	if !sawFailover {
		t.Fatal("rotation never selected the dead endpoint first")
	}
	if n := len(receivedBy(appB, "att-0")) + len(receivedBy(appB, "att-1")); n > 2 {
		t.Fatalf("duplicate delivery: %d", n)
	}

	// An endpoint that reads the request and resets the connection: the
	// POST was written, so it is not replayed.
	resetter, _ := net.Listen("tcp", "127.0.0.1:0")
	defer resetter.Close()
	go func() {
		for {
			c, err := resetter.Accept()
			if err != nil {
				return
			}
			go func() {
				br := bufio.NewReader(c)
				req, err := http.ReadRequest(br)
				if err == nil {
					io.Copy(io.Discard, req.Body)
				}
				c.(*net.TCPConn).SetLinger(0)
				c.Close()
			}()
		}
	}()
	writeSnapshot(t, snapFile, contract.EndpointSnapshot{Revision: 2, Endpoints: []contract.Endpoint{
		{ID: "ep-reset", Address: resetter.Addr().String(), Ready: true}, {ID: "ep-b", Address: addrB, Ready: true},
	}})
	time.Sleep(1100 * time.Millisecond)
	var written []contract.AttemptRecord
	for i := 0; i < 4 && written == nil; i++ {
		marker := fmt.Sprintf("post-%d", i)
		req, _ := http.NewRequest("POST", env.GatewayURL()+"/upload", strings.NewReader("non-idempotent body"))
		req.Header.Set(markerHeader, marker)
		resp, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		at := recordByMarker(t, env, marker).HTTP.Upstream.Attempts
		if at[0].EndpointID == "ep-reset" {
			written = at
			if resp.StatusCode != 502 || len(at) != 1 || !at[0].RequestWritten || at[0].RetryReason != "" || len(receivedBy(appB, marker)) != 0 {
				t.Fatalf("written POST was replayed or misrecorded: %d %+v", resp.StatusCode, at)
			}
		}
	}
	if written == nil {
		t.Fatal("rotation never selected the resetting endpoint")
	}
}

// The standard transport retries an idempotent request on its own when a
// reused connection fails; both attempts are recorded.
func TestHiddenTransportRetryIsRecorded(t *testing.T) {
	// An upstream that serves the first request on a connection, keeps the
	// connection open, and resets on the second.
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				br := bufio.NewReader(c)
				for n := 0; ; n++ {
					req, err := http.ReadRequest(br)
					if err != nil {
						c.Close()
						return
					}
					io.Copy(io.Discard, req.Body)
					if n == 1 {
						c.(*net.TCPConn).SetLinger(0)
						c.Close()
						return
					}
					fmt.Fprintf(c, "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
				}
			}()
		}
	}()
	env := testenv.Start(t, testenv.Options{Listeners: v2Listener, UpstreamOverride: "http://" + ln.Addr().String()})
	send(t, env, "GET", "/a", "warm")
	resp := send(t, env, "GET", "/b", "retried")
	rec := recordByMarker(t, env, "retried")
	at := rec.HTTP.Upstream.Attempts
	if resp.StatusCode != 200 || len(at) != 2 || at[0].Connection != contract.AttemptReused || at[0].RetryReason != "transport_retry" || at[1].Connection != contract.AttemptDialed || at[1].ResponseStatus != 200 {
		t.Fatalf("status %d attempts %+v", resp.StatusCode, at)
	}
}

// Endpoint churn and address reuse keep each record's historical identity;
// a stale snapshot degrades certainty; a replacement that does not advance
// the revision is refused.
func TestEndpointChurnAndAddressReuse(t *testing.T) {
	dir := t.TempDir()
	_, addr := backendApp(t)
	snapFile := filepath.Join(dir, "endpoints.json")
	writeSnapshot(t, snapFile, contract.EndpointSnapshot{Revision: 1, Endpoints: []contract.Endpoint{{ID: "ep-one", Address: addr, Ready: true, Assertions: map[string]string{"pod_uid": "pod-old"}}}})
	env := testenv.Start(t, testenv.Options{Listeners: v2Listener, EndpointsFile: snapFile})
	send(t, env, "GET", "/api/items/1", "churn-1")
	// The address is reused by another endpoint in revision 2.
	writeSnapshot(t, snapFile, contract.EndpointSnapshot{Revision: 2, MaxAgeSec: 1, GeneratedAt: time.Now().Add(-time.Hour).UTC(),
		Endpoints: []contract.Endpoint{{ID: "ep-two", Address: addr, Ready: true, Assertions: map[string]string{"pod_uid": "pod-new"}}}})
	time.Sleep(1100 * time.Millisecond)
	send(t, env, "GET", "/api/items/1", "churn-2")
	first := recordByMarker(t, env, "churn-1").HTTP.Upstream.Attempts[0]
	second := recordByMarker(t, env, "churn-2").HTTP.Upstream.Attempts[0]
	if first.EndpointID != "ep-one" || first.SnapshotRevision != 1 || first.Assertions["pod_uid"] != "pod-old" || first.SnapshotStale {
		t.Fatalf("historical attempt %+v", first)
	}
	if second.EndpointID != "ep-two" || second.SnapshotRevision != 2 || second.Assertions["pod_uid"] != "pod-new" || !second.SnapshotStale {
		t.Fatalf("reused address attempt %+v", second)
	}
	// Same revision again: refused, revision 2 stays.
	writeSnapshot(t, snapFile, contract.EndpointSnapshot{Revision: 2, Endpoints: []contract.Endpoint{{ID: "ep-three", Address: addr, Ready: true}}})
	time.Sleep(1100 * time.Millisecond)
	send(t, env, "GET", "/api/items/1", "churn-3")
	if third := recordByMarker(t, env, "churn-3").HTTP.Upstream.Attempts[0]; third.EndpointID != "ep-two" || env.Gateway.EndpointStats.ReloadErrors.Load() != 1 {
		t.Fatalf("non-advancing snapshot accepted: %+v errors %d", third, env.Gateway.EndpointStats.ReloadErrors.Load())
	}
}

// A retained ingress's authenticated receipts bind the target, request and
// attempt; forged, cross-target, repeated and missing receipts are recorded
// as such, and the receipt header never reaches the client.
func TestIngressReceipts(t *testing.T) {
	dir := t.TempDir()
	secret := []byte("ingress-receipt-shared-secret-0123456789")
	secretFile := filepath.Join(dir, "ingress.secret")
	os.WriteFile(secretFile, secret, 0o600)
	_, a := backendApp(t)
	_, b := backendApp(t)
	in, err := fixture.NewIngress("127.0.0.1:0", testenv.Target, secret, []fixture.IngressBackend{{Name: "backend-a", Addr: a, PodUID: "uid-a"}, {Name: "backend-b", Addr: b, PodUID: "uid-b"}})
	if err != nil {
		t.Fatal(err)
	}
	defer in.Close()
	env := testenv.Start(t, testenv.Options{Listeners: v2Listener, UpstreamOverride: "http://" + in.Addr(), IngressReceipts: &gateway.IngressReceiptConfig{SecretFile: secretFile, Required: true}})
	backends := map[string]bool{}
	for i := 0; i < 2; i++ {
		resp := send(t, env, "GET", "/api/items/1", fmt.Sprintf("ing-%d", i))
		if resp.Header.Get("Sentry-Ingress-Receipt") != "" {
			t.Fatal("receipt header reached the client")
		}
		if resp.ContentLength != -1 || strings.Join(resp.TransferEncoding, ",") != "chunked" {
			t.Fatalf("HTTP/1.1 did not use guarded chunked framing: length %d, transfer encoding %v", resp.ContentLength, resp.TransferEncoding)
		}
		rec := recordByMarker(t, env, fmt.Sprintf("ing-%d", i))
		r := rec.HTTP.Upstream.Attempts[0].IngressReceipt
		if r == nil || r.State != contract.ReceiptVerified || r.Assertions["pod_uid"] == "" ||
			strings.Join(rec.HTTP.Response.Modifications, ",") != "removed_ingress_receipt,removed_content_length_for_durable_completion" {
			t.Fatalf("receipt %+v modifications %v", r, rec.HTTP.Response.Modifications)
		}
		backends[r.Backend] = true
	}
	if len(backends) != 2 {
		t.Fatalf("backends %v", backends)
	}
	// Ordered: the repeated receipt ID is the last verified one.
	for _, tc := range []struct{ mode, want string }{
		{fixture.ReceiptForge, contract.ReceiptInvalid}, {fixture.ReceiptOtherTarget, contract.ReceiptInvalid},
		{fixture.ReceiptMissing, contract.ReceiptMissing}, {fixture.ReceiptNormal, contract.ReceiptVerified}, {fixture.ReceiptRepeatID, contract.ReceiptReplayed},
	} {
		mode, want := tc.mode, tc.want
		in.SetMode(mode)
		send(t, env, "GET", "/api/items/1", "ing-"+mode)
		r := recordByMarker(t, env, "ing-"+mode).HTTP.Upstream.Attempts[0].IngressReceipt
		if r == nil || r.State != want || (want == contract.ReceiptInvalid && r.Backend != "") {
			t.Errorf("mode %s: receipt %+v", mode, r)
		}
	}
	var wg sync.WaitGroup
	wg.Wait()
}
