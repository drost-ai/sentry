package gateway_test

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/drost-ai/sentry/internal/apiclient"
	"github.com/drost-ai/sentry/internal/contract"
	"github.com/drost-ai/sentry/internal/fixture"
	"github.com/drost-ai/sentry/internal/gateway"
	"github.com/drost-ai/sentry/internal/seal"
	"github.com/drost-ai/sentry/internal/testenv"
)

// recoveryFixture is two gateways behind an edge load balancer fixture,
// both reaching an origin that only accepts TLS clients with a certificate
// from the fixture CA: the gateways' upstream certificate, or the emergency
// path's own.
type recoveryFixture struct {
	*enforcement
	gw2    *testenv.ExtraGateway
	lb     *fixture.EdgeLB
	lbAddr string
	origin *fixture.App
	pki    *testenv.PKI
	upTLS  *gateway.UpstreamTLS
	key    []byte
	// lbState is the balancer's state file; newLB starts a balancer
	// process on it (a restart of the path executor).
	lbState string
	newLB   func() *fixture.EdgeLB
}

func newRecoveryFixture(t *testing.T) *recoveryFixture {
	t.Helper()
	dir := t.TempDir()
	pki := testenv.NewPKI(t, filepath.Join(dir, "pki"))
	origin := fixture.New()
	cert, err := tls.LoadX509KeyPair(pki.ServerCert, pki.ServerKey)
	if err != nil {
		t.Fatal(err)
	}
	oln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{cert}, ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: pki.Pool})
	if err != nil {
		t.Fatal(err)
	}
	osrv := &http.Server{Handler: origin.Handler()}
	go osrv.Serve(oln)
	t.Cleanup(func() { osrv.Close() })
	originURL := "https://" + oln.Addr().String()
	up := &gateway.UpstreamTLS{CAFile: pki.CAFile, ClientCertFile: pki.ClientCert, ClientKeyFile: pki.ClientKey}
	e := enforcementEnv(t, testenv.Options{UpstreamOverride: originURL, UpstreamTLS: up, EmergencyKey: true})
	env := e.env
	gw2 := env.AddGateway("gw-2", func(cfg *gateway.Config) {
		cfg.Upstream, cfg.UpstreamTLS = originURL, &gateway.UpstreamTLS{CAFile: pki.CAFile, ClientCertFile: pki.ClientCert, ClientKeyFile: pki.ClientKey}
	})
	putMembership(t, env, env.Members(0, gw2))
	k, err := seal.LoadKeyFile(filepath.Join(env.Dir, "secrets", "emergency.key"))
	if err != nil {
		t.Fatal(err)
	}
	key := k.Subkey(seal.PurposeActivation)
	ecert, ekey := pki.Issue(t, "emergency-path", false, time.Now().Add(24*time.Hour))
	epair, err := tls.LoadX509KeyPair(ecert, ekey)
	if err != nil {
		t.Fatal(err)
	}
	f := &recoveryFixture{enforcement: e, gw2: gw2, origin: origin, pki: pki, upTLS: up, key: key, lbState: filepath.Join(dir, "lb-state.json")}
	f.newLB = func() *fixture.EdgeLB {
		lb, err := fixture.NewEdgeLB("demo-web", key, oln.Addr().String(), &tls.Config{RootCAs: pki.Pool, ServerName: "localhost", Certificates: []tls.Certificate{epair}}, f.lbState)
		if err != nil {
			t.Fatal(err)
		}
		return lb
	}
	f.lb = f.newLB()
	f.lb.SetBackends([]fixture.LBBackend{{Name: "gw-1", Addr: env.GatewayAddr, Weight: 1}, {Name: "gw-2", Addr: gw2.Addr, Weight: 1}})
	lln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go f.lb.Serve(lln)
	t.Cleanup(func() { lln.Close() })
	f.lbAddr = lln.Addr().String()
	return f
}

// viaLB sends a request through the edge load balancer on a fresh
// connection (so each request is balanced) and returns its status and the
// Sentry request ID the response carries, if any.
func (f *recoveryFixture) viaLB(t *testing.T, path string, headers ...string) (int, string) {
	t.Helper()
	tr := &http.Transport{Proxy: nil, DisableKeepAlives: true}
	defer tr.CloseIdleConnections()
	req, _ := http.NewRequest("GET", "http://"+f.lbAddr+path, nil)
	for i := 0; i+1 < len(headers); i += 2 {
		req.Header.Set(headers[i], headers[i+1])
	}
	resp, err := (&http.Client{Transport: tr, Timeout: 20 * time.Second}).Do(req)
	if err != nil {
		t.Fatalf("via load balancer: %v", err)
	}
	io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	return resp.StatusCode, resp.Header.Get("Sentry-Request-Id")
}

// EC-11: a failed canary configuration on one gateway is rolled back
// without losing the other gateway's traffic path or the canary's evidence
// and policy state; the origin cannot be reached around the gateways; when
// every gateway fails, only an operator restoration authorized by the
// platform opens the pre-staged path, the platform records the coverage
// loss, and ending it returns traffic to the gateways with policies intact.
func TestCanaryRollbackAndEmergencyRestoration(t *testing.T) {
	f := newRecoveryFixture(t)
	env := f.env
	a := f.act(t, contract.ActionRequestDeny, contract.ModeEnforce, 1800, markerDeny(), nil)
	f.waitState(t, a.ActionID, contract.StateVerified)

	// Normal bypass is closed: the origin refuses clients without the
	// fixture CA's client certificate, and plaintext.
	if _, err := tls.Dial("tcp", strings.TrimPrefix(env.GatewayCfg.Upstream, "https://"), &tls.Config{RootCAs: f.pki.Pool, ServerName: "localhost"}); err == nil {
		if resp, err := (&http.Client{Transport: &http.Transport{Proxy: nil, TLSClientConfig: &tls.Config{RootCAs: f.pki.Pool}}}).Get(env.GatewayCfg.Upstream + "/"); err == nil {
			resp.Body.Close()
			t.Fatalf("origin served a client without a certificate: %d", resp.StatusCode)
		}
	}
	if code, id := f.viaLB(t, "/api/search?q=x", "X-Synthetic-Scanner", "1"); code != 403 || id == "" {
		t.Fatalf("matching request through the balancer: %d", code)
	}
	for i := 0; i < 6; i++ {
		if code, _ := f.viaLB(t, fmt.Sprintf("/api/search?q=lb%d", i)); code != 200 {
			t.Fatalf("benign request through the balancer: %d", code)
		}
	}
	if conns := f.lb.Connections(); conns["gw-1"] == 0 || conns["gw-2"] == 0 {
		t.Fatalf("balancer did not use both gateways: %v", conns)
	}

	// Canary: drain gw-2, restart it with a candidate configuration whose
	// upstream TLS trust is wrong, give it a canary share once it holds the
	// policy set, and check it. The canary fails: roll back.
	f.lb.SetBackends([]fixture.LBBackend{{Name: "gw-1", Addr: env.GatewayAddr, Weight: 1}, {Name: "gw-2", Addr: f.gw2.Addr, Weight: 0}})
	prior := *f.gw2.Cfg
	f.gw2.Stop()
	other := testenv.NewPKI(t, filepath.Join(t.TempDir(), "other"))
	f.gw2.Cfg.UpstreamTLS = &gateway.UpstreamTLS{CAFile: other.CAFile, ClientCertFile: f.pki.ClientCert, ClientKeyFile: f.pki.ClientKey}
	f.gw2.Start()
	env.WaitFor("candidate gw-2 holds the policy set", 10*time.Second, func() bool {
		got := f.action(t, a.ActionID)
		return got.State == contract.StateVerified && strings.HasSuffix(rolloutEntry(got, "gw-2").Instance, "/2")
	})
	f.lb.SetBackends([]fixture.LBBackend{{Name: "gw-1", Addr: env.GatewayAddr, Weight: 9}, {Name: "gw-2", Addr: f.gw2.Addr, Weight: 1}})
	canaryStart := time.Now()
	if code := sendTo(t, f.gw2.URL(), "/api/search?q=canary", "canary-check"); code != 502 {
		t.Fatalf("candidate configuration check: %d (the canary should fail)", code)
	}
	if code := sendTo(t, f.gw2.URL(), "/api/search?q=canary", "", "X-Synthetic-Scanner", "1"); code != 403 {
		t.Fatalf("candidate gateway lost its policies: %d", code)
	}
	// Roll back: the declared prior path (gw-1 only) first, then gw-2's
	// prior configuration.
	f.lb.SetBackends([]fixture.LBBackend{{Name: "gw-1", Addr: env.GatewayAddr, Weight: 1}, {Name: "gw-2", Addr: f.gw2.Addr, Weight: 0}})
	pathRestored := time.Since(canaryStart)
	for i := 0; i < 5; i++ {
		if code, _ := f.viaLB(t, fmt.Sprintf("/api/search?q=rb%d", i)); code != 200 {
			t.Fatalf("traffic after rolling the path back: %d", code)
		}
	}
	f.gw2.Stop()
	*f.gw2.Cfg = prior
	f.gw2.Start()
	if code := sendTo(t, f.gw2.URL(), "/api/search?q=again", "rollback-check"); code != 200 {
		t.Fatalf("gw-2 after configuration rollback: %d", code)
	}
	f.lb.SetBackends([]fixture.LBBackend{{Name: "gw-1", Addr: env.GatewayAddr, Weight: 1}, {Name: "gw-2", Addr: f.gw2.Addr, Weight: 1}})
	rolledBack := time.Since(canaryStart)
	t.Logf("canary: traffic path restored %v after the failed check; gw-2 serving its prior configuration after %v", pathRestored.Round(time.Millisecond), rolledBack.Round(time.Millisecond))
	// The canary's evidence is kept: the failed check is a record of an
	// upstream TLS failure from gw-2.
	failed := recordByMarker(t, env, "canary-check")
	if failed.Identity.Producer != "gw-2" || failed.HTTP.Response.Status != 502 || len(failed.HTTP.Upstream.Attempts) == 0 || failed.HTTP.Upstream.Attempts[0].Connection != "tls_failed" {
		t.Fatalf("canary evidence: producer %s status %d attempts %+v", failed.Identity.Producer, failed.HTTP.Response.Status, failed.HTTP.Upstream.Attempts)
	}
	if got := f.waitState(t, a.ActionID, contract.StateVerified); got.Rollout.Applied != 2 {
		t.Fatalf("policy state after rollback: %+v", got.Rollout)
	}

	// Every gateway fails: the balancer answers 503; nothing reaches the
	// origin around the gateways.
	before := len(f.origin.Snapshot(0))
	f.gw2.Stop()
	env.StopGateway()
	if code, _ := f.viaLB(t, "/api/search?q=down"); code != 503 {
		t.Fatalf("no gateway: %d", code)
	}
	forged := contract.SignActivation([]byte("not the pre-staged key"), contract.ActivationClaims{Target: "demo-web", RestorationID: contract.NewID("er"), ExpiresAt: time.Now().Add(time.Hour)})
	otherTarget := contract.SignActivation(f.key, contract.ActivationClaims{Target: "other-web", RestorationID: contract.NewID("er"), ExpiresAt: time.Now().Add(time.Hour)})
	expired := contract.SignActivation(f.key, contract.ActivationClaims{Target: "demo-web", RestorationID: contract.NewID("er"), ExpiresAt: time.Now().Add(-time.Second)})
	for name, act := range map[string]string{"forged": forged, "other target": otherTarget, "expired": expired, "empty": ""} {
		if err := f.lb.Activate(act); err == nil {
			t.Fatalf("%s activation opened the emergency path", name)
		}
	}
	if code, _ := f.viaLB(t, "/api/search?q=still-down"); code != 503 || len(f.origin.Snapshot(0)) != before {
		t.Fatalf("traffic reached the origin without a restoration: %d", code)
	}

	// The operator's restoration: recorded by the platform, outside the
	// failed gateways, before the path opens.
	var r contract.EmergencyRestoration
	if err := env.AdminClient().Do(context.Background(), "POST", "/v1/admin/targets/demo-web/emergency-restorations",
		contract.EmergencyRestorationRequest{Gateways: []string{"gw-1", "gw-2"}, Reason: "both gateways failed in the drill", DurationSeconds: 600, IdempotencyKey: "drill-start-1"}, &r); err != nil {
		t.Fatal(err)
	}
	if r.Coverage != "lost" || r.Activation == "" || r.StartedBy == "" {
		t.Fatalf("restoration %+v", r)
	}
	var again contract.EmergencyRestoration
	if err := env.AdminClient().Do(context.Background(), "POST", "/v1/admin/targets/demo-web/emergency-restorations",
		contract.EmergencyRestorationRequest{Gateways: []string{"gw-1"}, Reason: "second", DurationSeconds: 600, IdempotencyKey: "drill-start-2"}, &again); apiclient.Code(err) != contract.ErrConflict {
		t.Fatalf("second concurrent restoration: %v", err)
	}
	opened := time.Now()
	if err := f.lb.Activate(r.Activation); err != nil {
		t.Fatal(err)
	}
	code, id := f.viaLB(t, "/api/search?q=restored")
	t.Logf("emergency path serving %v after activation", time.Since(opened).Round(time.Millisecond))
	if code != 200 || id != "" || f.lb.Stats.Emergency.Load() == 0 {
		t.Fatalf("emergency path: %d (Sentry request ID %q)", code, id)
	}
	// Traffic on the path is not enforced: this is the recorded coverage loss.
	if code, _ := f.viaLB(t, "/api/search?q=x", "X-Synthetic-Scanner", "1"); code != 200 {
		t.Fatalf("matching request on the emergency path: %d", code)
	}
	coverage := 0
	for _, ev := range env.Events(contract.EventCoverageChanged) {
		if ev.Subject.ID == r.RestorationID {
			coverage++
		}
	}
	if coverage != 1 {
		t.Fatalf("%d coverage events for the restoration", coverage)
	}

	// Recovery: gateways back, restoration ended, path closed; the policy
	// is enforced again without any agent.
	env.StartGateway()
	f.gw2.Start()
	var ended contract.EmergencyRestoration
	if err := env.AdminClient().Do(context.Background(), "POST", "/v1/admin/targets/demo-web/emergency-restorations/"+r.RestorationID+"/end",
		contract.EndRestorationRequest{Reason: "gateways recovered"}, &ended); err != nil {
		t.Fatal(err)
	}
	// Ending is the operator's request; coverage is restored only when the
	// path executor confirms the closure.
	if ended.Coverage != "closure_pending" || ended.EndedAt == nil || ended.Retirement == "" {
		t.Fatalf("ended restoration %+v", ended)
	}
	receipt, err := f.lb.Retire(ended.Retirement)
	if err != nil {
		t.Fatal(err)
	}
	var confirmed contract.EmergencyRestoration
	if err := env.AdminClient().Do(context.Background(), "POST", "/v1/admin/targets/demo-web/emergency-restorations/"+r.RestorationID+"/closure",
		contract.ConfirmClosureRequest{Receipt: receipt}, &confirmed); err != nil {
		t.Fatal(err)
	}
	if confirmed.Coverage != "restored" || confirmed.Closure == nil || confirmed.Closure.Cause != "retired" {
		t.Fatalf("confirmed restoration %+v", confirmed)
	}
	f.lb.SetBackends([]fixture.LBBackend{{Name: "gw-1", Addr: env.GatewayAddr, Weight: 1}, {Name: "gw-2", Addr: f.gw2.Addr, Weight: 1}})
	env.WaitFor("gateways enforce again", 10*time.Second, func() bool {
		code, _ := f.viaLB(t, "/api/search?q=x", "X-Synthetic-Scanner", "1")
		return code == 403
	})
	var list contract.EmergencyRestorationList
	env.AdminClient().Do(context.Background(), "GET", "/v1/admin/targets/demo-web/emergency-restorations", nil, &list)
	if len(list.Restorations) != 1 || list.Restorations[0].Activation != "" || list.Restorations[0].Retirement != "" || list.Restorations[0].Coverage != "restored" {
		t.Fatalf("restoration list %+v", list)
	}
}

// holdEmergencyConnection sends one request over a kept-alive connection
// through the balancer and returns the open connection.
func holdEmergencyConnection(t *testing.T, addr string) net.Conn {
	t.Helper()
	c, err := net.DialTimeout("tcp", addr, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	fmt.Fprintf(c, "GET /api/search?q=held HTTP/1.1\r\nHost: localhost\r\n\r\n")
	c.SetReadDeadline(time.Now().Add(10 * time.Second))
	resp, err := http.ReadResponse(bufio.NewReader(c), nil)
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("held connection: %v %v", resp, err)
	}
	io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	return c
}

// closedSoon reports whether the peer closes c within a few seconds.
func closedSoon(c net.Conn) bool {
	c.SetReadDeadline(time.Now().Add(3 * time.Second))
	_, err := c.Read(make([]byte, 1))
	var ne net.Error
	return err != nil && !(errors.As(err, &ne) && ne.Timeout())
}

func restorationCall(t *testing.T, env *testenv.Env, path string, body, out any) error {
	t.Helper()
	return env.AdminClient().Do(context.Background(), "POST", "/v1/admin/targets/demo-web/emergency-restorations"+path, body, out)
}

// EC-14 EL-05: ending a restoration retires its activation at the path
// executor, which refuses it afterwards, also after a local deactivation and
// across its restarts, and closes established emergency connections. The
// platform reports coverage restored only for a closure receipt the path
// executor signed; the operator's end request alone is closure_pending.
func TestEndedRestorationRetiresItsActivation(t *testing.T) {
	f := newRecoveryFixture(t)
	env := f.env
	f.gw2.Stop()
	env.StopGateway()

	var r1 contract.EmergencyRestoration
	if err := restorationCall(t, env, "", contract.EmergencyRestorationRequest{Gateways: []string{"gw-1", "gw-2"}, Reason: "drill one", DurationSeconds: 600, IdempotencyKey: "drill-one-key"}, &r1); err != nil {
		t.Fatal(err)
	}
	if r1.Generation != 1 {
		t.Fatalf("first restoration generation %d", r1.Generation)
	}
	if err := f.lb.Activate(r1.Activation); err != nil {
		t.Fatal(err)
	}
	held := holdEmergencyConnection(t, f.lbAddr)
	defer held.Close()

	var ended contract.EmergencyRestoration
	if err := restorationCall(t, env, "/"+r1.RestorationID+"/end", contract.EndRestorationRequest{Reason: "drill over"}, &ended); err != nil {
		t.Fatal(err)
	}
	if ended.Coverage != "closure_pending" || ended.Retirement == "" {
		t.Fatalf("ended %+v", ended)
	}
	receipt, err := f.lb.Retire(ended.Retirement)
	if err != nil {
		t.Fatal(err)
	}
	if !closedSoon(held) || f.lb.EmergencyConnections() != 0 || f.lb.EmergencyActive() {
		t.Fatal("an established emergency connection outlived the retirement")
	}
	// The retired activation never reopens the path: not replayed at this
	// process, and not after the path executor restarts on its state.
	if err := f.lb.Activate(r1.Activation); err == nil {
		t.Fatal("a retired activation reopened the path")
	}
	if code, _ := f.viaLB(t, "/api/search?q=after-retire"); code != 503 {
		t.Fatalf("after retirement: %d", code)
	}
	if err := f.newLB().Activate(r1.Activation); err == nil {
		t.Fatal("a retired activation reopened the path after a restart")
	}

	// Only the path executor's receipt for this restoration restores
	// coverage.
	forged := contract.SignClosure([]byte("not the pre-staged key"), contract.ClosureClaims{Target: "demo-web", RestorationID: r1.RestorationID, Generation: 1, Cause: "retired", ClosedAt: time.Now()})
	other := contract.SignClosure(f.key, contract.ClosureClaims{Target: "demo-web", RestorationID: contract.NewID("er"), Generation: 1, Cause: "retired", ClosedAt: time.Now()})
	for name, rc := range map[string]string{"forged": forged, "other restoration": other, "activation as receipt": r1.Activation} {
		if err := restorationCall(t, env, "/"+r1.RestorationID+"/closure", contract.ConfirmClosureRequest{Receipt: rc}, nil); apiclient.Code(err) != contract.ErrInvalidRequest {
			t.Fatalf("%s receipt: %v", name, err)
		}
	}
	var confirmed contract.EmergencyRestoration
	if err := restorationCall(t, env, "/"+r1.RestorationID+"/closure", contract.ConfirmClosureRequest{Receipt: receipt}, &confirmed); err != nil {
		t.Fatal(err)
	}
	if confirmed.Coverage != "restored" || confirmed.Closure.Cause != "retired" || confirmed.Closure.ConnectionsClosed != 1 {
		t.Fatalf("confirmed %+v closure %+v", confirmed, confirmed.Closure)
	}

	// A path closed locally at the balancer (the platform not yet told):
	// the deactivated generation cannot reopen it either, and its receipt
	// both ends the restoration and restores coverage.
	lb2 := f.newLB()
	lb2.SetBackends(nil)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go lb2.Serve(ln)
	var r2 contract.EmergencyRestoration
	if err := restorationCall(t, env, "", contract.EmergencyRestorationRequest{Gateways: []string{"gw-1"}, Reason: "drill two", DurationSeconds: 600, IdempotencyKey: "drill-two-key"}, &r2); err != nil {
		t.Fatal(err)
	}
	if r2.Generation != 2 || lb2.Activate(r2.Activation) != nil {
		t.Fatalf("second restoration generation %d", r2.Generation)
	}
	held2 := holdEmergencyConnection(t, ln.Addr().String())
	defer held2.Close()
	receipt2, err := lb2.Deactivate()
	if err != nil || receipt2 == "" || !closedSoon(held2) {
		t.Fatalf("local deactivation: %v", err)
	}
	if lb2.Activate(r2.Activation) == nil || f.newLB().Activate(r2.Activation) == nil {
		t.Fatal("a deactivated activation reopened the path")
	}
	if err := restorationCall(t, env, "/"+r2.RestorationID+"/closure", contract.ConfirmClosureRequest{Receipt: receipt2}, &confirmed); err != nil {
		t.Fatal(err)
	}
	if confirmed.Coverage != "restored" || confirmed.EndedAt == nil || confirmed.Closure.Cause != "deactivated" || !strings.Contains(confirmed.EndReason, "deactivated") {
		t.Fatalf("confirmed after local deactivation %+v", confirmed)
	}
	// EL2-02: ending again returns the retirement of the same generation
	// (also for a restoration the path closed first) and changes nothing.
	var again1, again2 contract.EmergencyRestoration
	if err := restorationCall(t, env, "/"+r1.RestorationID+"/end", contract.EndRestorationRequest{Reason: "repeated"}, &again1); err != nil || again1.Retirement != ended.Retirement || again1.EndReason != "drill over" {
		t.Fatalf("repeated end: %v %+v", err, again1)
	}
	if err := restorationCall(t, env, "/"+r2.RestorationID+"/end", contract.EndRestorationRequest{Reason: "after closure"}, &again2); err != nil || again2.Retirement == "" || again2.Coverage != "restored" {
		t.Fatalf("end after closure: %v %+v", err, again2)
	}
	if _, err := lb2.Retire(again2.Retirement); err != nil {
		t.Fatalf("retirement after a local deactivation: %v", err)
	}
	kinds := []string{}
	for _, ev := range env.Events(contract.EventCoverageChanged) {
		var d struct {
			Coverage string `json:"coverage"`
		}
		json.Unmarshal(ev.Data, &d)
		kinds = append(kinds, ev.Subject.ID[:5]+":"+d.Coverage)
	}
	if want := []string{r1.RestorationID[:5] + ":lost", r1.RestorationID[:5] + ":closure_pending", r1.RestorationID[:5] + ":restored", r2.RestorationID[:5] + ":lost", r2.RestorationID[:5] + ":restored"}; strings.Join(kinds, " ") != strings.Join(want, " ") {
		t.Fatalf("coverage events %v", kinds)
	}
}

// EL-05: an activation's expiry closes the path and its established
// connections by itself, with a closure receipt; an activation without a
// restoration generation is refused.
func TestEmergencyPathExpiryClosesConnections(t *testing.T) {
	f := newRecoveryFixture(t)
	f.gw2.Stop()
	f.env.StopGateway()
	short := contract.SignActivation(f.key, contract.ActivationClaims{Target: "demo-web", RestorationID: contract.NewID("er"), Generation: 7, ExpiresAt: time.Now().Add(1500 * time.Millisecond)})
	if err := f.lb.Activate(contract.SignActivation(f.key, contract.ActivationClaims{Target: "demo-web", RestorationID: contract.NewID("er"), ExpiresAt: time.Now().Add(time.Hour)})); err == nil {
		t.Fatal("an activation without a generation opened the path")
	}
	if err := f.lb.Activate(short); err != nil {
		t.Fatal(err)
	}
	held := holdEmergencyConnection(t, f.lbAddr)
	defer held.Close()
	held.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := held.Read(make([]byte, 1)); err == nil {
		t.Fatal("the connection outlived the activation")
	}
	claims, err := contract.OpenClosure(f.key, f.lb.Receipt())
	if err != nil || claims.Cause != "expired" || claims.Generation != 7 || claims.ConnectionsClosed != 1 {
		t.Fatalf("expiry receipt %+v %v", claims, err)
	}
	if f.lb.Activate(short) == nil {
		t.Fatal("an expired activation reopened the path")
	}
}
