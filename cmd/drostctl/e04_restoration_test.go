package main

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/drost-ai/sentry/internal/apiclient"
	"github.com/drost-ai/sentry/internal/contract"
	"github.com/drost-ai/sentry/internal/emergency"
	"github.com/drost-ai/sentry/internal/frontdoor"
	"github.com/drost-ai/sentry/internal/restorepath"
	"github.com/drost-ai/sentry/internal/tlsfiles"
)

func buildEdgeBinaries(t *testing.T, dir string) {
	t.Helper()
	root, _ := filepath.Abs(filepath.Join("..", ".."))
	for _, b := range []string{"sentry-frontdoor", "sentry-restoration"} {
		cmd := exec.Command("go", "build", "-o", filepath.Join(dir, b), "./cmd/"+b)
		cmd.Dir = root
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("build %s: %v\n%s", b, err, out)
		}
	}
}

func startProcess(t *testing.T, logDir, name string, args ...string) *exec.Cmd {
	t.Helper()
	logf, err := os.Create(filepath.Join(logDir, filepath.Base(name)+".log"))
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(name, args...)
	cmd.Stdout, cmd.Stderr = logf, logf
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		cmd.Process.Signal(syscall.SIGTERM)
		cmd.Wait()
		logf.Close()
	})
	return cmd
}

func waitHealthy(t *testing.T, url string) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		if resp, err := http.Get(url); err == nil {
			resp.Body.Close()
			if resp.StatusCode == 200 {
				return
			}
		}
		time.Sleep(100 * time.Millisecond)
	}
	t.Fatalf("%s did not become healthy", url)
}

func emergencyCLI(t *testing.T, bin string, args ...string) (string, error) {
	t.Helper()
	out, err := exec.Command(filepath.Join(bin, "drostctl"), append([]string{"emergency"}, args...)...).CombinedOutput()
	return string(out), err
}

func killProcess(t *testing.T, stateDir, name string) {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(stateDir, "run", name+".pid"))
	if err != nil {
		t.Fatal(err)
	}
	var rec struct {
		PID int `json:"pid"`
	}
	json.Unmarshal(data, &rec)
	syscall.Kill(rec.PID, syscall.SIGKILL)
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) && syscall.Kill(rec.PID, 0) == nil {
		time.Sleep(50 * time.Millisecond)
	}
}

// E04 CP-05 prototype (E04-A11, E04-A13): the independent front door in
// front of a real gateway's restricted PROXY v2 TLS listener carries the
// actual client source; with the gateway and the platform killed, the
// operator restores verified traffic through the pre-staged TLS path with
// an offline-signed activation, well inside 60 seconds; ending it closes
// the established restoration connection, returns a verified closure
// receipt, and traffic goes through Sentry again after the platform and
// gateway return. The front door's audit log records the coverage loss.
func TestE04RestorationPrototypeWithRealProcesses(t *testing.T) {
	if testing.Short() {
		t.Skip("real processes")
	}
	work := t.TempDir()
	bin := filepath.Join(work, "bin")
	buildBinaries(t, bin)
	buildEdgeBinaries(t, bin)
	dir := filepath.Join(work, "install")
	os.Mkdir(dir, 0o700)
	profile := writeEdgeProfile(t, dir, bin, "proxy-v2", func(p map[string]any) {
		e := p["edge"].(map[string]any)
		e["tls"] = map[string]any{"source": "local_ca", "client_auth": "none", "min_version": "1.2"}
		e["protocols"].(map[string]any)["http2"] = true
	})
	if out, err := drostctl(t, bin, "apply", "-profile", profile, "-auto-approve"); err != nil {
		t.Fatalf("apply: %v\n%s", err, out)
	}
	t.Cleanup(func() { drostctl(t, bin, "stop", "-profile", profile) })
	if out, err := drostctl(t, bin, "start", "-profile", profile); err != nil {
		t.Fatalf("start: %v\n%s", err, out)
	}
	var prof map[string]any
	data, _ := os.ReadFile(profile)
	json.Unmarshal(data, &prof)
	gatewayAddr := prof["gateway"].(map[string]any)["listen"].(string)
	originAddr := prof["fixture"].(map[string]any)["listen"].(string)
	platformURL := "http://" + prof["platform"].(map[string]any)["listen"].(string)
	state := filepath.Join(dir, ".state")
	caFile := filepath.Join(state, "secrets", "clients", "edge-ca.pem")
	serverCert := filepath.Join(state, "secrets", "gateway", "tls", "server.crt")
	serverKey := filepath.Join(state, "secrets", "gateway", "tls", "server.key")

	// The operator's restoration authority and the edge components, each
	// with its own files: nothing here is a platform credential.
	edge := filepath.Join(work, "edge")
	op := filepath.Join(work, "operator")
	os.Mkdir(edge, 0o700)
	os.Mkdir(op, 0o700)
	if out, err := emergencyCLI(t, bin, "keygen", "-key", filepath.Join(op, "operator.key"), "-public", filepath.Join(edge, "operator.pub")); err != nil {
		t.Fatalf("keygen: %v\n%s", err, out)
	}
	fdKey, err := emergency.GenerateKey(emergency.RoleFrontDoor, filepath.Join(edge, "frontdoor.key"))
	if err != nil {
		t.Fatal(err)
	}
	fdPub, _ := json.Marshal(fdKey.Public())
	os.WriteFile(filepath.Join(op, "frontdoor.pub"), fdPub, 0o644)
	for _, f := range []string{"server.crt", "server.key"} {
		src := map[string]string{"server.crt": serverCert, "server.key": serverKey}[f]
		b, _ := os.ReadFile(src)
		os.WriteFile(filepath.Join(edge, f), b, 0o600)
	}
	restPort, restHealth, fdPort, fdControl := freePort(t), freePort(t), freePort(t), freePort(t)
	writeJSON := func(name string, v any) string {
		b, _ := json.MarshalIndent(v, "", "  ")
		path := filepath.Join(edge, name)
		os.WriteFile(path, b, 0o600)
		return path
	}
	restCfg := writeJSON("restoration.json", restorepath.Config{Format: restorepath.ConfigFormat, Installation: "edge-proxy-v2", Target: "demo-web",
		Listen: fmt.Sprintf("127.0.0.1:%d", restPort), HealthListen: fmt.Sprintf("127.0.0.1:%d", restHealth), AllowedPeers: []string{"127.0.0.1/32"},
		TLS: tlsfiles.Config{CertFile: "server.crt", KeyFile: "server.key"}, Upstream: "http://" + originAddr})
	fdCfg := writeJSON("frontdoor.json", frontdoor.Config{Format: frontdoor.ConfigFormat, Installation: "edge-proxy-v2", Target: "demo-web",
		Listeners:        []frontdoor.ListenerConfig{{ID: "public", Listen: fmt.Sprintf("127.0.0.1:%d", fdPort)}},
		Gateways:         []frontdoor.Backend{{Name: "gw-1", Addr: gatewayAddr, Weight: 100}},
		Destination:      frontdoor.Destination{ID: "restoration", Addr: fmt.Sprintf("127.0.0.1:%d", restPort), ClientAuth: "none"},
		OperatorKeyFiles: []string{"operator.pub"}, ReceiptKeyFile: "frontdoor.key", StateDir: "frontdoor-state", ControlListen: fmt.Sprintf("127.0.0.1:%d", fdControl)})
	startProcess(t, work, filepath.Join(bin, "sentry-restoration"), "serve", "-config", restCfg)
	startProcess(t, work, filepath.Join(bin, "sentry-frontdoor"), "serve", "-config", fdCfg)
	waitHealthy(t, fmt.Sprintf("http://127.0.0.1:%d/healthz", restHealth))
	control := fmt.Sprintf("http://127.0.0.1:%d", fdControl)
	waitHealthy(t, control+"/healthz")
	fdAddr := fmt.Sprintf("127.0.0.1:%d", fdPort)
	ctx := context.Background()

	// Normal path: through the front door into the gateway's restricted
	// PROXY v2 TLS listener; the platform records the PROXY v2 source.
	since := time.Now().UTC().Add(-time.Second)
	if code, err := emergency.VerifyThrough(ctx, "https://localhost/api/search?q=frontdoor", fdAddr, caFile, 10*time.Second); err != nil || code != 200 {
		t.Fatalf("normal path: %d %v", code, err)
	}
	token, err := apiclient.ReadTokenFile(filepath.Join(state, "secrets", "clients", "reader.token"))
	if err != nil {
		t.Fatal(err)
	}
	reader := apiclient.New(platformURL, token, nil)
	identity := ""
	for deadline := time.Now().Add(15 * time.Second); time.Now().Before(deadline) && identity == ""; time.Sleep(200 * time.Millisecond) {
		var page contract.ObservationPage
		if err := reader.Do(ctx, "POST", "/v1/observations/query", contract.ObservationQuery{Target: "demo-web", Since: &since, Limit: 200}, &page); err == nil {
			for _, o := range page.Observations {
				if o.HTTP != nil && o.Source != nil && o.Source.Resolution == contract.MethodProxyProtocolV2 {
					identity = o.Source.Key
				}
			}
		}
	}
	if identity != "client:127.0.0.1" {
		t.Fatalf("recorded client identity %q", identity)
	}

	// The gateway and the platform fail. With no route the front door
	// closes connections; it never answers for the application.
	killProcess(t, state, "gateway")
	killProcess(t, state, "platform")
	if _, err := emergency.VerifyThrough(ctx, "https://localhost/", fdAddr, caFile, time.Second); err == nil {
		t.Fatal("traffic answered with the gateway down and no restoration")
	}

	// Operator restoration, signed offline, verified through the path.
	outageFrom := time.Now().UTC()
	out, err := emergencyCLI(t, bin, "activate", "-frontdoor", control, "-key", filepath.Join(op, "operator.key"), "-cert", filepath.Join(edge, "server.crt"),
		"-reason", "gateway and platform down (prototype drill)", "-duration", "600",
		"-verify-url", "https://localhost/api/search?q=restored", "-verify-addr", fdAddr, "-verify-ca", caFile)
	if err != nil {
		t.Fatalf("activate: %v\n%s", err, out)
	}
	var act emergency.ActivateResult
	json.Unmarshal([]byte(out[strings.Index(out, "{"):]), &act)
	if act.VerifyStatus != 200 || act.CommandToTraffic <= 0 || act.CommandToTraffic > 60 {
		t.Fatalf("activation result %+v", act)
	}
	t.Logf("operator command to verified restored traffic: %.3f s", act.CommandToTraffic)
	if out, err := emergencyCLI(t, bin, "activate", "-frontdoor", control, "-key", filepath.Join(op, "operator.key"), "-cert", filepath.Join(edge, "server.crt"), "-reason", "again"); err == nil {
		t.Fatalf("second activation while open succeeded:\n%s", out)
	}

	// An established restoration connection is closed by the retirement.
	held, err := newHeldConnection(fdAddr, caFile)
	if err != nil {
		t.Fatal(err)
	}
	out, err = emergencyCLI(t, bin, "end", "-frontdoor", control, "-key", filepath.Join(op, "operator.key"), "-frontdoor-key", filepath.Join(op, "frontdoor.pub"))
	if err != nil {
		t.Fatalf("end: %v\n%s", err, out)
	}
	var end emergency.EndResult
	json.Unmarshal([]byte(out[strings.Index(out, "{"):]), &end)
	if !end.ReceiptVerified || end.Cause != emergency.CauseRetired || end.ConnectionsClosed < 1 || end.RestorationID != act.RestorationID {
		t.Fatalf("end result %+v", end)
	}
	if !held.closed(3 * time.Second) {
		t.Fatal("established restoration connection survived retirement")
	}
	if _, err := emergency.VerifyThrough(ctx, "https://localhost/", fdAddr, caFile, time.Second); err == nil {
		t.Fatal("restoration path still answered after retirement")
	}
	outageTo := time.Now().UTC()

	// Sentry returns: traffic goes through the gateway again.
	if out, err := drostctl(t, bin, "start", "-profile", profile); err != nil {
		t.Fatalf("restart: %v\n%s", err, out)
	}
	if code, err := emergency.VerifyThrough(ctx, "https://localhost/api/search?q=back", fdAddr, caFile, 30*time.Second); err != nil || code != 200 {
		t.Fatalf("after return: %d %v", code, err)
	}

	// The audit log, verified against the key recorded at installation.
	out, err = emergencyCLI(t, bin, "audit", "-frontdoor", control, "-frontdoor-key", filepath.Join(op, "frontdoor.pub"))
	if err != nil {
		t.Fatalf("audit: %v\n%s", err, out)
	}
	for _, kind := range []string{emergency.AuditActivationAccepted, emergency.AuditConnection, emergency.AuditRetirementAccepted, emergency.AuditClosure} {
		if !strings.Contains(out, `"kind": "`+kind+`"`) {
			t.Errorf("audit lacks %s:\n%s", kind, out)
		}
	}
	if !strings.Contains(out, `"captured_by_sentry": false`) {
		t.Errorf("restored connection not recorded as uncaptured:\n%s", out)
	}

	// CP-11: the returned platform reconciles the front door's log
	// against the receipt key its configuration records. The local
	// profile predates the frontdoors field, so the platform is restarted
	// here with a copy of its configuration that adds it.
	killProcess(t, state, "platform")
	var pcfg map[string]any
	data, _ = os.ReadFile(filepath.Join(state, "config", "platform.json"))
	json.Unmarshal(data, &pcfg)
	os.WriteFile(filepath.Join(state, "secrets", "platform", "frontdoor-receipt-key.json"), fdPub, 0o600)
	pcfg["frontdoors"] = []map[string]any{{"target": "demo-web", "installation": "edge-proxy-v2", "receipt_key_file": "../secrets/platform/frontdoor-receipt-key.json"}}
	data, _ = json.Marshal(pcfg)
	patched := filepath.Join(state, "config", "platform-reconcile.json")
	os.WriteFile(patched, data, 0o600)
	t.Cleanup(func() { os.Remove(patched) })
	startProcess(t, work, filepath.Join(bin, "sentry-platform"), "serve", "-config", patched)
	adminToken, err := apiclient.ReadTokenFile(filepath.Join(state, "secrets", "clients", "admin.token"))
	if err != nil {
		t.Fatal(err)
	}
	admin := apiclient.New(platformURL, adminToken, nil)
	for deadline := time.Now().Add(15 * time.Second); ; time.Sleep(100 * time.Millisecond) {
		var h contract.Health
		if admin.Do(ctx, "GET", "/v1/health", nil, &h) == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("platform did not return")
		}
	}
	fdc, err := emergency.NewClient(control)
	if err != nil {
		t.Fatal(err)
	}
	lines, _, err := fdc.AuditLines(ctx, 0, 500)
	if err != nil {
		t.Fatal(err)
	}
	imp := contract.FrontDoorAuditImport{LogID: emergency.LineSHA256(lines[0])}
	for _, l := range lines {
		imp.Lines = append(imp.Lines, string(l))
	}
	var rec contract.FrontDoorReconciliation
	if err := admin.Do(ctx, "POST", "/v1/admin/targets/demo-web/frontdoor-audit", imp, &rec); err != nil {
		t.Fatal(err)
	}
	if len(rec.Restorations) != 1 {
		t.Fatalf("reconciliation %+v", rec)
	}
	or := rec.Restorations[0]
	if or.RestorationID != act.RestorationID || or.Coverage != "restored" || or.Closure == nil || or.Closure.Cause != emergency.CauseRetired || or.Closure.ConnectionsClosed != end.ConnectionsClosed ||
		or.Traffic.RecordedConnections < 2 || or.Traffic.CapturedBySentry || or.FrontDoorKeyID != fdKey.KeyID {
		t.Fatalf("reconciled restoration %+v", or)
	}
	// Traffic on the restoration path is counted, never evidence.
	var page contract.ObservationPage
	if err := reader.Do(ctx, "POST", "/v1/observations/query", contract.ObservationQuery{Target: "demo-web", Since: &outageFrom, Until: &outageTo, Limit: 200}, &page); err != nil {
		t.Fatal(err)
	}
	if len(page.Observations) != 0 {
		t.Fatalf("%d observations during the restoration", len(page.Observations))
	}
	t.Logf("reconciled: %d restored connections, %d bytes to clients, coverage %s", or.Traffic.RecordedConnections, or.Traffic.BytesToClients, or.Coverage)
}

// heldConnection is a TLS connection through the front door kept open
// after one request.
type heldConnection struct{ c *tls.Conn }

func newHeldConnection(addr, caFile string) (*heldConnection, error) {
	data, err := os.ReadFile(caFile)
	if err != nil {
		return nil, err
	}
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(data)
	c, err := tls.Dial("tcp", addr, &tls.Config{ServerName: "localhost", RootCAs: pool, NextProtos: []string{"http/1.1"}})
	if err != nil {
		return nil, err
	}
	fmt.Fprintf(c, "GET /api/search?q=held HTTP/1.1\r\nHost: localhost\r\n\r\n")
	c.SetReadDeadline(time.Now().Add(5 * time.Second))
	resp, err := http.ReadResponse(bufio.NewReader(c), nil)
	if err != nil {
		c.Close()
		return nil, err
	}
	io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	return &heldConnection{c: c}, nil
}

func (h *heldConnection) closed(within time.Duration) bool {
	defer h.c.Close()
	h.c.SetReadDeadline(time.Now().Add(within))
	_, err := h.c.Read(make([]byte, 1))
	var ne net.Error
	return err != nil && !(errors.As(err, &ne) && ne.Timeout())
}
