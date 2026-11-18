package main

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/drost-ai/sentry/internal/contract"
	"github.com/drost-ai/sentry/internal/emergency"
	"github.com/drost-ai/sentry/internal/frontdoor"
	"github.com/drost-ai/sentry/internal/gateway"
	"github.com/drost-ai/sentry/internal/platform/sizing"
	"github.com/drost-ai/sentry/internal/sensor/agent"
)

type observationChild struct {
	cmd  *exec.Cmd
	log  string
	done chan error
}

func startObservationChild(t *testing.T, bin, state, label string, args ...string) observationChild {
	t.Helper()
	filename := filepath.Join(state, label+".log")
	f, err := os.OpenFile(filename, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	cmd := exec.CommandContext(t.Context(), bin, args...)
	cmd.Dir = state
	cmd.Env = []string{"PATH=/usr/bin:/bin", "HOME=" + state, "TMPDIR=" + state, "GOTRACEBACK=all"}
	// Runtime tracebacks go to the captured log. Go's normal SIGQUIT
	// exit does not request an OS core dump.
	cmd.Stdout, cmd.Stderr = f, f
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	p := observationChild{cmd: cmd, log: filename, done: make(chan error, 1)}
	go func() {
		p.done <- cmd.Wait()
		close(p.done)
	}()
	t.Cleanup(func() {
		_ = cmd.Process.Kill()
		<-p.done
	})
	return p
}

func waitObservation(t *testing.T, desc string, ready func() bool) {
	t.Helper()
	deadline := time.Now().Add(12 * time.Second)
	for time.Now().Before(deadline) {
		if ready() {
			return
		}
		time.Sleep(25 * time.Millisecond)
	}
	t.Fatalf("%s did not become ready", desc)
}

func stopObservationChild(t *testing.T, child observationChild, crash bool) {
	t.Helper()
	signal := syscall.SIGTERM
	if crash {
		signal = syscall.SIGQUIT
	}
	if err := child.cmd.Process.Signal(signal); err != nil {
		t.Fatal(err)
	}
	waitObservationExit(t, child, crash)
}

func waitObservationExit(t *testing.T, child observationChild, crash bool) {
	t.Helper()
	select {
	case err := <-child.done:
		trace := observationRead(t, child.log)
		if crash {
			if err == nil || !bytes.Contains(trace, []byte("SIGQUIT: quit")) ||
				!bytes.Contains(trace, []byte("goroutine ")) {
				t.Fatalf("%s missing forced crash diagnostic", filepath.Base(child.log))
			}
		} else if err != nil {
			t.Fatalf("%s did not shut down: %v\n%s", filepath.Base(child.log), err, trace)
		}
	case <-time.After(10 * time.Second):
		t.Fatalf("%s did not exit", filepath.Base(child.log))
	}
}

func observationWrite(t *testing.T, dir, name string, value any) string {
	t.Helper()
	data, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, name)
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}
	return path
}

func observationRead(t *testing.T, path string) []byte {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func TestObservationStackNoContent(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("uses a distinct Linux loopback client address")
	}
	root, inputRoot := t.TempDir(), t.TempDir()
	bin := os.Getenv("SENTRY_TEST_PRIVACY_BIN_DIR")
	if bin == "" {
		bin = t.TempDir()
		repo, err := filepath.Abs("../..")
		if err != nil {
			t.Fatal(err)
		}
		for _, b := range []string{"sentry-frontdoor", "sentry-gateway", "sentry-sensor", "sentry-platform", "drostctl"} {
			cmd := exec.CommandContext(t.Context(), "go", "build", "-o", filepath.Join(bin, b), "./cmd/"+b)
			cmd.Dir = repo
			if out, err := cmd.CombinedOutput(); err != nil {
				t.Fatalf("build %s: %v\n%s", b, err, out)
			}
		}
	}
	exe := func(name string) string { return filepath.Join(bin, name) }
	const installation = "synthetic-privacy"
	const target = "web"
	const clientIP = "127.137.241.193"
	seeds := map[string]string{"client-address": clientIP}
	for _, field := range []string{"request-body", "response-body", "request-header", "response-header", "path", "query",
		"cookie", "set-cookie", "bearer", "sensor-object"} {
		seeds[field] = observationCanary(t, field)
	}
	needles := observationNeedles(t, seeds)
	activeExchange := make(chan struct{}, 1)
	releaseExchange := make(chan struct{})
	defer close(releaseExchange)
	app := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		if err != nil || string(body) != seeds["request-body"] || r.URL.Path != "/"+seeds["path"] ||
			r.URL.Query().Get("fixture") != seeds["query"] || r.Header.Get("X-Canary") != seeds["request-header"] ||
			r.Header.Get("Cookie") != "fixture="+seeds["cookie"] || r.Header.Get("Authorization") != "Bearer "+seeds["bearer"] {
			w.WriteHeader(400)
			return
		}
		if r.Header.Get("X-Fixture-Block") == "yes" {
			activeExchange <- struct{}{}
			select {
			case <-releaseExchange:
			case <-r.Context().Done():
			}
		}
		w.Header().Set("X-Canary", seeds["response-header"])
		w.Header().Set("Set-Cookie", "fixture="+seeds["set-cookie"])
		_, _ = io.WriteString(w, seeds["response-body"])
	}))
	t.Cleanup(app.Close)
	platformSink := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		t.Error("observing gateway attempted a platform write")
	}))
	t.Cleanup(platformSink.Close)
	addr := func() string { return fmt.Sprintf("127.0.0.1:%d", freePort(t)) }
	gatewayAddr, frontdoorAddr, controlAddr := addr(), addr(), addr()
	gatewayRing := filepath.Join(root, "gateway-observation")
	sensorRing := filepath.Join(root, "sensor-observation")
	archiveDir := filepath.Join(root, "archive")
	catalogDir := filepath.Join(root, "catalog")
	gatewaySpool := filepath.Join(root, "gateway-spool")
	sensorOutbox := filepath.Join(root, "sensor-outbox")
	dormant := []string{archiveDir, catalogDir, gatewaySpool, sensorOutbox}
	for _, dir := range dormant {
		if err := os.Mkdir(dir, 0700); err != nil {
			t.Fatal(err)
		}
		observationWrite(t, dir, "prior-state.json", map[string]int{"synthetic_prior": 1})
	}
	kube := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v1/namespaces/kube-system" {
			http.NotFound(w, r)
			return
		}
		_, _ = io.WriteString(w, `{"metadata":{"uid":"9d2643e6-2801-41b6-815c-f53dc14edde8"}}`)
	}))
	t.Cleanup(kube.Close)
	ca := filepath.Join(inputRoot, "ca.pem")
	if err := os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: kube.Certificate().Raw}), 0600); err != nil {
		t.Fatal(err)
	}
	tlsKey := filepath.Join(inputRoot, "gateway-tls.key")
	keyBytes, err := x509.MarshalPKCS8PrivateKey(kube.TLS.Certificates[0].PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(tlsKey, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyBytes}), 0600); err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(kube.Certificate())
	gw := gateway.Config{Format: gateway.ConfigFormatV2, Installation: installation, Target: target, Producer: "gw",
		Activation: gateway.ActivationObserving, Observation: &gateway.ObservationConfig{ReportDir: gatewayRing, RouteID: "upstream"},
		Upstream: app.URL, PlatformURL: platformSink.URL, StateDir: gatewaySpool, CaptureFailurePolicy: contract.CaptureAvailabilityPreferred,
		Trust: &gateway.TrustConfig{RuleID: "synthetic-trust", Revision: 1},
		Listeners: []gateway.ListenerConfig{{ID: "frontdoor", Kind: contract.ListenerProxyV2, Listen: gatewayAddr,
			AllowedSenders: []string{"127.0.0.1/32"}, ProxyHeaderTimeoutMS: 500,
			TLS: &gateway.TLSConfig{CertFile: ca, KeyFile: tlsKey, HTTP2: new(true)}}},
	}
	gwConf := observationWrite(t, root, "gateway.json", gw)
	operator, err := emergency.GenerateKey(emergency.RoleOperator, filepath.Join(inputRoot, "operator.key"))
	if err != nil {
		t.Fatal(err)
	}
	operatorPub := observationWrite(t, inputRoot, "operator.json", operator.Public())
	receipt := filepath.Join(inputRoot, "frontdoor.key")
	if _, err := emergency.GenerateKey(emergency.RoleFrontDoor, receipt); err != nil {
		t.Fatal(err)
	}
	restored := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		data, err := io.ReadAll(r.Body)
		if err != nil || string(data) != seeds["request-body"] || r.Header.Get("Authorization") != "Bearer "+seeds["bearer"] {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		w.Header().Set("X-Fixture-Path", "restoration")
		_, _ = io.WriteString(w, seeds["response-body"])
	}))
	t.Cleanup(restored.Close)
	fd := frontdoor.Config{Format: frontdoor.ConfigFormat, Installation: installation, Target: target,
		Activation:     frontdoor.ActivationObserving,
		Listeners:      []frontdoor.ListenerConfig{{ID: "client", Listen: frontdoorAddr}},
		Gateways:       []frontdoor.Backend{{Name: "gw", Addr: gatewayAddr, Weight: 1}},
		Destination:    frontdoor.Destination{ID: "restoration", Addr: restored.Listener.Addr().String(), ClientAuth: "none"},
		ReceiptKeyFile: receipt, OperatorKeyFiles: []string{operatorPub}, StateDir: filepath.Join(root, "frontdoor-state"),
		ControlListen: controlAddr,
	}
	fdConf := observationWrite(t, root, "frontdoor.json", fd)

	audit := filepath.Join(inputRoot, "audit.log")
	if err := os.WriteFile(audit, nil, 0600); err != nil {
		t.Fatal(err)
	}
	sensor := agent.Config{Format: agent.ConfigFormat, Revision: 1, Installation: installation, Activation: agent.ActivationObserving,
		Observation: &agent.ObservationConfig{ReportDir: sensorRing}, Scope: agent.ScopeCluster,
		Kubernetes: &agent.KubernetesConfig{Server: kube.URL, CAFile: ca},
		StateDir:   sensorOutbox, Audit: &agent.AuditConfig{LogFile: audit, APIServerVersion: "v1.36.4"},
		Targets: []agent.TargetConfig{{Target: target, Producer: "audit-{cluster}", Namespaces: []string{"sample"}, Planes: []string{"audit"}}},
	}
	sensorConf := observationWrite(t, root, "sensor.json", sensor)
	start := func(suffix string) (observationChild, observationChild, observationChild) {
		g := startObservationChild(t, exe("sentry-gateway"), root, "gateway-"+suffix, "serve", "-config", gwConf)
		f := startObservationChild(t, exe("sentry-frontdoor"), root, "frontdoor-"+suffix, "serve", "-config", fdConf)
		s := startObservationChild(t, exe("sentry-sensor"), root, "sensor-"+suffix, "-config", sensorConf)
		waitObservation(t, "gateway listener", func() bool {
			c, err := net.DialTimeout("tcp", gatewayAddr, 50*time.Millisecond)
			if err == nil {
				c.Close()
			}
			return err == nil
		})
		waitObservation(t, "frontdoor listener", func() bool {
			c, err := net.DialTimeout("tcp", frontdoorAddr, 50*time.Millisecond)
			if err == nil {
				c.Close()
			}
			return err == nil
		})
		waitObservation(t, "sensor audit reader", func() bool {
			data, _ := os.ReadFile(s.log)
			return bytes.Contains(data, []byte("sensor observation source ready"))
		})
		return g, f, s
	}
	send := func(block, h2 bool) (*http.Response, error) {
		transport := &http.Transport{DialContext: (&net.Dialer{LocalAddr: &net.TCPAddr{IP: net.ParseIP(clientIP)}}).DialContext, DisableKeepAlives: true,
			TLSClientConfig: &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}, ForceAttemptHTTP2: h2}
		cl := &http.Client{Transport: transport, Timeout: 8 * time.Second}
		req, err := http.NewRequestWithContext(t.Context(), "POST", "https://"+frontdoorAddr+"/"+url.PathEscape(seeds["path"])+
			"?fixture="+url.QueryEscape(seeds["query"]), strings.NewReader(seeds["request-body"]))
		if err != nil {
			return nil, err
		}
		req.Header.Set("X-Canary", seeds["request-header"])
		req.Header.Set("Cookie", "fixture="+seeds["cookie"])
		req.Header.Set("Authorization", "Bearer "+seeds["bearer"])
		if block {
			req.Header.Set("X-Fixture-Block", "yes")
		}
		return cl.Do(req)
	}
	addAudit := func(id string) {
		f, err := os.OpenFile(audit, os.O_WRONLY|os.O_APPEND, 0600)
		if err != nil {
			t.Fatal(err)
		}
		defer f.Close()
		err = json.NewEncoder(f).Encode(map[string]any{
			"kind": "Event", "apiVersion": "audit.k8s.io/v1", "auditID": id, "level": "RequestResponse",
			"stage": "ResponseComplete", "stageTimestamp": time.Now().UTC(), "verb": "get",
			"requestURI": "/api/v1/namespaces/sample/pods/demo", "objectRef": map[string]string{"resource": "pods", "namespace": "sample", "name": "demo"},
			"user": map[string]string{"username": "synthetic"}, "requestObject": map[string]string{"note": seeds["sensor-object"]},
		})
		if err != nil {
			t.Fatal(err)
		}
	}

	gwFirst, fdFirst, sensorFirst := start("first")
	firstTime := time.Now().UTC().Truncate(24 * time.Hour)
	for _, h2 := range []bool{false, true} {
		res, err := send(false, h2)
		if err != nil {
			t.Fatal("canary HTTP exchange failed")
		}
		content, err := io.ReadAll(res.Body)
		res.Body.Close()
		if err != nil || res.StatusCode != 200 || (res.ProtoMajor == 2) != h2 || string(content) != seeds["response-body"] ||
			res.Header.Get("X-Canary") != seeds["response-header"] || res.Header.Get("Set-Cookie") != "fixture="+seeds["set-cookie"] {
			t.Fatal("canary HTTP exchange did not reach both ends")
		}
	}
	restorationID := emergency.NewRestorationID()
	now := time.Now().UTC()
	activation := emergency.Activation{
		Installation: installation, Target: target, RestorationID: restorationID, Generation: 1,
		Destination: fd.Destination.ID, ClientAuth: fd.Destination.ClientAuth,
		CertSHA256: fmt.Sprintf("%x", sha256.Sum256(restored.Certificate().Raw)),
		Reason:     "synthetic observing restoration control", IssuedAt: now, ExpiresAt: now.Add(time.Minute),
		KeyID: operator.KeyID,
	}
	postControl := func(endpoint, field, prefix string, claims any) {
		token, err := operator.Sign(prefix, claims)
		if err != nil {
			t.Fatal(err)
		}
		payload, err := json.Marshal(map[string]string{field: token})
		if err != nil {
			t.Fatal(err)
		}
		client := &http.Client{Timeout: 4 * time.Second}
		resp, err := client.Post("http://"+controlAddr+endpoint, "application/json", bytes.NewReader(payload))
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("restoration control %s returned %d", endpoint, resp.StatusCode)
		}
	}
	postControl("/v1/activations", "activation", emergency.ActivationPrefix, activation)
	restoration, err := send(false, false)
	if err != nil {
		t.Fatal("restored client did not receive a response")
	}
	restoredBody, err := io.ReadAll(restoration.Body)
	restoration.Body.Close()
	if err != nil || restoration.StatusCode != http.StatusOK || restoration.Header.Get("X-Fixture-Path") != "restoration" ||
		string(restoredBody) != seeds["response-body"] {
		t.Fatal("the signed restoration did not route the synthetic request")
	}
	postControl("/v1/retirements", "retirement", emergency.RetirementPrefix, emergency.Retirement{
		Installation: installation, Target: target, RestorationID: restorationID, Generation: 1,
		RetiredAt: time.Now().UTC(), KeyID: operator.KeyID,
	})
	addAudit("8279c846-7976-49c0-8c3c-3c8b775e61f2")
	time.Sleep(650 * time.Millisecond)
	stopObservationChild(t, sensorFirst, false)
	stopObservationChild(t, fdFirst, false)
	stopObservationChild(t, gwFirst, false)
	scope := func(dir string) map[string]string {
		var out map[string]string
		if err := json.Unmarshal(observationRead(t, filepath.Join(dir, "scope.json")), &out); err != nil {
			t.Fatal(err)
		}
		return out
	}
	g, s := scope(gatewayRing), scope(sensorRing)
	planPath := observationWrite(t, root, "collection-plan.json", sizing.Plan{Format: sizing.PlanFormat, Installation: installation,
		StartUnix: firstTime.Unix(), Days: 7, Sources: []sizing.Input{
			{ID: "gateway", Directory: gatewayRing, ConfigSHA256: g["config_sha256"], Gateway: &sizing.GatewayScope{Target: target, Route: "upstream"}},
			{ID: "sensor", Directory: sensorRing, ConfigSHA256: s["config_sha256"], Sensor: &sizing.SensorScope{Cluster: s["cluster"],
				Sources: []sizing.SensorBinding{{Target: target, Plane: contract.PlaneAudit, Source: "sentry-audit"}}}},
		}})
	reviewPath := observationWrite(t, root, "review.json", sizing.Review{Format: sizing.ReviewFormat})
	store := filepath.Join(root, "sizing-store")
	collector := startObservationChild(t, exe("sentry-platform"), root, "collector-crash", "sizing-collect", "-interval", "300ms",
		"-plan", planPath, "-state-dir", store)
	waitObservation(t, "collector imports actual emitted files", func() bool {
		data, _ := os.ReadFile(collector.log)
		var count uint64
		for _, line := range bytes.Split(data, []byte{'\n'}) {
			var summary sizing.Collection
			if json.Unmarshal(line, &summary) == nil {
				count += summary.Inserted
			}
		}
		return count >= 2
	})

	gwCrash, fdCrash, sensorCrash := start("crash")
	for _, endpoint := range []string{"/metrics", "/v1/audit"} {
		cl := &http.Client{Timeout: 2 * time.Second}
		res, err := cl.Get("http://" + controlAddr + endpoint)
		if err != nil {
			t.Fatal(err)
		}
		body, err := io.ReadAll(res.Body)
		res.Body.Close()
		if err != nil || res.StatusCode != 200 || len(body) == 0 {
			t.Fatal("frontdoor diagnostic endpoint missing")
		}
		if endpoint == "/v1/audit" &&
			(!bytes.Contains(body, []byte(emergency.AuditConnectionsSummary)) ||
				!bytes.Contains(body, []byte(emergency.AuditClosure)) ||
				bytes.Contains(body, []byte("client_port")) || bytes.Contains(body, []byte("client_ip"))) {
			t.Fatal("observing restoration audit must retain counts and closure without client endpoints")
		}
		if err := os.WriteFile(filepath.Join(root, "frontdoor-"+filepath.Base(endpoint)+".txt"), body, 0600); err != nil {
			t.Fatal(err)
		}
	}
	addAudit("1014e17c-3426-4acd-afbd-7e7aff547a88")
	held := make(chan error, 1)
	go func() {
		r, err := send(true, true)
		if r != nil {
			r.Body.Close()
		}
		held <- err
	}()
	select {
	case <-activeExchange:
	case <-time.After(8 * time.Second):
		t.Fatal("crash control did not have an in-flight HTTP exchange")
	}
	for _, p := range []observationChild{gwCrash, fdCrash, sensorCrash, collector} {
		if err := p.cmd.Process.Signal(syscall.SIGQUIT); err != nil {
			t.Fatal(err)
		}
	}
	for _, p := range []observationChild{gwCrash, fdCrash, sensorCrash, collector} {
		waitObservationExit(t, p, true)
	}
	if err := <-held; err == nil {
		t.Fatal("crash control unexpectedly completed the in-flight exchange")
	}
	reportCmd := exec.CommandContext(t.Context(), exe("sentry-platform"), "sizing-report", "-plan", planPath, "-review", reviewPath, "-state-dir", store)
	data, err := reportCmd.Output()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "sizing-report.json"), data, 0600); err != nil {
		t.Fatal(err)
	}
	var report sizing.Report
	if err := json.Unmarshal(data, &report); err != nil {
		t.Fatal(err)
	}
	if report.Observed.HTTPArrivals != 2 || report.Observed.HTTPCompleted != 2 ||
		report.Observed.SensorTotals == nil || report.Observed.SensorEvents != 1 {
		t.Fatalf("independent report could not account for the canary traffic before the crash")
	}

	collectObservationSupport(t, exe("drostctl"), root, inputRoot, installation, addr(), []observationChild{gwCrash, fdCrash, sensorCrash, collector})
	for _, dir := range dormant {
		entries, err := os.ReadDir(dir)
		if err != nil || len(entries) != 1 || entries[0].Name() != "prior-state.json" ||
			string(observationRead(t, filepath.Join(dir, "prior-state.json"))) != `{"synthetic_prior":1}` {
			t.Fatalf("%s was mutated during observation", filepath.Base(dir))
		}
	}
	scan := scanObservationRoots(t, []string{root}, needles)
	if len(scan.matches) != 0 {
		t.Fatalf("canaries leaked: %v", scan.matches)
	}
	if scan.files < 20 || scan.archiveEntries < 5 || scan.compressedMinutes < 2 {
		t.Fatalf("sweep lacked expected product files: %+v", scan)
	}
	t.Logf("no-content scan covered %d files, %d bundle members and %d compressed minute rows", scan.files, scan.archiveEntries, scan.compressedMinutes)
	plantObservationControls(t, append([]string{root, fd.StateDir, gatewayRing, sensorRing, store}, dormant...), inputRoot, needles)
}

// SupportBundle's Docker reads are isolated from the host daemon. Its real
// CLI receives the raw child logs through the same ps/logs read interface.
func collectObservationSupport(t *testing.T, binary, root, inputs, installation, platformListen string, children []observationChild) {
	t.Helper()
	shimDir := filepath.Join(inputs, "shim")
	if err := os.Mkdir(shimDir, 0700); err != nil {
		t.Fatal(err)
	}
	shim := `#!/bin/sh
case "$1" in
ps)
	case "$*" in
		*"label=ai.drost.sentry.installation=$PRIVACY_INSTALLATION"*)
			printf '%s\n' synthetic-gateway synthetic-frontdoor synthetic-sensor synthetic-collector
			exit 0
			;;
	esac
	;;
logs)
	for arg do name="$arg"; done
	case "$name" in
		synthetic-gateway) cat "$PRIVACY_LOG_ROOT/gateway-crash.log"; exit $? ;;
		synthetic-frontdoor) cat "$PRIVACY_LOG_ROOT/frontdoor-crash.log"; exit $? ;;
		synthetic-sensor) cat "$PRIVACY_LOG_ROOT/sensor-crash.log"; exit $? ;;
		synthetic-collector) cat "$PRIVACY_LOG_ROOT/collector-crash.log"; exit $? ;;
	esac
	;;
esac
exit 1
`
	if err := os.WriteFile(filepath.Join(shimDir, "docker"), []byte(shim), 0700); err != nil {
		t.Fatal(err)
	}
	profile := observationWrite(t, root, "profile.json", map[string]any{
		"format": "drost.sentry.customer-profile.v1", "installation": installation,
		"revision": 1, "owner": "synthetic", "state_dir": "installer", "adapter": "gitea@1",
		"platform":    map[string]string{"listen": platformListen},
		"application": map[string]string{"compose_project": "synthetic-privacy"},
	})
	bundle := filepath.Join(root, "support.tar.gz")
	cmd := exec.CommandContext(t.Context(), binary, "install", "support-bundle", "-profile", profile, "-out", bundle, "-log-lines", "2000")
	cmd.Env = []string{"PATH=" + shimDir + ":/usr/bin:/bin", "HOME=" + inputs,
		"PRIVACY_INSTALLATION=" + installation, "PRIVACY_LOG_ROOT=" + root}
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("support bundle did not complete: %v\n%s", err, out)
	}
	gz, err := gzip.NewReader(bytes.NewReader(observationRead(t, bundle)))
	if err != nil {
		t.Fatal(err)
	}
	defer gz.Close()
	found := map[string]bool{}
	tr := tar.NewReader(gz)
	for {
		h, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		if strings.HasPrefix(h.Name, "support/logs/synthetic-") {
			data, err := boundedObservationBytes(tr)
			if err != nil || !bytes.Contains(data, []byte("SIGQUIT: quit")) {
				t.Fatal("support bundle omitted the captured crash diagnostic")
			}
			found[h.Name] = true
		}
	}
	if len(found) != len(children) {
		t.Fatalf("support bundle contained %d of %d component logs", len(found), len(children))
	}
}
