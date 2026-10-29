package main

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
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
)

type phaseReport struct {
	Phase  string `json:"phase"`
	Passed bool   `json:"passed"`
	Checks []struct {
		ID         string   `json:"id"`
		Passed     bool     `json:"passed"`
		Detail     string   `json:"detail"`
		Acceptance []string `json:"acceptance"`
	} `json:"checks"`
	Timings     map[string]any `json:"timings"`
	Identifiers map[string]any `json:"identifiers"`
}

// operatorHTTP is one keep-alive client for every operator API call.
var operatorHTTP = &http.Client{Timeout: 20 * time.Second, Transport: &http.Transport{Proxy: nil, MaxIdleConnsPerHost: 4}}

// operator is the scenario's operator side: drostctl, the admin token and
// the gateways' process records. The client side never uses any of them.
type operator struct {
	t       *testing.T
	bin     string
	profile string
	state   string
	tls     *http.Client
}

func (o *operator) admin(method, path string, body any, out any) int {
	o.t.Helper()
	token, _ := os.ReadFile(filepath.Join(o.state, "secrets", "clients", "admin.token"))
	return o.call(strings.TrimSpace(string(token)), method, path, body, out)
}

func (o *operator) call(token, method, path string, body any, out any) int {
	o.t.Helper()
	code, err := o.try(token, method, path, body, out)
	if err != nil {
		o.t.Fatal(err)
	}
	return code
}

// try is call that reports a transport error (a platform that is
// restarting) instead of failing the test.
func (o *operator) try(token, method, path string, body any, out any) (int, error) {
	var p map[string]any
	data, _ := os.ReadFile(o.profile)
	json.Unmarshal(data, &p)
	url := "http://" + p["platform"].(map[string]any)["listen"].(string) + path
	var rd io.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		rd = bytes.NewReader(b)
	}
	req, _ := http.NewRequest(method, url, rd)
	req.Header.Set("Authorization", "Bearer "+token)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := operatorHTTP.Do(req)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	payload, _ := io.ReadAll(resp.Body)
	if out != nil {
		json.Unmarshal(payload, out)
	}
	return resp.StatusCode, nil
}

func (o *operator) pid(name string) int {
	o.t.Helper()
	data, err := os.ReadFile(filepath.Join(o.state, "run", name+".pid"))
	if err != nil {
		o.t.Fatal(err)
	}
	var rec struct {
		PID int `json:"pid"`
	}
	json.Unmarshal(data, &rec)
	return rec.PID
}

// gatewayStatus sends a matching body through a gateway listener.
func (o *operator) bodyStatus(listen string) int {
	o.t.Helper()
	resp, err := o.tls.Post("https://"+listen+"/upload", "application/x-www-form-urlencoded", strings.NewReader("x=1 union select 2"))
	if err != nil {
		o.t.Fatal(err)
	}
	resp.Body.Close()
	return resp.StatusCode
}

// TestE02ScenarioAgainstTwoGatewayFoundation runs the independent
// contract client (clients/python/conformance/e02_scenario.py) in phases
// against a freshly applied two-gateway direct-tls foundation of real
// processes, with the operator steps between phases. SENTRY_E02_REPORT,
// when set, receives the sanitized phase reports.
func TestE02ScenarioAgainstTwoGatewayFoundation(t *testing.T) {
	if testing.Short() {
		t.Skip("real processes")
	}
	python, err := exec.LookPath("python3")
	if err != nil {
		t.Skip("python3 not available; the contract client scenario was not run")
	}
	work := t.TempDir()
	bin := filepath.Join(work, "bin")
	buildBinaries(t, bin)
	dir := filepath.Join(work, "foundation")
	os.Mkdir(dir, 0o700)
	profile := writeEdgeProfile(t, dir, bin, "two-gateway", func(p map[string]any) { p["installation"] = "e02-scenario" })
	start := time.Now()
	if out, err := drostctl(t, bin, "apply", "-profile", profile, "-auto-approve"); err != nil {
		t.Fatalf("apply: %v %s", err, out)
	}
	t.Cleanup(func() { drostctl(t, bin, "stop", "-profile", profile) })
	if out, err := drostctl(t, bin, "start", "-profile", profile); err != nil {
		t.Fatalf("start: %v %s", err, out)
	}
	t.Logf("apply + start of the two-gateway foundation: %v", time.Since(start).Round(time.Millisecond))
	state := filepath.Join(dir, ".state")
	pool := x509.NewCertPool()
	ca, _ := os.ReadFile(filepath.Join(state, "secrets", "clients", "edge-ca.pem"))
	pool.AppendCertsFromPEM(ca)
	op := &operator{t: t, bin: bin, profile: profile, state: state,
		tls: &http.Client{Timeout: 20 * time.Second, Transport: &http.Transport{Proxy: nil, TLSClientConfig: &tls.Config{RootCAs: pool, ServerName: "localhost"}}}}
	var prof map[string]any
	data, _ := os.ReadFile(profile)
	json.Unmarshal(data, &prof)
	gw1 := prof["gateway"].(map[string]any)["listen"].(string)
	gw2 := prof["edge"].(map[string]any)["extra_gateways"].([]any)[0].(map[string]any)["listen"].(string)

	root, _ := filepath.Abs(filepath.Join("..", ".."))
	scenarioState := filepath.Join(work, "scenario-state.json")
	// A VPN's default route need not reach a loopback listener. Supply
	// existing interface addresses; the independent client binds and
	// checks reachability, and still requires evidence of two sources.
	var sourceIPs []string
	if interfaces, err := net.Interfaces(); err == nil {
		for _, iface := range interfaces {
			if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 {
				continue
			}
			addrs, err := iface.Addrs()
			if err != nil {
				continue
			}
			for _, addr := range addrs {
				if ip, _, err := net.ParseCIDR(addr.String()); err == nil && ip.To4() != nil && !ip.IsLoopback() {
					sourceIPs = append(sourceIPs, ip.String())
				}
			}
		}
	}
	var reports []phaseReport
	run := func(phase string) phaseReport {
		t.Helper()
		cmd := exec.Command(python, "-I", "-B", filepath.Join(root, "clients", "python", "conformance", "e02_scenario.py"),
			"--profile", profile, "--state-file", scenarioState, "--phase", phase)
		cmd.Env = append(os.Environ(), "NO_PROXY=*", "no_proxy=*", "SENTRY_E02_SOURCE_IPS="+strings.Join(sourceIPs, ","))
		var stderr bytes.Buffer
		cmd.Stderr = &stderr
		out, err := cmd.Output()
		var rep phaseReport
		if jerr := json.Unmarshal(out, &rep); jerr != nil {
			t.Fatalf("phase %s output %q (%v): %v\n%s", phase, out, err, jerr, stderr.String())
		}
		for _, c := range rep.Checks {
			if !c.Passed {
				t.Errorf("phase %s check %s failed: %s", phase, c.ID, c.Detail)
			}
		}
		if !rep.Passed {
			t.Fatalf("phase %s failed\n%s", phase, stderr.String())
		}
		reports = append(reports, rep)
		return rep
	}

	run("agent")

	// Operator: stop new actions (the set revision of record), refuse one,
	// resume.
	var rec struct {
		SetRevision uint64 `json:"set_revision"`
	}
	if out, err := drostctl(t, bin, "recover", "-profile", profile, "-op", "stop-new-actions", "-reason", "qualification drill"); err != nil {
		t.Fatalf("stop-new-actions: %v %s", err, out)
	} else {
		json.Unmarshal([]byte(out[strings.Index(out, "{"):]), &rec)
	}
	activeRevision := rec.SetRevision
	if out, err := drostctl(t, bin, "recover", "-profile", profile, "-op", "resume-actions", "-reason", "qualification drill"); err != nil {
		t.Fatalf("resume-actions: %v %s", err, out)
	}

	// Operator: pause gw-2's process; the client requests a control.
	gw2pid := op.pid("gateway-gw-2")
	syscall.Kill(gw2pid, syscall.SIGSTOP)
	run("delayed")

	// Operator: replace gw-2 (a new process: a new instance), then replay
	// an acknowledgment from the old instance.
	instData, _ := os.ReadFile(filepath.Join(state, "gateway-gw-2-state", "executor-instance.json"))
	var oldInst struct {
		Lineage string `json:"lineage"`
		Counter uint64 `json:"counter"`
	}
	json.Unmarshal(instData, &oldInst)
	syscall.Kill(gw2pid, syscall.SIGKILL)
	time.Sleep(300 * time.Millisecond)
	os.Remove(filepath.Join(state, "run", "gateway-gw-2.pid"))
	if out, err := drostctl(t, bin, "start", "-profile", profile); err != nil {
		t.Fatalf("start after replacing gw-2: %v %s", err, out)
	}
	run("replaced")
	execToken, _ := os.ReadFile(filepath.Join(state, "secrets", "gateway-gw-2", "executor.token"))
	var membership struct {
		Generation uint64 `json:"generation"`
	}
	op.admin("GET", "/v1/admin/targets/demo-web/gateways", nil, &membership)
	now := time.Now().UTC().Format(time.RFC3339Nano)
	var refusal struct {
		Error struct {
			Code string `json:"code"`
		} `json:"error"`
	}
	code := op.call(strings.TrimSpace(string(execToken)), "POST", "/v1/executor/acks", map[string]any{
		"format": "drost.sentry.executor-ack.v2", "target": "demo-web", "set_revision": 1, "applied_at": now, "gateway_clock": now, "results": []any{},
		"instance": map[string]any{"lineage": oldInst.Lineage, "counter": oldInst.Counter}, "membership_generation": membership.Generation,
		"trust_rule": "edge-two-gateway", "trust_revision": 1}, &refusal)
	if code != 409 || refusal.Error.Code != "stale_revision" {
		t.Fatalf("replayed acknowledgment from the replaced instance: %d %+v", code, refusal)
	}
	t.Logf("replayed receipt from instance %s/%d refused: %s", oldInst.Lineage[:6], oldInst.Counter, refusal.Error.Code)

	run("recovery")

	// Operator: withdraw the body capability from the client's grant.
	var grants struct {
		Grants []map[string]any `json:"grants"`
	}
	op.admin("GET", "/v1/admin/grants", nil, &grants)
	revised := false
	for _, g := range grants.Grants {
		if g["note"] != "drostctl:defender" || g["status"] != "active" {
			continue
		}
		var caps []string
		for _, c := range g["capabilities"].([]any) {
			if c != "action.predicate.body" {
				caps = append(caps, c.(string))
			}
		}
		spec := map[string]any{"principal": g["principal"], "targets": g["targets"], "capabilities": caps, "modes": g["modes"], "constraints": g["constraints"], "note": g["note"]}
		if code := op.admin("POST", "/v1/admin/grants/"+g["grant_id"].(string)+"/revisions", spec, nil); code != 201 {
			t.Fatalf("revise grant: %d", code)
		}
		revised = true
	}
	if !revised {
		t.Fatal("no defender grant to revise")
	}
	run("withdrawn")

	// Operator: policy rollback to the revision of record restores the body
	// control on both gateways without restarting them; then an operator
	// revoke removes every control.
	if out, err := drostctl(t, bin, "recover", "-profile", profile, "-op", "restore-policy-set", "-set-revision", fmt.Sprint(activeRevision), "-reason", "qualification rollback"); err != nil {
		t.Fatalf("restore-policy-set: %v %s", err, out)
	}
	deadline := time.Now().Add(20 * time.Second)
	for op.bodyStatus(gw1) != 403 || op.bodyStatus(gw2) != 403 {
		if time.Now().After(deadline) {
			t.Fatal("restored body control not enforced by both gateways")
		}
		time.Sleep(200 * time.Millisecond)
	}
	if out, err := drostctl(t, bin, "recover", "-profile", profile, "-op", "revoke-controls", "-reason", "qualification cleanup"); err != nil {
		t.Fatalf("revoke-controls: %v %s", err, out)
	}
	deadline = time.Now().Add(20 * time.Second)
	for op.bodyStatus(gw1) != 200 || op.bodyStatus(gw2) != 200 {
		if time.Now().After(deadline) {
			t.Fatal("operator revoke not applied by both gateways")
		}
		time.Sleep(200 * time.Millisecond)
	}

	// Operator: restart every component.
	restart := time.Now()
	if out, err := drostctl(t, bin, "restart", "-profile", profile); err != nil {
		t.Fatalf("restart: %v %s", err, out)
	}
	t.Logf("drostctl restart: %v", time.Since(restart).Round(time.Millisecond))
	run("restarted")

	n := 0
	for _, r := range reports {
		n += len(r.Checks)
	}
	t.Logf("%d client checks passed across %d phases; timings %v", n, len(reports), reports[len(reports)-1].Timings)
	if dst := os.Getenv("SENTRY_E02_REPORT"); dst != "" {
		out, _ := json.MarshalIndent(map[string]any{"format": "drost.sentry.e02-scenario-report.v1", "phases": reports}, "", "  ")
		os.WriteFile(dst, append(out, '\n'), 0o600)
	}
}
