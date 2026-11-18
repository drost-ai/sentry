package localctl

import (
	"archive/tar"
	"compress/gzip"
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"time"

	"github.com/drost-ai/sentry/internal/apiclient"
	"github.com/drost-ai/sentry/internal/contract"
	"github.com/drost-ai/sentry/internal/release"
)

// CustomerVerifyOptions select the optional verification parts.
type CustomerVerifyOptions struct {
	// ClientNetwork and ClientIPs run one probe container per address on
	// an existing network the front door joined (front_door.client_networks),
	// so two actual client sources are recorded and distinguished.
	ClientNetwork string
	ClientIPs     []string
	// SkipAction leaves out the scoped deny.
	SkipAction bool
}

// CustomerVerifyReport is the verification result.
type CustomerVerifyReport struct {
	Activation   string            `json:"activation"`
	Installation string            `json:"installation"`
	Phase        string            `json:"phase"`
	ClientPath   string            `json:"client_path"`
	Passed       bool              `json:"passed"`
	Checks       map[string]bool   `json:"checks"`
	Details      map[string]string `json:"details"`
	Timings      map[string]string `json:"timings"`
	// Partial says what a passing report does not prove: with -skip-action
	// no scoped action was applied, so enforcement was not shown afresh.
	Partial string    `json:"partial,omitempty"`
	At      time.Time `json:"at"`
}

func nonce() string {
	var b [6]byte
	rand.Read(b[:])
	return hex.EncodeToString(b[:])
}

// VerifyCustomer checks the installation end to end through the path
// clients use (the client listener after cutover, the staging listener
// before): the application answers through Sentry with Host and scheme
// intact; evidence is committed with the client identity the front door
// asserted under the installation's trust rule; the application publishes
// no port around Sentry; and a harmless scoped deny under the verifier's
// standing grant is applied, verified by the platform's independent probes,
// observed to stop marked requests before they reach the application while
// unmarked requests pass, and released.
func VerifyCustomer(p *Profile, o CustomerVerifyOptions) (*CustomerVerifyReport, error) {
	cp, err := LoadCheckpoints(p)
	if err != nil {
		return nil, err
	}
	addr := p.Customer.FrontDoor.StagingListen
	if cp.CutoverDone {
		addr = p.Customer.FrontDoor.Listen
	}
	rep := &CustomerVerifyReport{Activation: p.activation, Installation: p.Installation, Phase: cp.Phase, ClientPath: addr, Checks: map[string]bool{}, Details: map[string]string{}, Timings: map[string]string{}, At: time.Now().UTC()}
	if p.observing() {
		rep.Partial = "observing runtime and forwarding only"
		if err := p.verifyObservationProcesses(context.Background()); err != nil {
			rep.Details["observing_services"] = err.Error()
			return rep, err
		}
		rep.Checks["observing_services"] = true
		detail, err := p.customerReady(addr, 60*time.Second)
		rep.Checks["forwarding"] = err == nil
		rep.Details["forwarding"] = detail
		rep.Passed = err == nil
		return rep, err
	}
	client, err := p.customerClient(addr, 15*time.Second)
	if err != nil {
		return rep, err
	}
	token, err := apiclient.ReadTokenFile(filepath.Join(p.Layout().SecretsClients, "install-verifier.token"))
	if err != nil {
		return rep, fmt.Errorf("the install-verifier principal's token (profile clients): %w", err)
	}
	api := apiclient.New(p.Addresses().HostPlatformURL, token, nil)
	ctx := context.Background()
	health := "/"
	if p.adapter != nil && p.adapter.HealthPath != "" {
		health = p.adapter.HealthPath
	}
	get := func(path string, header map[string]string) (*http.Response, error) {
		req, _ := http.NewRequest(http.MethodGet, p.appURL(path), nil)
		for k, v := range header {
			req.Header.Set(k, v)
		}
		resp, err := client.Do(req)
		if err == nil {
			io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<20))
			resp.Body.Close()
		}
		return resp, err
	}

	// 1. The application through the client path.
	since := time.Now().UTC().Add(-time.Second)
	resp, err := get(health, nil)
	rep.Checks["application_answers"] = err == nil && resp.StatusCode < 500
	if err != nil {
		rep.Details["application"] = err.Error()
	} else {
		rep.Details["application"] = fmt.Sprintf("%s %d over %s", health, resp.StatusCode, resp.Proto)
		rep.Checks["tls_by_sentry"] = resp.TLS != nil && len(resp.TLS.PeerCertificates) > 0
		if resp.TLS != nil {
			rep.Details["tls"] = fmt.Sprintf("version 0x%04x, ALPN %q", resp.TLS.Version, resp.TLS.NegotiatedProtocol)
		}
		rep.Checks["no_alt_svc_advertised"] = resp.Header.Get("Alt-Svc") == ""
	}
	if resp, err := get("/", nil); err == nil {
		loc := resp.Header.Get("Location")
		ok := true
		if loc != "" {
			if u, err := url.Parse(loc); err == nil && u.IsAbs() {
				ok = u.Scheme == "https" && strings.EqualFold(u.Hostname(), p.Customer.Application.Hostname)
			}
			rep.Details["root_redirect"] = loc
		}
		rep.Checks["host_and_scheme_preserved"] = ok
	}
	// Warm traffic for the impact baseline.
	samples := []string{"/", health}
	for i := 0; i < 8; i++ {
		get(samples[i%len(samples)], nil)
	}

	// 2. Evidence and client identity.
	start := time.Now()
	var evidence []string
	fd, _ := p.frontDoorAddr()
	for deadline := time.Now().Add(20 * time.Second); time.Now().Before(deadline) && len(evidence) == 0; time.Sleep(300 * time.Millisecond) {
		var page contract.ObservationPage
		if err := api.Do(ctx, "POST", "/v1/observations/query", contract.ObservationQuery{Target: p.Target.ID, Since: &since, Limit: 200}, &page); err != nil {
			rep.Details["evidence_query"] = err.Error()
			continue
		}
		for _, ob := range page.Observations {
			if ob.HTTP == nil || ob.Source == nil || ob.Durability.State != contract.DurabilityLocalDurable {
				continue
			}
			if ob.Source.Resolution == contract.MethodProxyProtocolV2 && ob.Source.TrustRule == p.Edge.Trust.RuleID && ob.Source.PeerIP == fd.String() {
				evidence = append(evidence, ob.EvidenceID)
				rep.Details["client_identity"] = fmt.Sprintf("%s via %s under %s r%d (socket peer %s, the front door)", ob.Source.Key, ob.Source.Resolution, ob.Source.TrustRule, ob.Source.TrustRevision, ob.Source.PeerIP)
				rep.Details["evidence_id"] = ob.EvidenceID
			}
		}
	}
	rep.Checks["evidence_committed"] = len(evidence) > 0
	rep.Checks["client_identity_from_front_door"] = len(evidence) > 0
	rep.Timings["request_to_local_durable_evidence"] = time.Since(start).Round(time.Millisecond).String()

	// 3. Two actual client sources.
	if o.ClientNetwork != "" {
		p.verifyTwoSources(rep, api, o)
	}

	// 4. Closed origin (after cutover).
	if cp.CutoverDone {
		published, err := p.publishedAppPorts()
		rep.Checks["application_publishes_no_http_port"] = err == nil && len(published) == 0
		if len(published) > 0 {
			rep.Details["application_published"] = strings.Join(published, ", ")
		}
		rep.Checks["sentry_listeners_private"] = p.sentryListenersPrivate(rep)
		p.probeFormerBindings(rep)
	}

	// 5. A harmless scoped action with an observed effect.
	if !o.SkipAction && len(evidence) > 0 {
		p.verifyAction(rep, api, get, evidence[0])
	}
	if o.SkipAction {
		rep.Partial = "no scoped action (-skip-action): the path, identity, evidence and closed origin were checked; enforcement was not shown afresh"
	}
	rep.Passed = len(rep.Checks) > 0
	for _, ok := range rep.Checks {
		rep.Passed = rep.Passed && ok
	}
	return rep, nil
}

// sentryListenersPrivate checks that the gateway and the restoration path
// publish nothing and the platform and front door control only loopback.
func (p *Profile) sentryListenersPrivate(rep *CustomerVerifyReport) bool {
	out, err := exec.Command("docker", "ps", "--filter", "label=ai.drost.sentry.installation="+p.Installation, "--format", "{{.Label \"ai.drost.sentry.component\"}} {{.Ports}}").Output()
	if err != nil {
		rep.Details["sentry_listeners"] = err.Error()
		return false
	}
	ok := true
	var lines []string
	for _, line := range strings.Split(strings.TrimSpace(string(out)), "\n") {
		comp, ports, _ := strings.Cut(line, " ")
		lines = append(lines, line)
		switch comp {
		case "gateway", "restoration", "postgres":
			if strings.Contains(ports, "->") {
				ok = false
			}
		case "platform":
			for _, b := range strings.Split(ports, ", ") {
				if strings.Contains(b, "->") && !strings.HasPrefix(b, "127.0.0.1:") {
					ok = false
				}
			}
		}
	}
	sort.Strings(lines)
	rep.Details["sentry_listeners"] = strings.Join(lines, "; ")
	return ok
}

// probeFormerBindings tries the host bindings the application published
// before cutover: none may still accept connections, except one the
// front door's client listener took over (the same port), which must
// present the certificate Sentry serves.
func (p *Profile) probeFormerBindings(rep *CustomerVerifyReport) {
	j, err := loadAppJournal(p.Layout())
	if err != nil || j == nil {
		return
	}
	closed := true
	var tried []string
	for _, a := range formerBindingAddrs(j.Removed) {
		if listenerCovers(p.Customer.FrontDoor.Listen, a) {
			ok, detail := p.servesSentryCertificate(a)
			closed = closed && ok
			tried = append(tried, a+" "+detail)
			continue
		}
		c, err := net.DialTimeout("tcp", a, 2*time.Second)
		if err == nil {
			c.Close()
			closed = false
			tried = append(tried, a+" open")
		} else {
			tried = append(tried, a+" refused")
		}
	}
	if len(tried) > 0 {
		rep.Checks["former_origin_binding_closed"] = closed
		rep.Details["former_origin_bindings"] = strings.Join(tried, ", ")
	}
}

// formerBindingAddrs turns removed Compose port entries ("127.0.0.1:8080:80",
// "8080:80/tcp") into the host addresses to probe (loopback for a wildcard).
func formerBindingAddrs(removed []string) []string {
	var out []string
	for _, r := range removed {
		v := strings.Trim(strings.TrimPrefix(strings.TrimSpace(r), "- "), `"'`)
		parts := strings.Split(strings.TrimSuffix(v, "/tcp"), ":")
		if len(parts) < 2 {
			continue
		}
		host, port := "127.0.0.1", parts[len(parts)-2]
		if len(parts) == 3 && parts[0] != "0.0.0.0" && parts[0] != "" {
			host = parts[0]
		}
		out = append(out, net.JoinHostPort(host, port))
	}
	return out
}

// listenerCovers reports whether a listener address accepts connections
// for addr: the same port, on the same host or on every address.
func listenerCovers(listen, addr string) bool {
	lhost, lport, err1 := net.SplitHostPort(listen)
	host, port, err2 := net.SplitHostPort(addr)
	if err1 != nil || err2 != nil || lport != port {
		return false
	}
	return lhost == host || lhost == "0.0.0.0" || lhost == "" || lhost == "::"
}

// servesSentryCertificate reports whether addr answers with the
// certificate Sentry serves on its staging listener (the front door passes
// TLS to the gateway), so a binding the front door took over is told apart
// from an application still reachable there.
func (p *Profile) servesSentryCertificate(addr string) (bool, string) {
	want, _, _ := p.servedCertificates()
	if want == "" {
		return false, "front door address, but Sentry's served certificate could not be read"
	}
	cfg := &tls.Config{ServerName: p.Customer.Application.Hostname, InsecureSkipVerify: true} //nolint:gosec // identity only
	if cf, kf := p.clientCertificate(); cf != "" {
		if c, err := tls.LoadX509KeyPair(cf, kf); err == nil {
			cfg.Certificates = []tls.Certificate{c}
		}
	}
	conn, err := tls.DialWithDialer(&net.Dialer{Timeout: 3 * time.Second}, "tcp", addr, cfg)
	if err != nil {
		return false, "front door address, TLS failed: " + err.Error()
	}
	defer conn.Close()
	if certs := conn.ConnectionState().PeerCertificates; len(certs) > 0 && sha256Hex(certs[0].Raw) == want {
		return true, "taken over by the front door's client listener (Sentry's certificate)"
	}
	return false, "open with a certificate Sentry does not serve"
}

// verifyAction requests a deny of a unique marker header under the
// install-verifier's standing grant, waits for the platform's independent
// verification, checks the effect through the client path and in the
// evidence, and releases it.
func (p *Profile) verifyAction(rep *CustomerVerifyReport, api *apiclient.Client, get func(string, map[string]string) (*http.Response, error), evidenceID string) {
	ctx := context.Background()
	ref, err := os.ReadFile(filepath.Join(p.Layout().SecretsClients, "install-verifier.grant.json"))
	if err != nil {
		rep.Details["action"] = "no install-verifier grant: " + err.Error()
		rep.Checks["scoped_action_verified"] = false
		return
	}
	var grant struct {
		GrantID  string `json:"grant_id"`
		Revision int    `json:"revision"`
	}
	json.Unmarshal(ref, &grant)
	marker := "x-drost-verify-" + nonce()
	pred := &contract.RequestPredicate{Headers: []contract.FieldCondition{{Name: marker, Op: "present"}}}
	var preview contract.ImpactPreview
	if err := api.Do(ctx, "POST", "/v1/actions/preview", contract.PreviewRequest{Type: contract.ActionRequestDeny, Target: p.Target.ID, Deny: pred}, &preview); err != nil {
		rep.Details["action"] = "preview: " + err.Error()
		rep.Checks["scoped_action_verified"] = false
		return
	}
	requested := time.Now()
	var a contract.Action
	err = api.Do(ctx, "POST", "/v1/actions", contract.ActionRequest{Format: contract.FormatActionRequest, Type: contract.ActionRequestDeny, Target: p.Target.ID, Mode: contract.ModeEnforce,
		DurationSeconds: 120, GrantID: grant.GrantID, GrantRevision: grant.Revision, PreviewID: preview.PreviewID, Citations: contract.Citations{EvidenceIDs: []string{evidenceID}},
		Reason: "drostctl install verify: harmless deny of a unique marker header", IdempotencyKey: "install-verify-" + marker, Deny: pred,
		AgentName: "drostctl install verify", AgentVersion: "1"}, &a)
	if err != nil {
		rep.Details["action"] = "request: " + err.Error()
		rep.Checks["scoped_action_verified"] = false
		return
	}
	for deadline := time.Now().Add(90 * time.Second); time.Now().Before(deadline) && !contract.IsTerminalState(a.State) && a.State != contract.StateVerified; time.Sleep(300 * time.Millisecond) {
		if err := api.Do(ctx, "GET", "/v1/actions/"+a.ActionID, nil, &a); err != nil {
			break
		}
		if a.Applied != nil && rep.Timings["action_requested_to_applied"] == "" {
			rep.Timings["action_requested_to_applied"] = time.Since(requested).Round(time.Millisecond).String()
		}
	}
	rep.Details["action"] = fmt.Sprintf("%s %s (state %s)", a.ActionID, marker, a.State)
	rep.Checks["scoped_action_verified"] = a.State == contract.StateVerified && a.Verification != nil && a.Verification.State == "verified"
	rep.Timings["action_requested_to_verified"] = time.Since(requested).Round(time.Millisecond).String()
	if !rep.Checks["scoped_action_verified"] {
		if a.Denial != nil {
			rep.Details["action_denial"] = string(a.Denial.Code) + ": " + a.Denial.Message
		}
		return
	}
	// The marked request goes to "/": protected routes (health checks)
	// are never subject to controls.
	since := time.Now().UTC().Add(-time.Second)
	denied, err := get("/", map[string]string{marker: "1"})
	rep.Checks["marked_request_denied_by_sentry"] = err == nil && denied.StatusCode == http.StatusForbidden && denied.Header.Get("Sentry-Origin") == "sentry"
	if err == nil {
		rep.Details["marked_request"] = fmt.Sprintf("%d, Sentry-Origin %q, Sentry-Decision %q", denied.StatusCode, denied.Header.Get("Sentry-Origin"), denied.Header.Get("Sentry-Decision"))
	}
	passed, err := get("/", nil)
	rep.Checks["unmarked_request_passes"] = err == nil && passed.StatusCode < 400
	// The evidence of the denied request shows that it never reached the
	// application.
	found := false
	for deadline := time.Now().Add(15 * time.Second); time.Now().Before(deadline) && !found; time.Sleep(300 * time.Millisecond) {
		var page contract.ObservationPage
		if api.Do(ctx, "POST", "/v1/observations/query", contract.ObservationQuery{Target: p.Target.ID, Since: &since, Disposition: "denied", Limit: 50}, &page) != nil {
			continue
		}
		for _, ob := range page.Observations {
			if ob.HTTP != nil && !ob.HTTP.UpstreamReached && ob.HTTP.ResponseOrigin == "sentry" {
				found = true
				rep.Details["denied_evidence"] = ob.EvidenceID
			}
		}
	}
	rep.Checks["denied_request_never_reached_application"] = found
	var released contract.Action
	if err := api.Do(ctx, "POST", "/v1/actions/"+a.ActionID+"/revoke", contract.RevokeRequest{Reason: "drostctl install verify finished"}, &released); err != nil {
		rep.Details["release"] = err.Error()
		rep.Checks["action_released"] = false
		return
	}
	for deadline := time.Now().Add(60 * time.Second); time.Now().Before(deadline) && released.State != contract.StateReverted; time.Sleep(300 * time.Millisecond) {
		if api.Do(ctx, "GET", "/v1/actions/"+a.ActionID, nil, &released) != nil {
			break
		}
	}
	after, err := get("/", map[string]string{marker: "1"})
	rep.Checks["action_released"] = released.State == contract.StateReverted && err == nil && after.Header.Get("Sentry-Origin") != "sentry"
	rep.Details["release"] = "state " + released.State
}

func (p *Profile) adapterHealth() string {
	if p.adapter != nil && p.adapter.HealthPath != "" {
		return p.adapter.HealthPath
	}
	return "/"
}

// verifyTwoSources runs one probe container per client address on the
// declared client network; each must be recorded as its own client.
func (p *Profile) verifyTwoSources(rep *CustomerVerifyReport, api *apiclient.Client, o CustomerVerifyOptions) {
	bin, err := p.linuxDrostctl()
	if err != nil {
		rep.Details["two_sources"] = err.Error()
		rep.Checks["two_sources_distinct"] = false
		return
	}
	r, err := p.release()
	if err != nil {
		rep.Details["two_sources"] = err.Error()
		rep.Checks["two_sources_distinct"] = false
		return
	}
	_, _, ca, _ := p.customerTLSPaths()
	fd, _ := p.frontDoorAddr()
	since := time.Now().UTC().Add(-time.Second)
	var errs []string
	for _, ip := range o.ClientIPs {
		args := []string{"run", "--rm", "--network", o.ClientNetwork, "--ip", ip, "--label", "ai.drost.sentry.installation=" + p.Installation, "--label", "ai.drost.sentry.component=verify-client",
			"--read-only", "--cap-drop", "ALL", "--security-opt", "no-new-privileges:true", "--user", fmt.Sprintf("%d:%d", os.Getuid(), os.Getgid()),
			"-v", literal(bin) + ":/drostctl:ro", "-v", literal(ca) + ":/ca.pem:ro"}
		probe := []string{"/drostctl", "probe", "-url", p.appURL(p.adapterHealth()), "-connect", aliasFrontDoorClientAddr(p), "-ca", "/ca.pem", "-count", "3"}
		if certFile, keyFile := p.clientCertificate(); certFile != "" {
			args = append(args, "-v", literal(certFile)+":/client.crt:ro", "-v", literal(keyFile)+":/client.key:ro")
			probe = append(probe, "-cert", "/client.crt", "-key", "/client.key")
		}
		args = append(append(args, r.Runtime.Image.Reference), probe...)
		if out, err := exec.Command("docker", args...).CombinedOutput(); err != nil {
			errs = append(errs, ip+": "+strings.TrimSpace(string(out)))
		}
	}
	keys := map[string]bool{}
	for deadline := time.Now().Add(20 * time.Second); time.Now().Before(deadline) && len(keys) < len(o.ClientIPs); time.Sleep(300 * time.Millisecond) {
		var page contract.ObservationPage
		if api.Do(context.Background(), "POST", "/v1/observations/query", contract.ObservationQuery{Target: p.Target.ID, Since: &since, Limit: 200}, &page) != nil {
			continue
		}
		for _, ob := range page.Observations {
			if ob.Source == nil || ob.Source.Resolution != contract.MethodProxyProtocolV2 || ob.Source.PeerIP != fd.String() {
				continue
			}
			for _, ip := range o.ClientIPs {
				if ob.Source.ClientIP == ip {
					keys[ob.Source.Key] = true
				}
			}
		}
	}
	var ks []string
	for k := range keys {
		ks = append(ks, k)
	}
	sort.Strings(ks)
	rep.Details["two_sources"] = strings.Join(ks, ", ")
	if len(errs) > 0 {
		rep.Details["two_sources_errors"] = strings.Join(errs, "; ")
	}
	rep.Checks["two_sources_distinct"] = len(errs) == 0 && len(keys) == len(o.ClientIPs) && len(keys) >= 2
}

// aliasFrontDoorClientAddr is where client containers on a client network
// reach the front door: its name on that network and its container port.
// aliasFrontDoorClientAddr is the front door's address on a client
// network: the application's name, as clients use it (unique to this
// installation even on a shared network).
func aliasFrontDoorClientAddr(p *Profile) string {
	return p.Customer.Application.Hostname + ":" + customerFrontDoorPort
}

// linuxDrostctl returns a linux drostctl for the engine's architecture:
// this binary on a matching Linux host, otherwise the one from the
// verified release's CLI archive, extracted into the state directory.
func (p *Profile) linuxDrostctl() (string, error) {
	r, err := p.release()
	if err != nil {
		return "", err
	}
	if runtime.GOOS == "linux" && runtime.GOARCH == r.Arch {
		return os.Executable()
	}
	cli, ok := r.Verified.Manifest.Find("cli", r.Arch)
	if !ok {
		return "", errors.New("the release has no CLI archive for linux/" + r.Arch)
	}
	dir := p.Resolve(p.Customer.Release.Dir)
	if err := release.CheckFile(dir, cli.File, cli.SHA256, cli.Size); err != nil {
		return "", err
	}
	dst := filepath.Join(p.Layout().Root, "tools", "drostctl-linux-"+r.Arch)
	if _, err := os.Stat(dst); err == nil {
		return dst, nil
	}
	f, err := os.Open(filepath.Join(dir, cli.File))
	if err != nil {
		return "", err
	}
	defer f.Close()
	gz, err := gzip.NewReader(f)
	if err != nil {
		return "", err
	}
	tr := tar.NewReader(gz)
	for {
		h, err := tr.Next()
		if err != nil {
			return "", errors.New("drostctl not found in the CLI archive")
		}
		if strings.HasSuffix(h.Name, "/bin/drostctl") {
			if err := os.MkdirAll(filepath.Dir(dst), 0o700); err != nil {
				return "", err
			}
			out, err := os.OpenFile(dst, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o700)
			if err != nil {
				return "", err
			}
			if _, err := io.Copy(out, io.LimitReader(tr, 256<<20)); err != nil {
				out.Close()
				return "", err
			}
			return dst, out.Close()
		}
	}
}
