package localctl

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/drost-ai/sentry/internal/apiclient"
	"github.com/drost-ai/sentry/internal/contract"
)

// ComposeProject is the Compose project of v1 profiles. A v2 profile's
// project is named after its installation (composeProject), so E02 fixtures
// never touch an E01 project or anything else on the host.
const ComposeProject = "drost-sentry-dev"

func (p *Profile) composeProject() string {
	if p.edge() != nil || p.custody() {
		return "drost-sentry-" + p.Installation
	}
	return ComposeProject
}

// custody reports an E03 custody profile (a PostgreSQL catalog or an
// archive): like v2 profiles it gets its own Compose project and image, so
// it never shares containers or an image tag with another installation.
func (p *Profile) custody() bool { return p.postgres() != nil || p.Archive != nil }

func (p *Profile) adminClient() (*apiclient.Client, error) {
	token, err := apiclient.ReadTokenFile(filepath.Join(p.Layout().SecretsClients, "admin.token"))
	if err != nil {
		return nil, err
	}
	return apiclient.New(p.Addresses().HostPlatformURL, token, nil), nil
}

func waitHealthy(c *apiclient.Client, timeout time.Duration) error {
	deadline := time.Now().Add(timeout)
	for {
		var h contract.Health
		err := c.Do(context.Background(), "GET", "/v1/health", nil, &h)
		if err == nil {
			return nil
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("platform not healthy: %w", err)
		}
		time.Sleep(100 * time.Millisecond)
	}
}

// ensurePrincipal makes sure an active principal exists and its token file
// authenticates as it; a missing or stale token is replaced by rotation.
func (p *Profile) ensurePrincipal(ctx context.Context, admin *apiclient.Client, req contract.CreatePrincipalRequest, tokenPath string, out io.Writer) (contract.Principal, error) {
	var list contract.PrincipalList
	if err := admin.Do(ctx, "GET", "/v1/admin/principals", nil, &list); err != nil {
		return contract.Principal{}, err
	}
	var existing *contract.Principal
	for i := range list.Principals {
		if list.Principals[i].Name == req.Name && list.Principals[i].Status == "active" {
			existing = &list.Principals[i]
		}
	}
	if existing != nil {
		if token, err := apiclient.ReadTokenFile(tokenPath); err == nil {
			var who contract.Whoami
			if err := apiclient.New(p.Addresses().HostPlatformURL, token, nil).Do(ctx, "GET", "/v1/whoami", nil, &who); err == nil && who.Principal.PrincipalID == existing.PrincipalID {
				return *existing, nil
			}
		}
		var issued contract.IssuedCredential
		if err := admin.Do(ctx, "POST", "/v1/admin/principals/"+existing.PrincipalID+"/rotate", nil, &issued); err != nil {
			return contract.Principal{}, err
		}
		fmt.Fprintf(out, "  rotated credential for %s (token file was missing or stale)\n", req.Name)
		return issued.Principal, writeFile(tokenPath, []byte(issued.Token+"\n"), 0o600, true)
	}
	var issued contract.IssuedCredential
	if err := admin.Do(ctx, "POST", "/v1/admin/principals", req, &issued); err != nil {
		return contract.Principal{}, err
	}
	fmt.Fprintf(out, "  created principal %s (%s)\n", req.Name, req.Role)
	return issued.Principal, writeFile(tokenPath, []byte(issued.Token+"\n"), 0o600, true)
}

// Reconcile makes platform-side state match the profile through the admin
// API: producer/executor principals, target configuration, client
// principals and their standing grants. It is idempotent.
func Reconcile(p *Profile, out io.Writer) error {
	unlock, err := lockProfileOperation(p)
	if err != nil {
		return err
	}
	defer unlock()
	return reconcileProfile(p, out)
}
func reconcileProfile(p *Profile, out io.Writer) error {
	if !p.customer() {
		return reconcileProfileClients(p, out, true)
	}
	capture, err := loadCaptureTransition(p.Layout(), p.Installation)
	if err != nil {
		return err
	}
	return reconcileProfileClients(p, out, capture == nil)
}

func reconcileProfileClients(p *Profile, out io.Writer, grantClients bool) error {
	ctx := context.Background()
	admin, err := p.adminClient()
	if err != nil {
		return err
	}
	if err := waitHealthy(admin, 20*time.Second); err != nil {
		return err
	}
	l := p.Layout()
	owned, err := LoadOwned(p)
	if err != nil {
		return err
	}
	if owned.Principals == nil {
		owned.Principals, owned.Grants = map[string]string{}, map[string]string{}
	}
	prod := p.Gateway.Producer
	for _, item := range []struct {
		req  contract.CreatePrincipalRequest
		path string
	}{
		{contract.CreatePrincipalRequest{Name: prod + "-producer", Role: contract.RoleProducer, Target: p.Target.ID, Producer: prod}, filepath.Join(l.SecretsGateway, "producer.token")},
		{contract.CreatePrincipalRequest{Name: prod + "-executor", Role: contract.RoleExecutor, Target: p.Target.ID}, filepath.Join(l.SecretsGateway, "executor.token")},
	} {
		pr, err := p.ensurePrincipal(ctx, admin, item.req, item.path, out)
		if err != nil {
			return fmt.Errorf("principal %s: %w", item.req.Name, err)
		}
		owned.Principals[item.req.Name] = pr.PrincipalID
	}
	for _, g := range p.extraGateways() {
		for _, item := range []struct {
			req  contract.CreatePrincipalRequest
			path string
		}{
			{contract.CreatePrincipalRequest{Name: g.Producer + "-producer", Role: contract.RoleProducer, Target: p.Target.ID, Producer: g.Producer}, filepath.Join(l.gatewaySecrets(g.Producer), "producer.token")},
			{contract.CreatePrincipalRequest{Name: g.Producer + "-executor", Role: contract.RoleExecutor, Target: p.Target.ID}, filepath.Join(l.gatewaySecrets(g.Producer), "executor.token")},
		} {
			pr, err := p.ensurePrincipal(ctx, admin, item.req, item.path, out)
			if err != nil {
				return fmt.Errorf("principal %s: %w", item.req.Name, err)
			}
			owned.Principals[item.req.Name] = pr.PrincipalID
		}
	}
	var current contract.TargetConfig
	if err := admin.Do(ctx, "GET", "/v1/admin/targets/"+p.Target.ID, nil, &current); err != nil {
		return err
	}
	desired := p.TargetConfig(p.Addresses().ProbeURL)
	desired.Revision = current.Revision
	if !sameTarget(current, desired) {
		if err := admin.Do(ctx, "PUT", "/v1/admin/targets/"+p.Target.ID, desired, &current); err != nil {
			return fmt.Errorf("target configuration: %w", err)
		}
		fmt.Fprintf(out, "  target configuration %s at revision %d\n", p.Target.ID, current.Revision)
	}
	if len(p.extraGateways()) > 0 {
		if err := p.reconcileMembership(ctx, admin, owned, out); err != nil {
			return err
		}
	}
	if !grantClients {
		return saveOwned(p, owned)
	}
	var grants contract.GrantList
	if err := admin.Do(ctx, "GET", "/v1/admin/grants", nil, &grants); err != nil {
		return err
	}
	for _, c := range p.Clients {
		pr, err := p.ensurePrincipal(ctx, admin, contract.CreatePrincipalRequest{Name: c.Name, Role: c.Role}, filepath.Join(l.SecretsClients, c.Name+".token"), out)
		if err != nil {
			return fmt.Errorf("principal %s: %w", c.Name, err)
		}
		owned.Principals[c.Name] = pr.PrincipalID
		if c.Grant == nil {
			continue
		}
		spec := p.GrantSpec(c, pr.PrincipalID)
		var have *contract.Grant
		for i := range grants.Grants {
			g := grants.Grants[i]
			if g.Principal == pr.PrincipalID && g.Status == "active" && g.Note == spec.Note {
				have = &g
			}
		}
		var g contract.Grant
		switch {
		case have == nil:
			if err := admin.Do(ctx, "POST", "/v1/admin/grants", spec, &g); err != nil {
				return fmt.Errorf("grant for %s: %w", c.Name, err)
			}
			fmt.Fprintf(out, "  issued standing grant %s to %s\n", g.GrantID, c.Name)
		case !sameGrant(have.GrantSpec, spec):
			if err := admin.Do(ctx, "POST", "/v1/admin/grants/"+have.GrantID+"/revisions", spec, &g); err != nil {
				return fmt.Errorf("grant revision for %s: %w", c.Name, err)
			}
			fmt.Fprintf(out, "  revised grant %s for %s to revision %d\n", g.GrantID, c.Name, g.Revision)
		default:
			g = *have
		}
		owned.Grants[c.Name] = g.GrantID
		ref, _ := json.Marshal(map[string]any{"grant_id": g.GrantID, "revision": g.Revision, "target": p.Target.ID, "principal": pr.PrincipalID})
		if err := writeFile(filepath.Join(l.SecretsClients, c.Name+".grant.json"), append(ref, '\n'), 0o600, true); err != nil {
			return err
		}
	}
	return saveOwned(p, owned)
}

func sameTarget(a, b contract.TargetConfig) bool {
	a.UpdatedAt = b.UpdatedAt
	a.UpdatedBy, b.UpdatedBy, a.Revision, b.Revision = "", "", 0, 0
	x, _ := json.Marshal(a)
	y, _ := json.Marshal(b)
	return string(x) == string(y)
}

func sameGrant(a, b contract.GrantSpec) bool {
	x, _ := json.Marshal(a)
	y, _ := json.Marshal(b)
	return string(x) == string(y)
}

// checkGenerated refuses generated files that differ from what the
// profile renders now.
func checkGenerated(p *Profile) error {
	for path, want := range p.files() {
		if want == nil {
			continue
		}
		have, err := os.ReadFile(path)
		if err != nil || !bytes.Equal(have, want) {
			return fmt.Errorf("%w: generated file %s is missing or differs from the reviewed profile; nothing was started. Run drostctl local plan and apply", ErrArtifactDrift, path)
		}
	}
	return nil
}

// Start brings up the foundation and reconciles platform-side state.
func Start(p *Profile, out io.Writer) error {
	unlock, err := lockProfileOperation(p)
	if err != nil {
		return err
	}
	defer unlock()
	return startProfile(p, out)
}
func startProfile(p *Profile, out io.Writer) error {
	start := time.Now()
	owned, err := LoadOwned(p)
	if err != nil {
		return err
	}
	if owned.ProfileDigest != p.Digest() {
		return errors.New("profile changed since apply; run drostctl local plan and apply first")
	}
	plan, err := BuildPlan(p)
	if err != nil {
		return err
	}
	// Only the executable inputs the reviewed plan recorded may run.
	if err := checkArtifacts(owned, plan); err != nil {
		return err
	}
	if p.Mode == ModeCompose {
		return composeStart(p, out, start)
	}
	// Only the configurations apply generated from the reviewed profile
	// may run: an edited one is drift (E03 SC-13).
	if err := checkGenerated(p); err != nil {
		return err
	}
	byName := map[string]PlannedProcess{}
	for _, pp := range plan.Processes {
		byName[pp.Name] = pp
	}
	if _, err := startProcess(p, byName["platform"], out); err != nil {
		return err
	}
	if err := reconcileProfile(p, out); err != nil {
		return err
	}
	for _, name := range []string{"fixture", "gateway"} {
		if _, err := startProcess(p, byName[name], out); err != nil {
			return err
		}
	}
	for _, pp := range p.edgeProcesses() {
		if _, err := startProcess(p, pp, out); err != nil {
			return err
		}
	}
	fmt.Fprintf(out, "foundation running (%s elapsed)\n", time.Since(start).Round(time.Millisecond))
	return nil
}

// Stop stops owned processes (gateway first) and keeps all state.
func Stop(p *Profile, out io.Writer) error {
	unlock, err := lockProfileOperation(p)
	if err != nil {
		return err
	}
	defer unlock()
	return stopProfile(p, out)
}
func stopProfile(p *Profile, out io.Writer) error {
	if p.Mode == ModeCompose {
		return composeRun(p, out, "down")
	}
	l := p.Layout()
	var names []string
	for _, pp := range p.edgeProcesses() {
		names = append(names, pp.Name)
	}
	for _, name := range append(names, "gateway", "fixture", "platform") {
		if err := stopProcess(l, name, out); err != nil {
			return err
		}
	}
	fmt.Fprintf(out, "stopped; evidence, keys and credentials kept in %s\n", l.Root)
	return nil
}

// StatusReport is drostctl's view of the installation.
type StatusReport struct {
	Installation  string           `json:"installation"`
	Mode          string           `json:"mode"`
	ProfileDrift  bool             `json:"profile_drift"`
	BinaryDrift   []string         `json:"binary_drift"`
	ArtifactDrift []string         `json:"artifact_drift"`
	Processes     []ProcessStatus  `json:"processes,omitempty"`
	Health        *contract.Health `json:"platform_health,omitempty"`
	HealthError   string           `json:"platform_health_error,omitempty"`
	Limits        []string         `json:"limits"`
}

// Status reports processes, drift and platform health.
func Status(p *Profile) (StatusReport, error) {
	r := StatusReport{Installation: p.Installation, Mode: p.Mode, BinaryDrift: []string{}, ArtifactDrift: []string{},
		Limits: []string{"local profile only: loopback listeners, local_only evidence (no archive), no HTTP/2 or HTTP/3, no kernel/workload sensors"}}
	if e := p.edge(); e != nil {
		r.Limits = []string{"local edge profile " + e.Kind + ": loopback or private Compose network only, local_only evidence (no archive), no HTTP/3, h2c or IPv6, proxy fixtures are simulations, no kernel/workload sensors"}
	}
	if a := p.Archive; a != nil {
		archive := "archive: local versioned directory on this host (not off-host durability)"
		if a.Adapter == "s3" {
			archive = "archive: S3 adapter, unqualified against Amazon S3 until provider qualification (SC-17)"
			if a.S3.TestOnlyEndpoint != "" {
				archive = "archive: TEST-ONLY S3/KMS protocol fixture (not Amazon S3)"
			}
		}
		r.Limits = append(r.Limits[:0:0], strings.Replace(r.Limits[0], "local_only evidence (no archive)", "evidence archived", 1), archive)
	}
	owned, err := LoadOwned(p)
	if err != nil {
		return r, err
	}
	r.ProfileDrift = owned.ProfileDigest != p.Digest()
	if p.Mode == ModeNative {
		for b, want := range owned.Binaries {
			if got, err := fileDigest(filepath.Join(p.Bins(), b)); err != nil || got != want {
				r.BinaryDrift = append(r.BinaryDrift, b)
			}
		}
		r.Processes = nativeStatus(p, owned)
	} else {
		current, err := composeArtifacts(p)
		if have, rerr := os.ReadFile(composeFile(p)); err == nil && (rerr != nil || !bytes.Equal(have, renderComposeManifest(p))) {
			current["compose-manifest"] = "" // the applied file differs from the reviewed one
		}
		for name, want := range owned.Artifacts {
			if err != nil || current[name] != want {
				r.ArtifactDrift = append(r.ArtifactDrift, name)
			}
		}
		sort.Strings(r.ArtifactDrift)
	}
	admin, err := p.adminClient()
	if err == nil {
		var h contract.Health
		if err = admin.Do(context.Background(), "GET", "/v1/health", nil, &h); err == nil {
			r.Health = &h
		}
	}
	if err != nil {
		r.HealthError = err.Error()
	}
	return r, nil
}

// VerifyReport is the result of an end-to-end smoke check.
type VerifyReport struct {
	Passed  bool              `json:"passed"`
	Checks  map[string]bool   `json:"checks"`
	Details map[string]string `json:"details"`
}

// fixtureReceived counts the requests carrying marker that the fixture
// application received (its introspection endpoint).
func fixtureReceived(a Addresses, marker string) (int, error) {
	hc := &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{Proxy: nil}}
	r, err := hc.Get(a.HostIntrospectURL + "/__fixture/received?marker=" + url.QueryEscape(marker))
	if err != nil {
		return 0, err
	}
	defer r.Body.Close()
	var got struct {
		Received []json.RawMessage `json:"received"`
	}
	if err := json.NewDecoder(r.Body).Decode(&got); err != nil {
		return 0, err
	}
	return len(got.Received), nil
}

// Verify sends a uniquely marked synthetic request through the gateway and
// confirms the upstream received it and the platform committed its evidence,
// using only HTTP (fixture introspection and the reader's public API).
func Verify(p *Profile, reader string) (VerifyReport, error) {
	rep := VerifyReport{Checks: map[string]bool{}, Details: map[string]string{}}
	a := p.Addresses()
	marker := fmt.Sprintf("drostctl-verify-%d", time.Now().UnixNano())
	since := time.Now().UTC().Add(-time.Second)
	clientURL := a.HostGatewayURL
	gc := &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{Proxy: nil}}
	if e := p.edge(); e != nil {
		// Requests go the way the profile's clients connect.
		if e.Proxy != nil {
			clientURL = "http://" + e.Proxy.Listen
		}
		var err error
		if gc, err = p.edgeClient(e.TLS != nil && e.TLS.ClientAuth == "require"); err != nil {
			return rep, err
		}
	}
	req, _ := http.NewRequest("GET", clientURL+"/api/search?q=drostctl-verify", nil)
	req.Header.Set("X-Fixture-Marker", marker)
	resp, err := gc.Do(req)
	rep.Checks["gateway_forwarded"] = err == nil && resp.StatusCode < 500
	if err == nil {
		io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
		rep.Details["gateway_status"] = fmt.Sprint(resp.StatusCode)
	}
	if n, err := fixtureReceived(a, marker); err == nil {
		rep.Checks["upstream_received"] = n == 1
	}
	token, err := apiclient.ReadTokenFile(filepath.Join(p.Layout().SecretsClients, reader+".token"))
	if err != nil {
		return rep, err
	}
	c := apiclient.New(a.HostPlatformURL, token, nil)
	deadline := time.Now().Add(15 * time.Second)
	for time.Now().Before(deadline) && !rep.Checks["evidence_committed"] {
		var page contract.ObservationPage
		if err := c.Do(context.Background(), "POST", "/v1/observations/query", contract.ObservationQuery{Target: p.Target.ID, Since: &since}, &page); err == nil {
			for _, o := range page.Observations {
				if o.Durability.State == contract.DurabilityLocalDurable && o.HTTP != nil {
					rep.Checks["evidence_committed"] = true
					rep.Details["evidence_id"] = o.EvidenceID
					rep.Details["archive"] = o.Durability.Archive
				}
			}
		}
		time.Sleep(200 * time.Millisecond)
	}
	if p.edge() != nil {
		p.verifyEdge(&rep, c, io.Discard)
	}
	rep.Passed = true
	for _, ok := range rep.Checks {
		rep.Passed = rep.Passed && ok
	}
	if len(rep.Checks) < 3 {
		rep.Passed = false
	}
	return rep, nil
}

// Backup takes an online backup through the admin API (E03 SC-12).
func Backup(p *Profile, reason string) (contract.BackupManifest, error) {
	var m contract.BackupManifest
	admin, err := p.adminClient()
	if err != nil {
		return m, err
	}
	err = admin.Do(context.Background(), "POST", "/v1/admin/backups", contract.BackupRequest{Reason: reason}, &m)
	return m, err
}

// Recover runs an operator recovery command through the admin API.
func Recover(p *Profile, op, reason string, setRevision uint64) (contract.RecoveryResult, error) {
	var res contract.RecoveryResult
	admin, err := p.adminClient()
	if err != nil {
		return res, err
	}
	paths := map[string]string{"stop-new-actions": "stop-new-actions", "resume-actions": "resume-actions", "revoke-controls": "revoke-controls", "restore-policy-set": "restore-policy-set"}
	route, ok := paths[op]
	if !ok {
		return res, fmt.Errorf("unknown recovery operation %q", op)
	}
	err = admin.Do(context.Background(), "POST", "/v1/admin/recovery/"+route, contract.RecoveryRequest{Target: p.Target.ID, Reason: reason, SetRevision: setRevision}, &res)
	return res, err
}

func composeRun(p *Profile, out io.Writer, args ...string) error {
	// The manifest has no interpolation; an empty env file keeps Compose
	// from reading a .env file in the project directory.
	full := append([]string{"compose", "--project-name", p.composeProject(), "-f", composeFile(p), "--env-file", os.DevNull}, args...)
	cmd := exec.Command("docker", full...)
	cmd.Stdout, cmd.Stderr = out, out
	cmd.Env = append(composeEnviron(os.Environ()), "COMPOSE_PROJECT_NAME="+p.composeProject())
	return cmd.Run()
}

// composeEnviron drops inherited variables that would change what the
// reviewed plan runs: COMPOSE_* variables change which files and profiles
// Compose reads, and SENTRY_* variables are never Compose inputs.
func composeEnviron(env []string) []string {
	var out []string
	for _, kv := range env {
		if strings.HasPrefix(kv, "SENTRY_") || strings.HasPrefix(kv, "COMPOSE_") {
			continue
		}
		out = append(out, kv)
	}
	return out
}

func composeStart(p *Profile, out io.Writer, start time.Time) error {
	// Only the manifest the reviewed plan bound may run: the file apply
	// wrote must still be exactly the one generated from the profile.
	if have, err := os.ReadFile(composeFile(p)); err != nil || !bytes.Equal(have, renderComposeManifest(p)) {
		return fmt.Errorf("%w: compose manifest %s is missing or differs from the reviewed one; nothing was started. Run drostctl local plan, review it, and apply it", ErrArtifactDrift, composeFile(p))
	}
	if err := checkGenerated(p); err != nil {
		return err
	}
	if err := exec.Command("docker", "compose", "version").Run(); err != nil {
		return fmt.Errorf("docker compose is not available: %w", err)
	}
	if err := p.subnetPreflight(); err != nil {
		return err
	}
	pinned, err := composePostgresPrepare(p, out)
	if err != nil {
		return err
	}
	if err := p.allowComposePlatformStart(pinned); err != nil {
		return err
	}
	if p.composePostgres() {
		if err := composeProjectRun(p.composeProject(), pinned, out, "up", "-d", "--no-deps", "platform"); err != nil {
			return err
		}
		if err := composeProjectRun(p.composeProject(), pinned, out, "up", "-d", "--no-deps", "--no-build", "fixture"); err != nil {
			return err
		}
	} else if err := composeRun(p, out, "up", "-d", "--build", "platform", "fixture"); err != nil {
		return err
	}
	if err := p.reconcileAndStartComposeGateway(pinned, out, reconcileProfile); err != nil {
		return err
	}
	hc := &http.Client{Timeout: time.Second, Transport: &http.Transport{Proxy: nil}}
	if p.edge() != nil {
		var err error
		if hc, err = p.edgeClient(false); err != nil {
			return err
		}
		hc.Timeout = time.Second
	}
	deadline := time.Now().Add(30 * time.Second)
	for {
		resp, err := hc.Get(p.Addresses().HostGatewayURL + "/healthz")
		if err == nil {
			resp.Body.Close()
			break
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("gateway container not reachable: %w", err)
		}
		time.Sleep(200 * time.Millisecond)
	}
	fmt.Fprintf(out, "compose foundation running (%s elapsed)\n", time.Since(start).Round(time.Millisecond))
	return nil
}

var runComposeGateway = func(p *Profile, manifest string, out io.Writer) error {
	if p.composePostgres() {
		return composeProjectRun(p.composeProject(), manifest, out, "up", "-d", "--no-deps", "--no-build", "gateway")
	}
	return composeRun(p, out, "up", "-d", "--no-deps", "gateway")
}

func (p *Profile) reconcileAndStartComposeGateway(pinned string, out io.Writer, reconcile func(*Profile, io.Writer) error) error {
	if err := reconcile(p, out); err != nil {
		return err
	}
	if err := p.finishComposeUpgrade(); err != nil {
		return err
	}
	if p.composePostgres() && !p.customer() {
		// Reconciliation may create or replace producer/executor credentials.
		// Bind the gateway to those final files, preserving the platform's
		// already-admitted image and input label.
		var err error
		pinned, err = p.pinComposeServiceInputs(pinned, "gateway")
		if err != nil {
			return err
		}
	}
	return runComposeGateway(p, pinned, out)
}

// Compose returns whether the profile is compose mode (for the CLI).
func (p *Profile) Compose() bool { return strings.EqualFold(p.Mode, ModeCompose) }
