package localctl

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/drost-ai/sentry/internal/deps"
	"github.com/drost-ai/sentry/internal/emergency"
	"github.com/drost-ai/sentry/internal/frontdoor"
	"github.com/drost-ai/sentry/internal/gateway"
	"github.com/drost-ai/sentry/internal/platform"
	"github.com/drost-ai/sentry/internal/release"
	"github.com/drost-ai/sentry/internal/restorepath"
)

// testPlatformFeatures are the optional platform configuration fields the
// test release declares.
var testPlatformFeatures = platform.ConfigFeatures

// testCustomerRelease writes a signed release with runtime and edge image
// archives for arm64 and amd64 and a trust policy accepting it.
func testCustomerRelease(t *testing.T, dir string) string {
	t.Helper()
	keyPath := filepath.Join(t.TempDir(), "publisher.key")
	if err := release.GenerateSigningKey(keyPath); err != nil {
		t.Fatal(err)
	}
	s, _ := release.LoadSigner(keyPath, "test-publisher")
	created := time.Date(2026, 10, 28, 0, 0, 0, 0, time.UTC)
	m := &release.Manifest{Format: release.ManifestFormat, Product: "drost-sentry", Version: "0.4.0-test.1", Channel: "evaluation",
		Source: release.Source{Repository: "r", Commit: strings.Repeat("c", 40), CommitTime: created, TreeClean: true}, Build: release.Build{Builder: release.Builder{Kind: "local"}},
		Compatibility: release.Compatibility{PlatformConfigFeatures: testPlatformFeatures},
		Publisher:     release.Publisher{ID: "test-publisher", Class: release.ClassLocalTest, KeyID: s.KeyID}}
	for _, arch := range []string{"amd64", "arm64"} {
		for _, name := range []string{"runtime", "edge", "cli"} {
			var buf bytes.Buffer
			a := release.Artifact{Name: name, OS: "linux", Arch: arch, Kind: release.KindCLIArchive}
			if name == "cli" {
				release.WriteTarGz(&buf, []release.File{{Path: "bin/drostctl", Mode: 0o755, Data: []byte("x")}}, created)
			} else {
				img, err := release.WriteImageArchive(&buf, "drost-sentry-"+name+":0.4.0-test.1-"+arch, arch, created, []release.File{{Path: "sentry/" + name, Mode: 0o755, Data: []byte(name)}}, nil)
				if err != nil {
					t.Fatal(err)
				}
				a.Kind, a.Image = release.KindOCIImage, img
			}
			a.File = name + "_" + arch + ".tar"
			a.SHA256, a.Size = release.SHA256Hex(buf.Bytes()), int64(buf.Len())
			os.WriteFile(filepath.Join(dir, a.File), buf.Bytes(), 0o644)
			m.Artifacts = append(m.Artifacts, a)
		}
	}
	mb := m.Encode()
	os.WriteFile(filepath.Join(dir, release.ManifestFile), mb, 0o644)
	os.WriteFile(filepath.Join(dir, release.SignatureFile), s.Sign(mb), 0o644)
	policy, _ := json.Marshal(release.TrustPolicy{Format: release.TrustPolicyFormat, Publishers: []release.TrustedPublisher{s.TrustedPublisher([]string{release.ClassLocalTest}, "")}})
	path := filepath.Join(t.TempDir(), "trust-policy.json")
	os.WriteFile(path, policy, 0o644)
	return path
}

// writeCustomerProfile writes a customer profile for the Gitea example in
// a temporary directory and returns its path.
func writeCustomerProfile(t *testing.T, mutate func(map[string]any)) string {
	t.Helper()
	return writeCustomerProfileFixture(t, true, mutate)
}

func writeCustomerProfileFixture(t *testing.T, legacy bool, mutate func(map[string]any)) string {
	t.Helper()
	EngineArch = func() (string, error) { return "arm64", nil }
	t.Cleanup(func() { EngineArch = nil })
	dir := t.TempDir()
	rel := filepath.Join(dir, "release")
	os.Mkdir(rel, 0o755)
	policy := testCustomerRelease(t, rel)
	op, err := emergency.GenerateKey(emergency.RoleOperator, filepath.Join(dir, "operator.key"))
	if err != nil {
		t.Fatal(err)
	}
	pub, _ := json.Marshal(op.Public())
	os.WriteFile(filepath.Join(dir, "operator.pub"), pub, 0o644)
	compose := filepath.Join(dir, "app-compose.yaml")
	os.WriteFile(compose, []byte("services:\n  gitea:\n    image: gitea\n    ports:\n      - \"127.0.0.1:3000:3000\"\n"), 0o644)
	m := map[string]any{
		"format": CustomerProfileFormat, "revision": 1, "owner": "platform team", "installation": "gitea-demo", "state_dir": "state",
		"release":     map[string]any{"dir": "release", "trust_policy": policy},
		"application": map[string]any{"compose_project": "gitea-example", "service": "gitea", "port": 3000, "network": "gitea-example_default", "compose_files": []string{compose}, "working_dir": dir, "hostname": "gitea.example.test", "client_port": 8443},
		"adapter":     "gitea@1",
		"front_door":  map[string]any{"listen": "0.0.0.0:8443", "staging_listen": "127.0.0.1:18443", "control_listen": "127.0.0.1:19480", "subnet": "10.213.90.0/28", "trust_revision": 1, "operator_keys": []string{"operator.pub"}},
		"tls":         map[string]any{"source": "local_ca", "client_auth": "none", "min_version": "1.2", "http2": true},
		"platform":    map[string]any{"listen": "127.0.0.1:19080"},
		"gateway":     map[string]any{"producer": "gw-1", "capture_failure_policy": "availability_preferred"},
		"target":      map[string]any{"id": "gitea"},
		"clients": []any{map[string]any{"name": "agent", "role": "defender", "grant": map[string]any{
			"capabilities": []string{"evidence.raw_read", "assessment.submit", "action.preview", "action.gateway.request_deny"}, "modes": []string{"simulate", "enforce"},
			"constraints": map[string]any{"max_duration_seconds": 900, "max_concurrent_actions": 3, "max_actions_per_hour": 30, "max_impact_fraction": 0.3, "max_benign_label_matches": 0,
				"on_insufficient_baseline": "deny", "min_evidence_durability": "local_durable", "max_evidence_age_seconds": 1800, "max_predicate_conditions": 6}}}},
	}
	if mutate != nil {
		mutate(m)
	}
	data, _ := json.MarshalIndent(m, "", "  ")
	path := filepath.Join(dir, "customer-profile.json")
	os.WriteFile(path, data, 0o600)
	if legacy {
		// Fixtures for prior active lifecycle behavior use the format
		// written before observation mode existed.
		checkpoints := dir + "/state.checkpoints.json"
		if err := os.WriteFile(checkpoints, renderJSON(Checkpoints{Format: CheckpointsFormat, Installation: "gitea-demo",
			Phase: PhasePlanned, PlanDigest: strings.Repeat("1", 64)}), 0600); err != nil {
			t.Fatal(err)
		}
	}
	return path
}

// E04-A09/A14: a customer profile maps onto typed generated projects; every
// rendered configuration decodes with the component's own strict loader.
func TestCustomerProfilePlanAndRendering(t *testing.T) {
	path := writeCustomerProfile(t, nil)
	p, err := LoadProfile(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := p.Validate(); err != nil {
		t.Fatal(err)
	}
	plan, err := BuildPlan(p)
	if err != nil {
		t.Fatal(err)
	}
	cp := plan.Customer
	if cp == nil || cp.Release.Class != release.ClassLocalTest || cp.Release.Arch != "arm64" || cp.FrontDoor.Address != "10.213.90.10" || cp.Adapter["ref"] != "gitea@1" {
		t.Fatalf("customer plan %+v", cp)
	}
	for _, key := range []string{"release-manifest", "image-runtime", "image-edge", "adapter-gitea", "app-compose-1", "operator-key-1", "compose-runtime", "compose-edge-prepared", "compose-edge-cutover"} {
		if plan.Artifacts[key] == "" {
			t.Errorf("plan does not bind %s", key)
		}
	}
	var out bytes.Buffer
	if _, err := Apply(p, plan, &out); err != nil {
		t.Fatalf("apply: %v\n%s", err, out.String())
	}
	l := p.Layout()
	fdPath := filepath.Join(l.edgeConfig(), "frontdoor.json")
	// The front door loads its rendered configuration (keys are mounted at
	// container paths, so check the decoded fields here).
	data, _ := os.ReadFile(fdPath)
	var fdc frontdoor.Config
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&fdc); err != nil {
		t.Fatal(err)
	}
	if err := fdc.Validate(); err != nil {
		t.Fatalf("front door config: %v", err)
	}
	if fdc.Gateways[0].Addr != "sentry-gateway:18443" || fdc.Destination.Addr != "sentry-restoration:9443" || len(fdc.OperatorKeyFiles) != 1 {
		t.Fatalf("front door config %+v", fdc)
	}
	if _, err := os.Stat(filepath.Join(l.edgeConfig(), "operator-1.pub")); err != nil {
		t.Fatal("operator key not installed in the edge configuration")
	}
	if _, err := restorepath.LoadConfig(filepath.Join(l.edgeConfig(), "restoration.json")); err != nil {
		t.Fatalf("restoration config: %v", err)
	}
	gw, err := gateway.LoadConfig(filepath.Join(l.Config, "gateway.json"))
	if err != nil {
		t.Fatalf("gateway config: %v", err)
	}
	if len(gw.Listeners) != 1 || gw.Listeners[0].Kind != "proxy_v2" || strings.Join(gw.Listeners[0].AllowedSenders, ",") != "10.213.90.10/32" || gw.Upstream != "http://gitea:3000" {
		t.Fatalf("gateway listener %+v upstream %s", gw.Listeners, gw.Upstream)
	}
	pc, err := platform.LoadConfig(filepath.Join(l.Config, "platform.json"))
	if err != nil {
		t.Fatalf("platform config: %v", err)
	}
	// The platform reconciles the front door's audit against the receipt
	// key recorded at apply (CP-11).
	if len(pc.FrontDoors) != 1 || pc.FrontDoors[0].Target != "gitea" || pc.FrontDoors[0].Installation != "gitea-demo" {
		t.Fatalf("platform front doors %+v", pc.FrontDoors)
	}
	if pk, err := emergency.LoadPublicKey(pc.Path(pc.FrontDoors[0].ReceiptKeyFile)); err != nil || pk.Role != emergency.RoleFrontDoor {
		t.Fatalf("platform front door key: %v", err)
	} else if fd, _ := emergency.LoadPublicKey(l.frontDoorPublic()); fd.KeyID != pk.KeyID {
		t.Fatal("the platform trusts another front door key than the one recorded")
	}
	for _, f := range []string{composeFile(p), edgeComposeFile(l, false), edgeComposeFile(l, true)} {
		data, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		for _, banned := range []string{`"build"`, "env_file", "extends", "include", "privileged", "fixture", "network_mode"} {
			if bytes.Contains(data, []byte(banned)) {
				t.Errorf("%s contains %s", filepath.Base(f), banned)
			}
		}
	}
	prepared, _ := os.ReadFile(edgeComposeFile(l, false))
	cutover, _ := os.ReadFile(edgeComposeFile(l, true))
	if bytes.Contains(prepared, []byte("0.0.0.0:8443")) || !bytes.Contains(cutover, []byte(`"0.0.0.0:8443:8443"`)) {
		t.Fatal("the client listener must appear only in the cutover rendering")
	}
	if pk, err := emergency.LoadPublicKey(l.frontDoorPublic()); err != nil || pk.Role != emergency.RoleFrontDoor {
		t.Fatalf("front door public key: %v", err)
	}
	// The plan recorded at apply binds the generated TLS files; a fresh
	// plan matches it.
	again, err := BuildPlan(p)
	if err != nil {
		t.Fatal(err)
	}
	stored, _ := os.ReadFile(filepath.Join(l.Root, "plan.json"))
	var applied Plan
	json.Unmarshal(stored, &applied)
	if again.Digest != applied.Digest {
		t.Fatal("plan drifted right after apply")
	}
}

func TestCustomerGatewayTLSChannelBindingRequiresAdvertisedRelease(t *testing.T) {
	enable := func(profile map[string]any) {
		profile["gateway"].(map[string]any)["tls_channel_binding"] = true
	}
	p, err := LoadProfile(writeCustomerProfile(t, enable))
	if err != nil {
		t.Fatal(err)
	}
	if err := p.Validate(); err != nil {
		t.Fatal(err)
	}
	if p.GatewayConfig()["tls_channel_binding"] != true {
		t.Fatal("reviewed capture config omitted the opted-in TLS commitment")
	}
	p.activation = ActivationObserving
	if _, exists := p.GatewayConfig()["tls_channel_binding"]; exists {
		t.Fatal("observing must omit the TLS commitment")
	}
	testPlatformFeatures = nil
	t.Cleanup(func() { testPlatformFeatures = platform.ConfigFeatures })
	old, err := LoadProfile(writeCustomerProfile(t, enable))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := BuildPlan(old); err == nil || !strings.Contains(err.Error(), "does not advertise support for gateway.tls_channel_binding") {
		t.Fatalf("profile opted in against an incompatible signed release: %v", err)
	}
}

// A release whose platform does not read the frontdoors field (before
// CP-11) gets a configuration without it, so a rollback to it starts.
func TestPlatformConfigFollowsTheReleaseFeatures(t *testing.T) {
	testPlatformFeatures = nil
	t.Cleanup(func() { testPlatformFeatures = platform.ConfigFeatures })
	p, err := LoadProfile(writeCustomerProfile(t, nil))
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := p.PlatformConfig()["frontdoors"]; ok {
		t.Fatal("frontdoors rendered for a release that does not declare it")
	}
	if platformFeatureFrontDoors != platform.ConfigFeatureFrontDoors {
		t.Fatal("drostctl and the platform name the frontdoors feature differently")
	}
}

// With client_auth require the platform's verification probes present a
// client certificate the client CA accepts: local_ca issues one, operator
// files must name one, and a release whose platform cannot present one is
// refused at plan time (no control could be verified).
func TestRequiredClientAuthGivesProbesACertificate(t *testing.T) {
	require := func(m map[string]any) { m["tls"].(map[string]any)["client_auth"] = "require" }
	p, err := LoadProfile(writeCustomerProfile(t, require))
	if err != nil {
		t.Fatal(err)
	}
	plan, err := BuildPlan(p)
	if err != nil {
		t.Fatal(err)
	}
	if plan.Customer.TLS["probe_client_certificate"] == "" {
		t.Fatal("the plan does not show the probe client certificate")
	}
	if _, err := Apply(p, plan, io.Discard); err != nil {
		t.Fatal(err)
	}
	pc, err := platform.LoadConfig(filepath.Join(p.Layout().Config, "platform.json"))
	if err != nil {
		t.Fatal(err)
	}
	if pc.ProbeClientCertFile == "" {
		t.Fatal("platform configuration has no probe client certificate")
	}
	pair, err := tls.LoadX509KeyPair(pc.Path(pc.ProbeClientCertFile), pc.Path(pc.ProbeClientKeyFile))
	if err != nil {
		t.Fatal(err)
	}
	leaf, _ := x509.ParseCertificate(pair.Certificate[0])
	caPEM, _ := os.ReadFile(p.Layout().edgeCA())
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(caPEM)
	if _, err := leaf.Verify(x509.VerifyOptions{Roots: pool, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}); err != nil {
		t.Fatalf("the probe certificate is not accepted by the client CA: %v", err)
	}

	testPlatformFeatures = []string{platformFeatureFrontDoors}
	t.Cleanup(func() { testPlatformFeatures = platform.ConfigFeatures })
	old, err := LoadProfile(writeCustomerProfile(t, require))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := BuildPlan(old); err == nil || !strings.Contains(err.Error(), "cannot present a client certificate") {
		t.Fatalf("require on a release without probe client certificates: %v", err)
	}
	if platformFeatureProbeClient != platform.ConfigFeatureProbeClient {
		t.Fatal("drostctl and the platform name the probe client feature differently")
	}
}

// E04-A06/A07: a Compose-managed catalog runs the pinned PostgreSQL image
// only under its verified local tag with pull_policy never, and the plan
// states the pin, the acquisition route, ownership and obligations.
func TestComposePostgresRunsOnlyTheVerifiedPin(t *testing.T) {
	path := writeCustomerProfile(t, func(m map[string]any) {
		m["catalog"] = map[string]any{"backend": "postgresql", "postgresql": map[string]any{"schema": "sentry_catalog", "runtime_role": "sentry_runtime", "compose": true}}
		m["dependencies"] = map[string]any{"acquisition": "offline"}
	})
	p, err := LoadProfile(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := p.Validate(); err != nil {
		t.Fatal(err)
	}
	plan, err := BuildPlan(p)
	if err != nil {
		t.Fatal(err)
	}
	m, _ := deps.Decode(deps.Builtin())
	c, plat, _ := m.Find("postgresql", "arm64")
	text := strings.Join(plan.Customer.Dependencies, "\n")
	for _, want := range []string{c.PullReference(plat), plat.ConfigDigest, "acquisition offline", "owned by this installation", "Drost redistribution: not offered"} {
		if !strings.Contains(text, want) {
			t.Errorf("plan dependencies lack %q:\n%s", want, text)
		}
	}
	if plan.Artifacts["dependency-manifest"] == "" {
		t.Error("the plan does not bind the dependency manifest")
	}
	data, err := renderCustomerRuntime(p)
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Services map[string]composeService `json:"services"`
	}
	json.Unmarshal(data, &doc)
	pg := doc.Services["postgres"]
	if pg.Image != c.LocalReference(plat) || pg.PullPolicy != "never" {
		t.Fatalf("postgres service runs %q with pull policy %q", pg.Image, pg.PullPolicy)
	}
	// The local evaluation profiles' pin is the same image.
	if !strings.HasSuffix(composePostgresImage, "@"+c.IndexDigest) {
		t.Fatalf("local profiles pin %s, the dependency manifest %s", composePostgresImage, c.IndexDigest)
	}

	bad := writeCustomerProfile(t, func(m map[string]any) { m["dependencies"] = map[string]any{"acquisition": "latest"} })
	if p, err := LoadProfile(bad); err == nil {
		if err := p.Validate(); err == nil || !strings.Contains(err.Error(), "dependencies.acquisition") {
			t.Fatalf("acquisition latest: %v", err)
		}
	}
}

// E04-A10: specific diagnostics before anything is created; no silent
// fallback to a weaker topology.
func TestCustomerProfileValidation(t *testing.T) {
	for name, tc := range map[string]struct {
		mutate func(map[string]any)
		want   string
	}{
		"no capture choice": {func(m map[string]any) { m["gateway"].(map[string]any)["capture_failure_policy"] = "" }, "must be chosen explicitly"},
		"no operator key":   {func(m map[string]any) { m["front_door"].(map[string]any)["operator_keys"] = []string{} }, "operator restoration public key"},
		"public control":    {func(m map[string]any) { m["front_door"].(map[string]any)["control_listen"] = "0.0.0.0:19480" }, "never published beyond the host"},
		"public staging":    {func(m map[string]any) { m["front_door"].(map[string]any)["staging_listen"] = "0.0.0.0:18443" }, "staging_listen must be a host loopback"},
		"ipv6 listen":       {func(m map[string]any) { m["front_door"].(map[string]any)["listen"] = "[::]:443" }, "IPv6 is not qualified"},
		"public subnet":     {func(m map[string]any) { m["front_door"].(map[string]any)["subnet"] = "8.8.8.0/28" }, "private IPv4 network prefix"},
		"unknown adapter":   {func(m map[string]any) { m["adapter"] = "wordpress@1" }, "not in this release's catalog"},
		"adapter port":      {func(m map[string]any) { m["application"].(map[string]any)["port"] = 8080 }, "expects service port 3000"},
		"no release":        {func(m map[string]any) { m["release"] = map[string]any{"dir": "", "trust_policy": ""} }, "verified release images"},
		"no owner":          {func(m map[string]any) { m["owner"] = "" }, "who owns this customization"},
		"require without ca": {func(m map[string]any) {
			m["tls"] = map[string]any{"source": "files", "cert_file": "x", "key_file": "y", "ca_file": "z", "client_auth": "require", "min_version": "1.2"}
		}, "needs tls.client_ca_file"},
		"require without a probe certificate": {func(m map[string]any) {
			m["tls"] = map[string]any{"source": "files", "cert_file": "x", "key_file": "y", "ca_file": "z", "client_auth": "require", "client_ca_file": "z", "min_version": "1.2"}
		}, "tls.probe_client_cert_file is required with client_auth require"},
		"probe certificate with local_ca": {func(m map[string]any) {
			m["tls"].(map[string]any)["client_auth"] = "require"
			m["tls"].(map[string]any)["probe_client_cert_file"] = "x"
		}, "local_ca issues the probe client certificate"},
		"unknown tls source":  {func(m map[string]any) { m["tls"].(map[string]any)["source"] = "acme" }, "tls.source must be files"},
		"public platform api": {func(m map[string]any) { m["platform"] = map[string]any{"listen": "0.0.0.0:19080"} }, "loopback"},
	} {
		t.Run(name, func(t *testing.T) {
			path := writeCustomerProfile(t, tc.mutate)
			p, err := LoadProfile(path)
			if err != nil {
				t.Fatal(err)
			}
			err = p.Validate()
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("validate: %v, want %q", err, tc.want)
			}
			if _, err := os.Stat(filepath.Join(filepath.Dir(path), "state")); err == nil {
				t.Fatal("state created before validation passed")
			}
		})
	}
	// Unknown fields are refused: no arbitrary override sections.
	path := writeCustomerProfile(t, func(m map[string]any) { m["compose_override"] = map[string]any{"services": map[string]any{}} })
	if _, err := LoadProfile(path); err == nil || !strings.Contains(err.Error(), "unknown field") {
		t.Fatalf("override section: %v", err)
	}
}

// E04-A22/A23: release changes follow declared paths; a catalog schema
// downgrade is refused before anything runs.
func TestReleaseChangeRules(t *testing.T) {
	path := writeCustomerProfile(t, nil)
	p, err := LoadProfile(path)
	if err != nil {
		t.Fatal(err)
	}
	r, err := p.release()
	if err != nil {
		t.Fatal(err)
	}
	m := r.Verified.Manifest
	cases := []struct {
		name    string
		from    AppliedRelease
		upgrade []string
		kind    string
		err     string
	}{
		{"upgrade", AppliedRelease{Version: "0.4.0-test.0", ManifestSHA256: "x"}, []string{"0.4.0-test.0"}, "upgrade", ""},
		{"rollback", AppliedRelease{Version: "0.4.0-test.2", ManifestSHA256: "x", UpgradeFrom: []string{"0.4.0-test.1"}}, nil, "rollback", ""},
		{"no path", AppliedRelease{Version: "0.3.0", ManifestSHA256: "x"}, nil, "", "does not declare an upgrade path"},
		{"schema downgrade", AppliedRelease{Version: "0.4.0-test.2", ManifestSHA256: "x", UpgradeFrom: []string{"0.4.0-test.1"}, BboltSchema: m.Compatibility.BboltSchema + 1}, nil, "", "cannot downgrade the catalog"},
		{"same release", AppliedRelease{Version: m.Version, ManifestSHA256: r.Verified.Digest}, nil, "none", ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			m.Compatibility.UpgradeFrom = tc.upgrade
			from := tc.from
			ch, err := p.releaseChange(&Checkpoints{Release: &from})
			switch {
			case tc.err != "":
				if err == nil || !strings.Contains(err.Error(), tc.err) {
					t.Fatalf("err %v, want %q", err, tc.err)
				}
			case tc.kind == "none":
				if err != nil || ch != nil {
					t.Fatalf("same release: %+v %v", ch, err)
				}
			default:
				if err != nil || ch == nil || ch.Kind != tc.kind {
					t.Fatalf("change %+v %v", ch, err)
				}
			}
		})
	}
}

// CPR-05: a release change that changes the edge image (or from a record
// that does not name it) recreates the front door: the plan says so, marks
// it planned maintenance with the outage budget, and never claims the
// front door keeps running; with the same edge image it does keep running.
func TestReleaseChangeStatesFrontDoorRecreation(t *testing.T) {
	p, err := LoadProfile(writeCustomerProfile(t, nil))
	if err != nil {
		t.Fatal(err)
	}
	r, err := p.release()
	if err != nil {
		t.Fatal(err)
	}
	r.Verified.Manifest.Compatibility.UpgradeFrom = []string{"0.4.0-test.0"}
	for _, tc := range []struct {
		name, edge string
		recreated  bool
	}{
		{"edge image changes", "sha256:" + strings.Repeat("0", 64), true},
		{"edge image not recorded", "", true},
		{"same edge image", r.Edge.Image.ConfigDigest, false},
	} {
		ch, err := p.releaseChange(&Checkpoints{Release: &AppliedRelease{Version: "0.4.0-test.0", ManifestSHA256: "x", EdgeImage: tc.edge}})
		if err != nil {
			t.Fatal(err)
		}
		keeps := strings.Contains(ch.Downtime, "front door, its state and the restoration path keep running")
		if ch.FrontDoorRecreated != tc.recreated || ch.PlannedMaintenance != tc.recreated || keeps == tc.recreated {
			t.Fatalf("%s: %+v", tc.name, ch)
		}
		if tc.recreated && (ch.ClientOutageBudgetSeconds != 30 || !strings.Contains(ch.Downtime, "every established client connection is closed")) {
			t.Fatalf("%s: budget or connection loss not stated: %+v", tc.name, ch)
		}
	}
}

// Support bundles: public key documents and certificates under the secret
// directories are not seeded as secrets (a bundle may carry them), private
// keys and tokens are.
func TestSecretSeedsSkipPublicMaterial(t *testing.T) {
	p, err := LoadProfile(writeCustomerProfile(t, nil))
	if err != nil {
		t.Fatal(err)
	}
	plan, err := BuildPlan(p)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Apply(p, plan, io.Discard); err != nil {
		t.Fatal(err)
	}
	l := p.Layout()
	os.WriteFile(filepath.Join(l.SecretsClients, "agent.token"), []byte("sst_dfn_"+strings.Repeat("Q", 43)+"\n"), 0o600)
	seeds, err := p.secretSeeds()
	if err != nil {
		t.Fatal(err)
	}
	names := map[string]bool{}
	for _, s := range seeds {
		names[s.Name] = true
	}
	for _, public := range []string{"platform/frontdoor-receipt-key.json"} {
		for n := range names {
			if strings.HasSuffix(n, public) {
				t.Errorf("public %s seeded as a secret", n)
			}
		}
	}
	found := false
	for n := range names {
		found = found || strings.HasSuffix(n, "agent.token")
	}
	if !found {
		t.Errorf("token not seeded: %v", names)
	}
}

// An interrupted cutover (phase cutting_over) is reverted by remove like a
// completed one, and refused without -restore-application.
func TestRemoveRevertsAnInterruptedCutover(t *testing.T) {
	p, err := LoadProfile(writeCustomerProfile(t, nil))
	if err != nil {
		t.Fatal(err)
	}
	var calls []string
	old := composeProjectRun
	composeProjectRun = func(project, manifest string, _ io.Writer, args ...string) error {
		calls = append(calls, project+" "+filepath.Base(manifest)+" "+strings.Join(args, " "))
		return nil
	}
	t.Cleanup(func() { composeProjectRun = old })
	cp, err := LoadCheckpoints(p)
	if err != nil {
		t.Fatal(err)
	}
	cp.Phase = PhaseCuttingOver
	if err := cp.save(p); err != nil {
		t.Fatal(err)
	}
	if err := RemoveCustomer(p, false, io.Discard); err == nil || !strings.Contains(err.Error(), "-restore-application") {
		t.Fatalf("remove during an interrupted cutover: %v", err)
	}
	if len(calls) != 0 {
		t.Fatalf("refused remove ran %v", calls)
	}
	if err := RemoveCustomer(p, true, io.Discard); err != nil {
		t.Fatal(err)
	}
	if len(calls) < 3 || !strings.Contains(calls[0], "compose.prepared.json up") {
		t.Fatalf("the revert (front door back to staging) must precede removal: %v", calls)
	}
	cp, _ = LoadCheckpoints(p)
	if cp.Phase != PhaseRemoved || cp.CutoverDone {
		t.Fatalf("after remove: phase %s cutover %v", cp.Phase, cp.CutoverDone)
	}
	reverted := false
	for _, s := range cp.Steps {
		reverted = reverted || (s.Operation == "revert" && s.Name == "application-files" && s.State == "done")
	}
	if !reverted {
		t.Fatal("the revert's steps are not in the checkpoint log")
	}
}

// A same-release configuration change (gateway limits, operator keys) is
// applied by prepare: the service whose start-time inputs changed is
// restarted, unless this step just (re)created it; an installation without
// a recorded digest restarts a service older than its inputs.
func TestPrepareRestartsServicesWhoseInputsChanged(t *testing.T) {
	p, err := LoadProfile(writeCustomerProfile(t, nil))
	if err != nil {
		t.Fatal(err)
	}
	plan, err := BuildPlan(p)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Apply(p, plan, io.Discard); err != nil {
		t.Fatal(err)
	}
	var restarts []string
	oldRun, oldStarted := composeProjectRun, serviceStartedAt
	composeProjectRun = func(project, _ string, _ io.Writer, args ...string) error {
		restarts = append(restarts, project+" "+strings.Join(args, " "))
		return nil
	}
	started := time.Now().Add(-time.Hour)
	serviceStartedAt = func(_, _ string) (time.Time, bool) { return started, true }
	t.Cleanup(func() { composeProjectRun, serviceStartedAt = oldRun, oldStarted })
	cp := &Checkpoints{}
	began := time.Now()
	// No digest recorded and the configuration is newer than the
	// container: restart.
	if d, err := p.restartIfChanged(cp, "proj", "f", "gateway", began, io.Discard); err != nil || d == "" || len(restarts) != 1 {
		t.Fatalf("unrecorded, older container: %q %v %v", d, err, restarts)
	}
	// Recorded and unchanged: nothing.
	started = time.Now()
	if d, _ := p.restartIfChanged(cp, "proj", "f", "gateway", began, io.Discard); d != "" || len(restarts) != 1 {
		t.Fatalf("unchanged: %q %v", d, restarts)
	}
	// Changed: restart.
	gw := filepath.Join(p.Layout().Config, "gateway.json")
	data, _ := os.ReadFile(gw)
	os.WriteFile(gw, append(data, ' '), 0o600)
	started = began.Add(-time.Minute)
	if d, _ := p.restartIfChanged(cp, "proj", "f", "gateway", began, io.Discard); d == "" || len(restarts) != 2 || !strings.Contains(restarts[1], "restart gateway") {
		t.Fatalf("changed: %q %v", d, restarts)
	}
	// Changed, but the container started during this step: no restart.
	os.WriteFile(gw, data, 0o600)
	started = time.Now().Add(time.Second)
	if d, _ := p.restartIfChanged(cp, "proj", "f", "gateway", began, io.Discard); d != "" || len(restarts) != 2 {
		t.Fatalf("freshly created: %q %v", d, restarts)
	}
	// An operator key added for the front door is an input.
	files := strings.Join(p.serviceInputFiles("frontdoor"), " ")
	if !strings.Contains(files, "operator-1.pub") || !strings.Contains(files, "frontdoor.json") {
		t.Fatalf("front door inputs %s", files)
	}
}

// Several installations can share a client network: there each front door
// answers only to its own installation's names, never the generic alias
// (found when two qualification installations shared one network and a
// probe reached the other installation's front door).
func TestClientNetworkAliasesAreInstallationSpecific(t *testing.T) {
	p, err := LoadProfile(writeCustomerProfile(t, func(m map[string]any) {
		m["front_door"].(map[string]any)["client_networks"] = []string{"shared-clients"}
	}))
	if err != nil {
		t.Fatal(err)
	}
	data, err := renderCustomerEdge(p, true)
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Services map[string]struct {
			Networks map[string]struct {
				Aliases []string `json:"aliases"`
			} `json:"networks"`
		} `json:"services"`
	}
	if err := json.Unmarshal(data, &doc); err != nil {
		t.Fatal(err)
	}
	aliases := strings.Join(doc.Services["frontdoor"].Networks["clients-1"].Aliases, ",")
	if aliases != "gitea.example.test,gitea-demo-frontdoor" {
		t.Fatalf("client network aliases %q", aliases)
	}
	if got := aliasFrontDoorClientAddr(p); got != "gitea.example.test:8443" {
		t.Fatalf("two-source probe dials %s", got)
	}
}

func TestMetadataHorizonsAreReviewedAndRequireReleaseSupport(t *testing.T) {
	metadata := func(m map[string]any) {
		m["metadata"] = map[string]any{"outcomes": map[string]any{"lookup_seconds": 60, "receipt_retain_seconds": 180}, "tombstones": map[string]any{"lookup_seconds": 120}}
	}
	p, err := LoadProfile(writeCustomerProfile(t, metadata))
	if err != nil {
		t.Fatal(err)
	}
	plan, err := BuildPlan(p)
	if err != nil {
		t.Fatal(err)
	}
	if plan.Metadata == nil || plan.Metadata.Tombstones.LookupSeconds != 120 || p.PlatformConfig()["metadata"] == nil {
		t.Fatal("metadata settings absent from reviewed plan/config")
	}
	before := plan.Digest
	p.Metadata.Tombstones.LookupSeconds = 121
	changed, err := BuildPlan(p)
	if err != nil {
		t.Fatal(err)
	}
	if changed.Digest == before {
		t.Fatal("metadata horizon drift was not bound to the plan")
	}
	testPlatformFeatures = nil
	t.Cleanup(func() { testPlatformFeatures = platform.ConfigFeatures })
	old, err := LoadProfile(writeCustomerProfile(t, metadata))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := BuildPlan(old); err == nil || !strings.Contains(err.Error(), "metadata history") {
		t.Fatalf("unsupported release accepted metadata: %v", err)
	}
	if platformFeatureMetadata != platform.ConfigFeatureMetadata {
		t.Fatal("metadata release feature names differ")
	}
}

func TestCustomerGatewayQualificationPeaksRequiresAdvertisedRelease(t *testing.T) {
	enable := func(profile map[string]any) {
		profile["gateway"].(map[string]any)["qualification_peaks"] = true
	}
	capture, err := LoadProfile(writeCustomerProfile(t, enable))
	if err != nil {
		t.Fatal(err)
	}
	if err := capture.Validate(); err != nil {
		t.Fatal(err)
	}
	diagnostics, ok := capture.GatewayConfig()["diagnostics"].(map[string]any)
	if !ok || diagnostics["qualification_peaks"] != true {
		t.Fatal("customer capture config omitted explicitly opted-in qualification peaks")
	}
	capture.activation = ActivationObserving
	if diagnostics, ok := capture.GatewayConfig()["diagnostics"].(map[string]any); ok && diagnostics["qualification_peaks"] != nil {
		t.Fatal("observing rendered capture-only qualification peaks")
	}
	defaultProfile, err := LoadProfile(writeCustomerProfile(t, nil))
	if err != nil {
		t.Fatal(err)
	}
	if diagnostics, ok := defaultProfile.GatewayConfig()["diagnostics"].(map[string]any); ok && diagnostics["qualification_peaks"] != nil {
		t.Fatal("default customer capture config enabled qualification peaks")
	}

	testPlatformFeatures = nil
	t.Cleanup(func() { testPlatformFeatures = platform.ConfigFeatures })
	old, err := LoadProfile(writeCustomerProfile(t, enable))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := BuildPlan(old); err == nil || !strings.Contains(err.Error(), "does not advertise support for gateway.qualification_peaks") {
		t.Fatalf("profile opted in against an incompatible release: %v", err)
	}
}
