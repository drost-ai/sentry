package localctl

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// loadTracked copies a tracked profile into a temporary directory (so its
// state lands there) and loads it.
func loadTracked(t *testing.T, rel string, mutate func(map[string]any)) *Profile {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("..", "..", rel))
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	if err := json.Unmarshal(data, &m); err != nil {
		t.Fatal(err)
	}
	if mutate != nil {
		mutate(m)
	}
	data, _ = json.Marshal(m)
	path := filepath.Join(t.TempDir(), "profile.json")
	os.WriteFile(path, data, 0o600)
	p, err := LoadProfile(path)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func edgeOf(m map[string]any) map[string]any { return m["edge"].(map[string]any) }

// EC-12: unsupported or incomplete edge profiles fail validation with the
// supported alternative named, before anything is created.
func TestEdgeProfileValidation(t *testing.T) {
	for _, rel := range []string{"deploy/edge/direct-tls/profile.json", "deploy/edge/proxy-v2/profile.json", "deploy/edge/l7-append/profile.json", "deploy/compose/edge-profile.json"} {
		if err := loadTracked(t, rel, nil).Validate(); err != nil {
			t.Errorf("%s: %v", rel, err)
		}
	}
	for name, tc := range map[string]struct {
		rel    string
		mutate func(map[string]any)
		want   string
	}{
		"http3":         {"deploy/edge/direct-tls/profile.json", func(m map[string]any) { edgeOf(m)["protocols"].(map[string]any)["http3"] = true }, "HTTP/3 is unavailable"},
		"h2c":           {"deploy/edge/direct-tls/profile.json", func(m map[string]any) { edgeOf(m)["protocols"].(map[string]any)["h2c"] = true }, "use http2 over TLS"},
		"alt-svc":       {"deploy/edge/direct-tls/profile.json", func(m map[string]any) { edgeOf(m)["protocols"].(map[string]any)["upstream_alt_svc"] = "" }, "strip"},
		"http2 no tls":  {"deploy/edge/proxy-v2/profile.json", func(m map[string]any) { edgeOf(m)["protocols"].(map[string]any)["http2"] = true }, "over TLS only"},
		"direct no tls": {"deploy/edge/direct-tls/profile.json", func(m map[string]any) { delete(edgeOf(m), "tls") }, "needs edge.tls"},
		"missing files": {"deploy/edge/direct-tls/profile.json", func(m map[string]any) {
			edgeOf(m)["tls"] = map[string]any{"source": "files", "cert_file": "nope.crt", "key_file": "nope.key"}
		}, "use source local_ca"},
		"no senders":    {"deploy/edge/proxy-v2/profile.json", func(m map[string]any) { delete(edgeOf(m)["trust"].(map[string]any), "trusted_senders") }, "trusted_senders"},
		"ipv6 sender":   {"deploy/edge/l7-append/profile.json", func(m map[string]any) { edgeOf(m)["trust"].(map[string]any)["trusted_senders"] = []string{"::1/128"} }, "IPv6"},
		"ipv6 listen":   {"deploy/edge/direct-tls/profile.json", func(m map[string]any) { m["gateway"].(map[string]any)["listen"] = "[::1]:19443" }, "IPv6"},
		"proxy compose": {"deploy/edge/proxy-v2/profile.json", func(m map[string]any) { m["mode"] = "compose" }, "native mode"},
		"direct senders": {"deploy/edge/direct-tls/profile.json", func(m map[string]any) {
			edgeOf(m)["trust"].(map[string]any)["trusted_senders"] = []string{"127.0.0.1/32"}
		}, "trusts no sender"},
		"two-source native": {"deploy/edge/direct-tls/profile.json", func(m map[string]any) {
			edgeOf(m)["two_source"] = map[string]any{"subnet": "10.213.77.0/24", "client_a": "10.213.77.11", "client_b": "10.213.77.12"}
		}, "needs compose mode"},
		"two-source outside": {"deploy/compose/edge-profile.json", func(m map[string]any) { edgeOf(m)["two_source"].(map[string]any)["client_b"] = "10.9.9.9" }, "inside 10.213.77.0/24"},
		"edge in v1":         {"deploy/native/profile.json", func(m map[string]any) { m["edge"] = map[string]any{"profile": "direct-tls"} }, "needs format"},
		"unknown kind":       {"deploy/edge/direct-tls/profile.json", func(m map[string]any) { edgeOf(m)["profile"] = "ingress" }, "use direct-tls, proxy-v2 or l7-append"},
	} {
		err := loadTracked(t, tc.rel, tc.mutate).Validate()
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: got %v, want an error mentioning %q", name, err, tc.want)
		}
	}
}

// EC-12: a v2 plan carries the edge posture, the generated configuration
// is gateway-config v2 and target-config v2 for the declared profile, and a
// v1 profile renders exactly as in E01.
func TestEdgePlanAndGeneratedConfig(t *testing.T) {
	p := loadTracked(t, "deploy/edge/l7-append/profile.json", func(m map[string]any) { m["bin_dir"] = t.TempDir() })
	for _, b := range Binaries {
		os.WriteFile(filepath.Join(p.Bins(), b), []byte(b), 0o700)
	}
	plan, err := BuildPlan(p)
	if err != nil {
		t.Fatal(err)
	}
	if plan.Edge == nil || plan.Edge.Profile != EdgeL7Append || plan.Edge.Protocols["http3"] == "" || plan.Edge.Trust["rule_id"] != "edge-l7-append" {
		t.Fatalf("edge plan %+v", plan.Edge)
	}
	if len(plan.Processes) != 4 || plan.Processes[3].Name != "proxy" || plan.Processes[3].Args[0] != "l7-proxy" {
		t.Fatalf("processes %+v", plan.Processes)
	}
	gw := p.GatewayConfig()
	if gw["format"] != "drost.sentry.gateway-config.v2" || gw["upstream_alt_svc"] != "strip" {
		t.Fatalf("gateway config %+v", gw)
	}
	l := gw["listeners"].([]any)[0].(map[string]any)
	if l["kind"] != "l7_trusted" || l["origin_auth_token_file"] != "../secrets/gateway/origin-auth.token" {
		t.Fatalf("listener %+v", l)
	}
	cfg := p.TargetConfig("http://x:1")
	if cfg.Format != "drost.sentry.target-config.v2" || cfg.ClientIdentity == nil || cfg.ClientIdentity.Profile != "l7_append" || cfg.BodyInspection == nil {
		t.Fatalf("target config %+v", cfg)
	}
	if p.Addresses().ProbeURL != "http://"+p.Edge.Proxy.Listen {
		t.Fatalf("probes do not go through the proxy: %s", p.Addresses().ProbeURL)
	}

	v1 := loadTracked(t, "deploy/native/profile.json", nil)
	if v1.edge() != nil || v1.GatewayConfig()["format"] != "drost.sentry.gateway-config.v1" || v1.TargetConfig("").Format != "drost.sentry.target-config.v1" || v1.composeProject() != ComposeProject {
		t.Fatal("a v1 profile is rendered differently than in E01")
	}
}

// EC-12: a v2 Compose profile has its own project and image, two client
// containers at the declared addresses (started only on demand) and no
// published origin, so it cannot replace or touch an E01 installation.
func TestEdgeComposeManifest(t *testing.T) {
	p := loadTracked(t, "deploy/compose/edge-profile.json", nil)
	var m struct {
		Name     string                    `json:"name"`
		Services map[string]map[string]any `json:"services"`
		Networks map[string]any            `json:"networks"`
	}
	if err := json.Unmarshal(renderComposeManifest(p), &m); err != nil {
		t.Fatal(err)
	}
	if m.Name != "drost-sentry-edge-compose" || m.Name == ComposeProject {
		t.Fatalf("project %s", m.Name)
	}
	for name, svc := range m.Services {
		if svc["image"] != "drost-sentry-edge-compose:local" {
			t.Errorf("%s image %v", name, svc["image"])
		}
	}
	for name, addr := range map[string]string{"client-a": "10.213.77.11", "client-b": "10.213.77.12"} {
		svc := m.Services[name]
		nets, _ := json.Marshal(svc["networks"])
		if !strings.Contains(string(nets), addr) || svc["profiles"] == nil || svc["ports"] != nil {
			t.Errorf("%s %+v", name, svc)
		}
	}
	if ports := m.Services["fixture"]["ports"]; len(ports.([]any)) != 1 || !strings.Contains(ports.([]any)[0].(string), "18082") {
		t.Fatalf("fixture publishes %v (only introspection may be published)", ports)
	}
	nets, _ := json.Marshal(m.Networks)
	if !strings.Contains(string(nets), "10.213.77.0/24") {
		t.Fatalf("networks %s", nets)
	}
}
