package preview

import (
	"encoding/json"
	"flag"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/drost-ai/sentry/internal/contract"
)

var update = flag.Bool("update", false, "rewrite the generated section of docs/preview-contract.md")

func repoFile(t *testing.T, rel string) string {
	t.Helper()
	return filepath.Join("..", "..", filepath.FromSlash(rel))
}

func TestEmbeddedContractIsValid(t *testing.T) {
	c, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	if c.Profile.ID != "compose-preview" {
		t.Fatalf("profile %q", c.Profile.ID)
	}
}

// E04-A01: the document states exactly the frozen data.
func TestDocumentRendersContract(t *testing.T) {
	c, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	path := repoFile(t, "docs/preview-contract.md")
	doc, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	text := string(doc)
	i := strings.Index(text, GeneratedBegin)
	j := strings.Index(text, GeneratedEnd)
	if i < 0 || j < i {
		t.Fatalf("%s lacks the generated markers", path)
	}
	want := GeneratedBegin + "\n\n" + c.RenderMarkdown() + "\n" + GeneratedEnd
	got := text[i : j+len(GeneratedEnd)]
	if got == want {
		return
	}
	if *update {
		if err := os.WriteFile(path, []byte(text[:i]+want+text[j+len(GeneratedEnd):]), 0o644); err != nil {
			t.Fatal(err)
		}
		return
	}
	t.Fatalf("docs/preview-contract.md generated section is stale; run go test ./internal/preview -run TestDocumentRendersContract -update")
}

// E04-A01: every capability that names a platform capability agrees with
// what the platform build reports at GET /v1/capabilities.
func TestCapabilitiesAgreeWithPlatform(t *testing.T) {
	c, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	for _, cp := range c.Capabilities {
		if cp.PlatformCapability == "" {
			continue
		}
		got := ""
		for _, pc := range contract.LocalFoundationCapabilities {
			if pc.ID == cp.PlatformCapability {
				got = pc.Status
			}
		}
		if got == "" {
			t.Errorf("%s names unknown platform capability %s", cp.ID, cp.PlatformCapability)
			continue
		}
		switch cp.Scope {
		case ScopePreview, ScopeEvaluation:
			if got != contract.StatusImplemented && !cp.Pending {
				t.Errorf("%s is %s but platform %s is %s", cp.ID, cp.Scope, cp.PlatformCapability, got)
			}
		case ScopeUnqualified:
			if got == contract.StatusImplemented {
				t.Errorf("%s is unqualified but platform %s is implemented", cp.ID, cp.PlatformCapability)
			}
		case ScopeUnavailable:
			if got != contract.StatusUnavailable {
				t.Errorf("%s is unavailable but platform %s is %s", cp.ID, cp.PlatformCapability, got)
			}
		}
	}
}

// E04-A02: the example customer projects run the pinned, unmodified images.
func TestExampleProjectsUsePinnedImages(t *testing.T) {
	c, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	for _, a := range c.Applications {
		data, err := os.ReadFile(repoFile(t, a.Example))
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(string(data), "image: "+a.ImageRef()+"\n") {
			t.Errorf("%s does not use %s", a.Example, a.ImageRef())
		}
		for _, forbidden := range []string{"build:", "sentry-fixture", "env_file:", "extends:", "include:"} {
			if strings.Contains(string(data), forbidden) {
				t.Errorf("%s contains %q", a.Example, forbidden)
			}
		}
	}
}

// E04-A01..A03: claims the contract must refuse to make.
func TestValidateRefusesWeakenedClaims(t *testing.T) {
	cases := []struct {
		name   string
		mutate func(m map[string]any)
		want   string
	}{
		{"fixture as application", func(m map[string]any) {
			app(m, 0)["image"] = "drost-sentry-dev:local"
		}, "must not be a Drost or Sentry component"},
		{"same project twice", func(m map[string]any) {
			app(m, 1)["project"] = app(m, 0)["project"]
		}, "must be unrelated"},
		{"modified application", func(m map[string]any) {
			app(m, 0)["modified"] = true
		}, "unmodified upstream image"},
		{"unpinned application", func(m map[string]any) {
			app(m, 1)["index_digest"] = "latest"
		}, "index digest"},
		{"missing arm64 digest", func(m map[string]any) {
			delete(app(m, 1)["platform_digests"].(map[string]any), "linux/arm64")
		}, "no linux/arm64 digest"},
		{"copyleft-only application", func(m map[string]any) {
			app(m, 0)["license"] = "AGPL-3.0-only"
		}, "not reviewed as permissive"},
		{"no session application", func(m map[string]any) {
			app(m, 0)["behaviors"] = []any{"api", "upload", "download"}
		}, "sessions and authentication"},
		{"no streaming", func(m map[string]any) {
			app(m, 1)["behaviors"] = []any{"token_auth", "api"}
		}, `required behavior "streaming"`},
		{"relaxed time budget", func(m map[string]any) {
			m["budgets"].(map[string]any)["ready_to_verified_action_max_seconds"] = 2400.0
		}, "budgets differ"},
		{"relaxed human budget", func(m map[string]any) {
			m["budgets"].(map[string]any)["active_human_max_seconds"] = 900.0
		}, "budgets differ"},
		{"fewer independent installs", func(m map[string]any) {
			m["budgets"].(map[string]any)["independent_fresh_installs_required"] = 1.0
		}, "budgets differ"},
		{"S3 promoted", func(m map[string]any) {
			capability(m, "evidence.archive_s3")["scope"] = "preview"
		}, "evidence.archive_s3 must stay unqualified"},
		{"AI claimed", func(m map[string]any) {
			capability(m, "agents.ai_reasoning")["scope"] = "preview"
		}, "agents.ai_reasoning must be unavailable"},
		{"arm64 primary", func(m map[string]any) {
			m["platforms"].([]any)[1].(map[string]any)["role"] = "primary"
		}, "linux/amd64 primary"},
		{"docker desktop support", func(m map[string]any) {
			pl := m["platforms"].([]any)[0].(map[string]any)
			pl["eligible_host_classes"] = append(pl["eligible_host_classes"].([]any), "docker_desktop_vm")
		}, "cannot back a support claim"},
		{"emulation claims support", func(m map[string]any) {
			for _, h := range m["host_classes"].([]any) {
				if h.(map[string]any)["id"] == "emulated" {
					h.(map[string]any)["support_claim"] = true
				}
			}
		}, "claims support without runtime evidence"},
		{"automatic restoration", func(m map[string]any) {
			for _, tp := range m["topologies"].([]any) {
				if tp.(map[string]any)["id"] == "operator-restoration" {
					tp.(map[string]any)["perimeter"] = "activated when capture fails"
				}
			}
		}, "never automatic"},
		{"implicit capture policy", func(m map[string]any) {
			m["capture_policy"].(map[string]any)["required_choice"] = false
		}, "explicit choice"},
		{"AWS gate dropped", func(m map[string]any) {
			gates := m["separate_gates"].([]any)
			m["separate_gates"] = gates[1:]
		}, `"e03-sc17-aws" must be listed open`},
		{"unknown field", func(m map[string]any) {
			m["supported_clouds"] = []any{"aws"}
		}, "unknown field"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var m map[string]any
			if err := json.Unmarshal(Raw(), &m); err != nil {
				t.Fatal(err)
			}
			tc.mutate(m)
			data, err := json.Marshal(m)
			if err != nil {
				t.Fatal(err)
			}
			_, err = Parse(data)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("Parse error = %v, want %q", err, tc.want)
			}
		})
	}
}

func app(m map[string]any, i int) map[string]any {
	return m["applications"].([]any)[i].(map[string]any)
}

func capability(m map[string]any, id string) map[string]any {
	for _, c := range m["capabilities"].([]any) {
		if c.(map[string]any)["id"] == id {
			return c.(map[string]any)
		}
	}
	panic("no capability " + id)
}

// The capture-failure choices are exactly the gateway's policies.
func TestCapturePolicyValuesAreTheGatewayPolicies(t *testing.T) {
	c, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	want := []string{contract.CaptureAvailabilityPreferred, contract.CaptureEvidenceRequired}
	if strings.Join(c.CapturePolicy.Values, ",") != strings.Join(want, ",") {
		t.Fatalf("capture policy values %v, want %v", c.CapturePolicy.Values, want)
	}
}

func TestVersionRanges(t *testing.T) {
	c, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	amd, ok := c.Platform("amd64")
	if !ok {
		t.Fatal("no amd64 platform")
	}
	for v, want := range map[string]bool{
		"27.3.1": true, "27.5.0": true, "29.1.3": true, "28.0.0-rc.1": true,
		"27.3.0": false, "20.10.14": false, "30.0.0": false, "v27.4.0": true,
	} {
		if got := amd.DockerEngine.InRange(v); got != want {
			t.Errorf("engine %s in range = %v, want %v", v, got, want)
		}
	}
	for v, want := range map[string]bool{"2.24.2": true, "v2.29.7": true, "2.5.0": false, "2.24.1": false, "3.0.0": false} {
		if got := amd.Compose.InRange(v); got != want {
			t.Errorf("compose %s in range = %v, want %v", v, got, want)
		}
	}
	if CompareVersions("1.10", "1.9") != 1 || CompareVersions("2", "2.0.0") != 0 {
		t.Fatal("CompareVersions is not numeric")
	}
}
