package localctl

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// The Compose manifest is generated, not read (PF-12 R3-03). drostctl
// renders it from the profile into typed structures that have a field for
// every supported setting and nothing else, so a manifest that names other
// inputs (env_file, extends, include, secrets, extra build contexts, …)
// cannot be expressed, however it would be spelled in YAML. apply writes it
// to the state directory, the reviewed plan carries it verbatim and binds
// its digest, and start refuses to run a manifest that differs from the one
// it regenerates. Values are written literally (no interpolation, and any
// `$` is escaped), so nothing in the environment can change them.

type composeManifest struct {
	Name     string                    `json:"name"`
	Services map[string]composeService `json:"services"`
	Networks map[string]struct{}       `json:"networks"`
}

type composeService struct {
	Image       string       `json:"image"`
	Build       composeBuild `json:"build"`
	User        string       `json:"user"`
	ReadOnly    bool         `json:"read_only"`
	CapDrop     []string     `json:"cap_drop"`
	SecurityOpt []string     `json:"security_opt"`
	Networks    []string     `json:"networks"`
	Command     []string     `json:"command"`
	Volumes     []string     `json:"volumes,omitempty"`
	Ports       []string     `json:"ports,omitempty"`
	DependsOn   []string     `json:"depends_on,omitempty"`
}

type composeBuild struct {
	Context    string `json:"context"`
	Dockerfile string `json:"dockerfile"`
}

const (
	composeImage        = "drost-sentry-dev:local"
	composeNetwork      = "sentry"
	composeManifestFile = "compose.json"
)

// profileDir is the profile's directory as an absolute path.
func profileDir(p *Profile) string {
	if dir, err := filepath.Abs(p.Dir()); err == nil {
		return dir
	}
	return p.Dir()
}

// composeContext is the build context: the repository root, two levels
// above the Compose profile (deploy/compose), whose .dockerignore allowlists
// the sources the Dockerfile copies.
func composeContext(p *Profile) string {
	return filepath.Clean(filepath.Join(profileDir(p), "..", ".."))
}

// composeDockerfile is the Dockerfile next to the Compose profile.
func composeDockerfile(p *Profile) string { return filepath.Join(profileDir(p), "Dockerfile") }

// relDockerfile is the Dockerfile's path inside the build context.
func relDockerfile(p *Profile) string {
	rel, err := filepath.Rel(composeContext(p), composeDockerfile(p))
	if err != nil {
		return "Dockerfile"
	}
	return filepath.ToSlash(rel)
}

// literal escapes Compose interpolation, so a value is used exactly.
func literal(s string) string { return strings.ReplaceAll(s, "$", "$$") }

// renderComposeManifest generates the only Compose manifest drostctl runs:
// three services from one scratch image, each read-only, without
// capabilities or privilege escalation, running as the invoking user,
// mounting only its own configuration, secrets and state, and publishing
// ports on host loopback only, on a private project network.
func renderComposeManifest(p *Profile) []byte {
	l := p.Layout()
	base := composeService{
		Image:       composeImage,
		Build:       composeBuild{Context: literal(composeContext(p)), Dockerfile: literal(relDockerfile(p))},
		User:        fmt.Sprintf("%d:%d", os.Getuid(), os.Getgid()),
		ReadOnly:    true,
		CapDrop:     []string{"ALL"},
		SecurityOpt: []string{"no-new-privileges:true"},
		Networks:    []string{composeNetwork},
	}
	mount := func(host, container, mode string) string {
		v := literal(host) + ":" + container
		if mode != "" {
			v += ":" + mode
		}
		return v
	}
	platform, fixture, gateway := base, base, base
	platform.Command = []string{"/sentry/sentry-platform", "serve", "-config", "/state/config/platform.json"}
	platform.Volumes = []string{
		mount(filepath.Join(l.Config, "platform.json"), "/state/config/platform.json", "ro"),
		mount(l.SecretsPlatform, "/state/secrets/platform", "ro"),
		mount(l.PlatformState, "/state/platform-state", ""),
	}
	platform.Ports = []string{"127.0.0.1:" + port(p.Platform.Listen) + ":18080"}
	fixture.Command = []string{"/sentry/sentry-fixture", "serve", "-listen", "0.0.0.0:18081", "-introspection-listen", "0.0.0.0:18082"}
	fixture.Ports = []string{"127.0.0.1:" + port(p.Fixture.IntrospectionListen) + ":18082"}
	gateway.Command = []string{"/sentry/sentry-gateway", "serve", "-config", "/state/config/gateway.json"}
	gateway.Volumes = []string{
		mount(filepath.Join(l.Config, "gateway.json"), "/state/config/gateway.json", "ro"),
		mount(l.SecretsGateway, "/state/secrets/gateway", "ro"),
		mount(l.GatewayState, "/state/gateway-state", ""),
	}
	gateway.Ports = []string{"127.0.0.1:" + port(p.Gateway.Listen) + ":18443"}
	gateway.DependsOn = []string{"platform", "fixture"}
	return renderJSON(composeManifest{
		Name:     ComposeProject,
		Services: map[string]composeService{"platform": platform, "fixture": fixture, "gateway": gateway},
		Networks: map[string]struct{}{composeNetwork: {}},
	})
}

// composeFile is where apply writes the generated manifest.
func composeFile(p *Profile) string {
	return filepath.Join(p.Layout().Root, composeManifestFile)
}
