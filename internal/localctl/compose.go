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
	Networks map[string]any            `json:"networks"`
	// Volumes are the project's named volumes (E03: a compose-managed
	// catalog's data and socket).
	Volumes map[string]any `json:"volumes,omitempty"`
}

// composeNetworkV2 is a v2 profile's project network: a fixed subnet, so
// the two-source clients have declared addresses.
type composeNetworkV2 struct {
	IPAM composeIPAM `json:"ipam"`
}

type composeIPAM struct {
	Config []map[string]string `json:"config"`
}

type composeService struct {
	Image string `json:"image"`
	// PullPolicy never: a customer installation runs third-party images
	// only after drostctl acquired and verified them (E04 CP-03).
	PullPolicy  string            `json:"pull_policy,omitempty"`
	Build       *composeBuild     `json:"build,omitempty"`
	User        string            `json:"user,omitempty"`
	ReadOnly    bool              `json:"read_only"`
	CapDrop     []string          `json:"cap_drop,omitempty"`
	SecurityOpt []string          `json:"security_opt"`
	Networks    any               `json:"networks,omitempty"`
	NetworkMode string            `json:"network_mode,omitempty"`
	Profiles    []string          `json:"profiles,omitempty"`
	Environment map[string]string `json:"environment,omitempty"`
	Command     []string          `json:"command,omitempty"`
	Volumes     []string          `json:"volumes,omitempty"`
	Ports       []string          `json:"ports,omitempty"`
	DependsOn   []string          `json:"depends_on,omitempty"`
	// Customer installations (E04) label every owned resource, restart
	// with the engine and declare a health check run by the binary itself.
	Labels      map[string]string   `json:"labels,omitempty"`
	Restart     string              `json:"restart,omitempty"`
	Healthcheck *composeHealthcheck `json:"healthcheck,omitempty"`
	// CgroupParent is the operator's systemd slice a customer installation
	// runs in (CustomerResources).
	CgroupParent    string `json:"cgroup_parent,omitempty"`
	StopGracePeriod string `json:"stop_grace_period,omitempty"`
	StopSignal      string `json:"stop_signal,omitempty"`
}

type composeHealthcheck struct {
	Test     []string `json:"test"`
	Interval string   `json:"interval"`
	Timeout  string   `json:"timeout"`
	Retries  int      `json:"retries"`
}

// composeNetworkDef is a named network: owned (with a fixed subnet) or an
// existing external one the installation joins without owning it.
type composeNetworkDef struct {
	Name     string            `json:"name"`
	External bool              `json:"external,omitempty"`
	IPAM     *composeIPAM      `json:"ipam,omitempty"`
	Labels   map[string]string `json:"labels,omitempty"`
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
		Image:       p.composeImage(),
		Build:       &composeBuild{Context: literal(composeContext(p)), Dockerfile: literal(relDockerfile(p))},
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
	if a := p.Archive; a != nil && a.Adapter == "local" {
		platform.Volumes = append(platform.Volumes, mount(filepath.Join(l.Root, "platform-archive"), "/state/platform-archive", ""))
	}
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
	services := map[string]composeService{"platform": platform, "fixture": fixture, "gateway": gateway}
	networks := map[string]any{composeNetwork: struct{}{}}
	var volumes map[string]any
	if p.composePostgres() {
		var pgServices map[string]composeService
		pgServices, volumes = p.composePostgresServices(base, mount)
		for name, svc := range pgServices {
			services[name] = svc
		}
		platform.Volumes = append(platform.Volumes, composePGSocket+":/run/postgresql")
		platform.DependsOn = []string{"postgres"}
		services["platform"] = platform
	}
	if e := p.edge(); e != nil {
		if e.TLS != nil && e.TLS.Source == TLSFiles {
			cert, key, _ := p.certPaths()
			gateway.Volumes = append(gateway.Volumes, mount(cert, "/state/edge-tls/server.crt", "ro"), mount(key, "/state/edge-tls/server.key", "ro"))
			services["gateway"] = gateway
		}
		if ts := e.TwoSource; ts != nil {
			networks[composeNetwork] = composeNetworkV2{IPAM: composeIPAM{Config: []map[string]string{{"subnet": ts.Subnet}}}}
			for name, addr := range map[string]string{"client-a": ts.ClientA, "client-b": ts.ClientB} {
				c := base
				c.Networks = map[string]map[string]string{composeNetwork: {"ipv4_address": addr}}
				c.Profiles = []string{"clients"}
				c.Volumes = []string{mount(l.edgeCA(), "/state/ca.pem", "ro")}
				c.DependsOn = []string{"gateway"}
				services[name] = c
			}
		}
	}
	for name, svc := range services {
		svc.Labels = map[string]string{"ai.drost.sentry.installation": p.Installation, "ai.drost.sentry.component": name}
		services[name] = svc
	}
	return renderJSON(composeManifest{
		Name:     p.composeProject(),
		Services: services,
		Networks: networks,
		Volumes:  volumes,
	})
}

// composeImage is the image tag: E01's for v1 profiles, and one per
// installation for v2 profiles, so an E02 build never replaces it.
func (p *Profile) composeImage() string {
	if p.edge() != nil || p.custody() {
		return "drost-sentry-" + p.Installation + ":local"
	}
	return composeImage
}

// composeFile is where apply writes the generated manifest.
func composeFile(p *Profile) string {
	if p.captureCompose != "" {
		return p.captureCompose
	}
	return filepath.Join(p.Layout().Root, composeManifestFile)
}
