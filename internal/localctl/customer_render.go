package localctl

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"sort"
	"strings"

	"github.com/drost-ai/sentry/internal/contract"
	"github.com/drost-ai/sentry/internal/emergency"
	"github.com/drost-ai/sentry/internal/release"
	"github.com/drost-ai/sentry/internal/restorepath"
	"github.com/drost-ai/sentry/internal/tlsfiles"
)

// customerRelease is the verified release a customer profile runs and the
// images for the engine's architecture.
type customerRelease struct {
	Verified *release.Verified
	Arch     string
	Runtime  release.Artifact
	Edge     release.Artifact
}

// Optional platform configuration fields drostctl renders only for a
// release whose platform reads them (platform.ConfigFeature*).
const (
	platformFeatureCatalogBootstrap = "catalog_bootstrap_identity_v1"
	platformFeatureFrontDoors       = "frontdoors"
	platformFeatureMetadata         = "metadata_lifecycle"
	platformFeatureGroupRetention   = "group_retention_v1"
	platformFeatureProbeClient      = "probe_client_certificate"
	platformFeatureIncidentProtect  = "incident_protection_horizon"
)

// releaseReads reports whether the installation's release lists an
// optional platform configuration field.
func (p *Profile) releaseReads(feature string) bool {
	r, err := p.release()
	return err == nil && slices.Contains(r.Verified.Manifest.Compatibility.PlatformConfigFeatures, feature)
}

// platformInputsDigest digests the platform's configuration and the front
// door receipt key copy ("" parts for missing files).
func (p *Profile) platformInputsDigest() string {
	l := p.Layout()
	h := sha256.New()
	for _, f := range []string{filepath.Join(l.Config, "platform.json"), l.platformFrontDoorKey(), l.probeClientCert(), l.probeClientKey()} {
		d, _ := fileDigest(f)
		h.Write([]byte(d + "\n"))
	}
	return hex.EncodeToString(h.Sum(nil))
}

// EngineArch, when set, replaces the Docker engine query (tests).
var EngineArch func() (string, error)

func engineArch() (string, error) {
	if EngineArch != nil {
		return EngineArch()
	}
	out, err := exec.Command("docker", "version", "--format", "{{.Server.Arch}}").Output()
	if err != nil {
		return "", fmt.Errorf("cannot read the Docker engine architecture: %w", err)
	}
	return strings.TrimSpace(string(out)), nil
}

// release verifies the profile's release manifest against its trust policy
// (signature, class, source rules) and selects the images for the engine's
// architecture. File digests are checked when images are loaded.
func (p *Profile) release() (*customerRelease, error) {
	if p.rel != nil || p.relErr != nil {
		return p.rel, p.relErr
	}
	p.rel, p.relErr = p.loadRelease()
	return p.rel, p.relErr
}

func (p *Profile) loadRelease() (*customerRelease, error) {
	cp := p.Customer
	dir := p.Resolve(cp.Release.Dir)
	policyData, err := os.ReadFile(p.Resolve(cp.Release.TrustPolicy))
	if err != nil {
		return nil, fmt.Errorf("release trust policy: %w", err)
	}
	policy, err := release.DecodeTrustPolicy(policyData)
	if err != nil {
		return nil, err
	}
	mb, err := os.ReadFile(filepath.Join(dir, release.ManifestFile))
	if err != nil {
		return nil, fmt.Errorf("release manifest: %w", err)
	}
	sig, err := os.ReadFile(filepath.Join(dir, release.SignatureFile))
	if err != nil {
		return nil, fmt.Errorf("release signature: %w", err)
	}
	v, err := release.VerifyManifest(mb, sig, policy)
	if err != nil {
		return nil, err
	}
	if cp.Gateway.TLSChannelBinding && !slices.Contains(v.Manifest.Compatibility.PlatformConfigFeatures, contract.PlatformFeatureTLSChannelBinding) {
		return nil, fmt.Errorf("release %s does not advertise support for gateway.tls_channel_binding", v.Manifest.Version)
	}
	if cp.Gateway.QualificationPeaks && !slices.Contains(v.Manifest.Compatibility.PlatformConfigFeatures, contract.PlatformFeatureGatewayQualificationPeaks) {
		return nil, fmt.Errorf("release %s does not advertise support for gateway.qualification_peaks", v.Manifest.Version)
	}
	if pg := p.postgres(); pg != nil && pg.BackupSourceScan != "" && !slices.Contains(v.Manifest.Compatibility.PlatformConfigFeatures, contract.PlatformFeatureMaterializedBackup) {
		return nil, fmt.Errorf("release %s does not advertise support for catalog.postgresql.backup_source_scan", v.Manifest.Version)
	}
	arch, err := engineArch()
	if err != nil {
		return nil, err
	}
	r := &customerRelease{Verified: v, Arch: arch}
	var ok1, ok2 bool
	r.Runtime, ok1 = v.Manifest.Find("runtime", arch)
	r.Edge, ok2 = v.Manifest.Find("edge", arch)
	if !ok1 || !ok2 {
		return nil, fmt.Errorf("release %s has no runtime and edge images for linux/%s (the Docker engine's architecture)", v.Manifest.Version, arch)
	}
	return r, nil
}

// customerAddresses are the in-network addresses of the customer topology.
func (p *Profile) customerAddresses() Addresses {
	cp := p.Customer
	return Addresses{
		PlatformListen: "0.0.0.0:" + customerPlatformPort, GatewayListen: "0.0.0.0:" + customerGatewayPort,
		PlatformURL: "http://" + aliasPlatform + ":" + customerPlatformPort,
		UpstreamURL: fmt.Sprintf("http://%s:%d", cp.Application.Service, cp.Application.Port),
		// Verification probes arrive the way clients do: through the front
		// door, under the application's name (an alias of the front door on
		// the edge network), verified against the issuing CA.
		ProbeURL:        "https://" + cp.Application.Hostname + ":" + customerFrontDoorPort,
		HostPlatformURL: "http://" + p.Platform.Listen,
		HostGatewayURL:  "https://" + cp.FrontDoor.StagingListen,
	}
}

// customerTLSPaths are the certificate, key, issuing CA and client CA
// files as the host sees them.
func (p *Profile) customerTLSPaths() (cert, key, ca, clientCA string) {
	t, l := p.Customer.TLS, p.Layout()
	if t.Source == TLSFiles {
		cert, key, ca = p.Resolve(t.CertFile), p.Resolve(t.KeyFile), p.Resolve(t.CAFile)
		if t.ClientCAFile != "" {
			clientCA = p.Resolve(t.ClientCAFile)
		}
		return
	}
	cert, key, ca = filepath.Join(l.edgeTLSDir(), "server.crt"), filepath.Join(l.edgeTLSDir(), "server.key"), l.edgeCA()
	if t.ClientAuth == "request" || t.ClientAuth == "require" {
		clientCA = l.edgeCA()
	}
	return
}

// customerGatewayTLS fixes the container paths of the gateway's TLS files.
func (p *Profile) customerGatewayTLS(cfg map[string]any) {
	l := cfg["listeners"].([]any)[0].(map[string]any)
	t := l["tls"].(map[string]any)
	t["cert_file"], t["key_file"] = "/state/edge-tls/server.crt", "/state/edge-tls/server.key"
	if _, ok := t["client_ca_file"]; ok {
		t["client_ca_file"] = "/state/edge-tls/client-ca.pem"
	}
}

func customerLabels(p *Profile, component string) map[string]string {
	labels := map[string]string{"ai.drost.sentry.installation": p.Installation, "ai.drost.sentry.component": component}
	if r, err := p.release(); err == nil {
		labels["ai.drost.sentry.release"] = r.Verified.Manifest.Version
	}
	return labels
}

func hardened(p *Profile, image, component string) composeService {
	return composeService{
		Image:       image,
		User:        fmt.Sprintf("%d:%d", os.Getuid(), os.Getgid()),
		ReadOnly:    true,
		CapDrop:     []string{"ALL"},
		SecurityOpt: []string{"no-new-privileges:true"},
		Labels:      customerLabels(p, component),
		Restart:     "unless-stopped",
		// Every Sentry container shares the operator's slice, if named.
		CgroupParent: p.Customer.cgroupParent(),
	}
}

func mountSpec(host, container, mode string) string {
	v := literal(host) + ":" + container
	if mode != "" {
		v += ":" + mode
	}
	return v
}

// renderCustomerRuntime generates the runtime project: the platform and
// the gateway from the verified runtime image (and the installation's own
// PostgreSQL when the profile asks for it). Nothing is built.
func renderCustomerRuntime(p *Profile) ([]byte, error) {
	r, err := p.release()
	if err != nil {
		return nil, err
	}
	l, cp := p.Layout(), p.Customer
	platform := hardened(p, r.Runtime.Image.Reference, "platform")
	platform.Command = []string{"/sentry/sentry-platform", "serve", "-config", "/state/config/platform.json"}
	platform.Volumes = []string{
		mountSpec(filepath.Join(l.Config, "platform.json"), "/state/config/platform.json", "ro"),
		mountSpec(l.SecretsPlatform, "/state/secrets/platform", "ro"),
		mountSpec(l.PlatformState, "/state/platform-state", ""),
	}
	if a := p.Archive; a != nil && a.Adapter == "local" {
		platform.Volumes = append(platform.Volumes, mountSpec(filepath.Join(l.Root, "platform-archive"), "/state/platform-archive", ""))
	}
	platform.Ports = []string{p.Platform.Listen + ":" + customerPlatformPort}
	platform.Networks = map[string]map[string]any{"runtime": {"aliases": []string{aliasPlatform}}, "edge": {"aliases": []string{aliasPlatform}}}

	gateway := hardened(p, r.Runtime.Image.Reference, "gateway")
	gateway.Command = []string{"/sentry/sentry-gateway", "serve", "-config", "/state/config/gateway.json"}
	// The live certificate directory, not single files: a single-file bind
	// mount keeps the replaced file's inode, so a rotation would never be
	// seen; files renamed into a mounted directory are.
	gateway.Volumes = []string{
		mountSpec(filepath.Join(l.Config, "gateway.json"), "/state/config/gateway.json", "ro"),
		mountSpec(l.SecretsGateway, "/state/secrets/gateway", "ro"),
		mountSpec(l.GatewayState, "/state/gateway-state", ""),
		mountSpec(l.tlsLive(), "/state/edge-tls", "ro"),
	}
	gateway.Networks = map[string]map[string]any{"runtime": {"aliases": []string{aliasGateway}}, "edge": {"aliases": []string{aliasGateway}}, "app": {}}
	gateway.DependsOn = []string{"platform"}

	networks := map[string]any{
		// Created by prepare (step edge-network) and external, like the
		// edge network, so no Compose version recreates it.
		"runtime": composeNetworkDef{Name: p.runtimeNetworkName(), External: true},
		"edge":    composeNetworkDef{Name: p.edgeNetworkName(), External: true},
		"app":     composeNetworkDef{Name: cp.Application.Network, External: true},
	}
	if p.observing() {
		gateway.DependsOn = nil
		gateway.Networks = map[string]map[string]any{"edge": {"aliases": []string{aliasGateway}}, "app": {}}
		delete(networks, "runtime")
		gateway.Volumes = []string{
			mountSpec(filepath.Join(l.Config, "gateway.json"), "/state/config/gateway.json", "ro"),
			mountSpec(l.tlsLive(), "/state/edge-tls", "ro"),
			mountSpec(l.observationMinutes(), observationDirInContainer, ""),
		}
		collector := hardened(p, r.Runtime.Image.Reference, "sizing-collector")
		collector.Command = []string{"/sentry/sentry-platform", "sizing-collect", "-plan", collectionPlanInContainer,
			"-state-dir", sizingStateInContainer, "-interval", "5m"}
		collector.NetworkMode = "none"
		collector.Volumes = []string{
			mountSpec(l.observationPlan(), collectionPlanInContainer, "ro"),
			mountSpec(l.observationMinutes(), observationDirInContainer, "ro"),
			mountSpec(p.sizingStore(), sizingStateInContainer, ""),
		}
		return renderJSON(composeManifest{Name: p.composeProject(), Services: map[string]composeService{
			"gateway": gateway, "sizing-collector": collector,
		}, Networks: networks}), nil
	}
	services := map[string]composeService{"platform": platform, "gateway": gateway}
	var volumes map[string]any
	if p.composePostgres() {
		base := hardened(p, r.Runtime.Image.Reference, "postgres")
		base.Networks = []string{"runtime"}
		var pgServices map[string]composeService
		pgServices, volumes = p.composePostgresServices(base, func(host, container, mode string) string { return mountSpec(host, container, mode) })
		pgImage, pgPlatform, err := p.dependencyImage("postgresql")
		if err != nil {
			return nil, err
		}
		for name, svc := range pgServices {
			svc.Labels = customerLabels(p, name)
			svc.Networks = []string{"runtime"}
			// The database is built from the pinned image, not from the
			// hardened base: put it in the operator's slice explicitly.
			svc.CgroupParent = p.Customer.cgroupParent()
			if name == "postgres" {
				svc.Restart = "unless-stopped"
				// The verified local tag of the pinned image: Compose
				// never pulls it (prepare step dependencies acquires it).
				svc.Image, svc.PullPolicy = pgImage.LocalReference(pgPlatform), "never"
			} else {
				svc.Restart = ""
			}
			services[name] = svc
		}
		platform.Volumes = append(platform.Volumes, composePGSocket+":/run/postgresql")
		platform.DependsOn = []string{"postgres"}
		services["platform"] = platform
	}

	return renderJSON(composeManifest{Name: p.composeProject(), Services: services, Networks: networks, Volumes: volumes}), nil
}

// renderCustomerEdge generates the edge project: the front door and the
// restoration path from the verified edge image. Before cutover the front
// door publishes only its loopback staging and control ports; the cutover
// rendering adds the client listener.
func renderCustomerEdge(p *Profile, cutover bool) ([]byte, error) {
	r, err := p.release()
	if err != nil {
		return nil, err
	}
	l, cp := p.Layout(), p.Customer
	fdAddr, err := p.frontDoorAddr()
	if err != nil {
		return nil, err
	}
	fd := hardened(p, r.Edge.Image.Reference, "frontdoor")
	fd.Command = []string{"/sentry/sentry-frontdoor", "serve", "-config", "/edge/config/frontdoor.json"}
	fd.Volumes = []string{
		mountSpec(l.edgeConfig(), "/edge/config", "ro"),
		mountSpec(l.frontDoorKey(), "/edge/keys/frontdoor.key", "ro"),
		mountSpec(p.customerFrontDoorState(), "/edge/state", ""),
	}
	fd.Ports = []string{cp.FrontDoor.StagingListen + ":" + customerFrontDoorPort, cp.FrontDoor.ControlListen + ":" + customerControlPort}
	if cutover {
		fd.Ports = append([]string{cp.FrontDoor.Listen + ":" + customerFrontDoorPort}, fd.Ports...)
	}
	fdNets := map[string]map[string]any{"edge": {"ipv4_address": fdAddr.String(), "aliases": []string{cp.Application.Hostname, aliasFrontDoor}}}
	networks := map[string]any{
		// Created by prepare (step edge-network) and joined by both
		// projects as external, so no Compose version recreates it.
		"edge": composeNetworkDef{Name: p.edgeNetworkName(), External: true},
		"app":  composeNetworkDef{Name: cp.Application.Network, External: true},
	}
	for i, n := range cp.FrontDoor.ClientNetworks {
		key := fmt.Sprintf("clients-%d", i+1)
		// A client network can be shared by several installations: the
		// front door answers there only to names of its own installation
		// (the generic alias would be ambiguous).
		fdNets[key] = map[string]any{"aliases": []string{cp.Application.Hostname, p.Installation + "-frontdoor"}}
		networks[key] = composeNetworkDef{Name: n, External: true}
	}
	fd.Networks = fdNets
	fd.Healthcheck = &composeHealthcheck{Test: []string{"CMD", "/sentry/sentry-frontdoor", "health", "-url", "http://127.0.0.1:" + customerControlPort + "/healthz"}, Interval: "5s", Timeout: "3s", Retries: 3}

	rs := hardened(p, r.Edge.Image.Reference, "restoration")
	rs.Command = []string{"/sentry/sentry-restoration", "serve", "-config", "/edge/config/restoration.json"}
	rs.Volumes = []string{
		mountSpec(filepath.Join(l.edgeConfig(), "restoration.json"), "/edge/config/restoration.json", "ro"),
		mountSpec(l.tlsLive(), "/edge/tls", "ro"),
	}
	rs.Networks = map[string]map[string]any{"edge": {"aliases": []string{aliasRestoration}}, "app": {}}
	rs.Healthcheck = &composeHealthcheck{Test: []string{"CMD", "/sentry/sentry-restoration", "health", "-url", "http://127.0.0.1:" + customerRestoreHealth + "/healthz"}, Interval: "5s", Timeout: "3s", Retries: 3}
	return renderJSON(composeManifest{Name: p.edgeComposeProject(), Services: map[string]composeService{"frontdoor": fd, "restoration": rs}, Networks: networks}), nil
}

// frontDoorConfigDoc is drost.sentry.frontdoor-config.v1 as drostctl
// writes it. drostctl does not link the front door (it links no gateway
// code); a test decodes this rendering with the front door's own strict
// loader.
type frontDoorConfigDoc struct {
	Activation   string `json:"activation,omitempty"`
	Format       string `json:"format"`
	Installation string `json:"installation"`
	Target       string `json:"target"`
	Listeners    []struct {
		ID     string `json:"id"`
		Listen string `json:"listen"`
	} `json:"listeners"`
	Gateways []struct {
		Name   string `json:"name"`
		Addr   string `json:"addr"`
		Weight int    `json:"weight"`
	} `json:"gateways"`
	Destination struct {
		ID         string `json:"id"`
		Addr       string `json:"addr"`
		ClientAuth string `json:"client_auth"`
	} `json:"destination"`
	OperatorKeyFiles []string `json:"operator_key_files"`
	ReceiptKeyFile   string   `json:"receipt_key_file"`
	StateDir         string   `json:"state_dir"`
	ControlListen    string   `json:"control_listen"`
}

// frontDoorConfig renders the front door's configuration.
func (p *Profile) frontDoorConfig() frontDoorConfigDoc {
	cp := p.Customer
	c := frontDoorConfigDoc{Format: "drost.sentry.frontdoor-config.v1", Installation: p.Installation, Target: p.Target.ID,
		ReceiptKeyFile: "/edge/keys/frontdoor.key", StateDir: "/edge/state", ControlListen: "0.0.0.0:" + customerControlPort}
	if p.observing() {
		c.Activation = ActivationObserving
	}
	for i := range cp.FrontDoor.OperatorKeys {
		c.OperatorKeyFiles = append(c.OperatorKeyFiles, operatorKeyName(i))
	}
	c.Listeners = append(c.Listeners, struct {
		ID     string `json:"id"`
		Listen string `json:"listen"`
	}{"clients", "0.0.0.0:" + customerFrontDoorPort})
	c.Gateways = append(c.Gateways, struct {
		Name   string `json:"name"`
		Addr   string `json:"addr"`
		Weight int    `json:"weight"`
	}{p.Gateway.Producer, aliasGateway + ":" + customerGatewayPort, 100})
	c.Destination.ID, c.Destination.Addr, c.Destination.ClientAuth = "restoration", aliasRestoration+":"+customerRestorePort, cp.TLS.ClientAuth
	return c
}

// restorationConfig renders the restoration path's configuration.
func (p *Profile) restorationConfig() restorepath.Config {
	cp := p.Customer
	fd, _ := p.frontDoorAddr()
	t := tlsfiles.Config{CertFile: "/edge/tls/server.crt", KeyFile: "/edge/tls/server.key", ClientAuth: cp.TLS.ClientAuth, MinVersion: cp.TLS.MinVersion, HTTP2: &cp.TLS.HTTP2, ReloadCheckMS: 1000}
	if _, _, _, clientCA := p.customerTLSPaths(); clientCA != "" {
		t.ClientCAFile = "/edge/tls/client-ca.pem"
	}
	var activation string
	if p.observing() {
		activation = ActivationObserving
	}
	return restorepath.Config{Format: restorepath.ConfigFormat, Activation: activation, Installation: p.Installation, Target: p.Target.ID,
		Listen: "0.0.0.0:" + customerRestorePort, HealthListen: "127.0.0.1:" + customerRestoreHealth, AllowedPeers: []string{fd.String() + "/32"},
		TLS: t, Upstream: fmt.Sprintf("http://%s:%d", cp.Application.Service, cp.Application.Port)}
}

// edgeComposeFile is where the edge project's manifest for a phase lives.
func edgeComposeFile(l Layout, cutover bool) string {
	if cutover {
		return filepath.Join(l.edgeRoot(), "compose.cutover.json")
	}
	return filepath.Join(l.edgeRoot(), "compose.prepared.json")
}

// customerFiles are the generated files of a customer installation beyond
// the platform and gateway configurations.
func (p *Profile) customerFiles(files map[string][]byte) {
	l := p.Layout()
	if m, err := renderCustomerRuntime(p); err == nil {
		files[composeFile(p)] = m
	}
	for _, cutover := range []bool{false, true} {
		if m, err := renderCustomerEdge(p, cutover); err == nil {
			files[edgeComposeFile(l, cutover)] = m
		}
	}
	files[filepath.Join(l.edgeConfig(), "frontdoor.json")] = renderJSON(p.frontDoorConfig())
	files[filepath.Join(l.edgeConfig(), "restoration.json")] = renderJSON(p.restorationConfig())
	for i, k := range p.Customer.FrontDoor.OperatorKeys {
		if data, err := os.ReadFile(p.Resolve(k)); err == nil {
			files[filepath.Join(l.edgeConfig(), operatorKeyName(i))] = data
		}
	}
	if _, _, ca, _ := p.customerTLSPaths(); p.Customer.TLS.Source == TLSFiles {
		if data, err := os.ReadFile(ca); err == nil {
			files[l.customerProbeCA()] = data
		}
		if t := p.Customer.TLS; t.ClientAuth == "require" {
			for src, dst := range map[string]string{t.ProbeClientCertFile: l.probeClientCert(), t.ProbeClientKeyFile: l.probeClientKey()} {
				if data, err := os.ReadFile(p.Resolve(src)); err == nil {
					files[dst] = data
				}
			}
		}
	}
	files[l.frontDoorKey()] = nil
	// The live TLS directory both terminators mount: copies of the source
	// files, replaced atomically by apply, so a rotation is a reviewed plan
	// whose apply the running gateway and restoration path pick up without
	// a restart.
	cert, key, _, clientCA := p.customerTLSPaths()
	for src, name := range map[string]string{cert: "server.crt", key: "server.key", clientCA: "client-ca.pem"} {
		if src == "" {
			continue
		}
		if data, err := os.ReadFile(src); err == nil {
			files[filepath.Join(l.tlsLive(), name)] = data
		}
	}
}

// operatorKeyIDs lists the operator keys the front door will trust.
func (p *Profile) operatorKeyIDs() []string {
	var ids []string
	for _, k := range p.Customer.FrontDoor.OperatorKeys {
		if pk, err := emergency.LoadPublicKey(p.Resolve(k)); err == nil {
			ids = append(ids, pk.KeyID)
		}
	}
	sort.Strings(ids)
	return ids
}

// customerArtifactDigests binds every external input of a customer plan:
// the release, its images, the adapter, the application's Compose files,
// .env and resolved service configuration, the operator keys and the
// generated manifests.
func (p *Profile) customerArtifactDigests() (map[string]string, error) {
	r, err := p.release()
	if err != nil {
		return nil, err
	}
	out := map[string]string{
		"release-manifest": r.Verified.Digest,
		"image-runtime":    r.Runtime.Image.ConfigDigest,
		"image-edge":       r.Edge.Image.ConfigDigest,
	}
	if p.adapter != nil {
		out["adapter-"+p.adapter.ID] = p.adapter.Digest()
	}
	for i, f := range p.Customer.Application.ComposeFiles {
		d, err := fileDigest(f)
		if err != nil {
			return nil, fmt.Errorf("application compose file %s: %w", f, err)
		}
		out[fmt.Sprintf("app-compose-%d", i+1)] = d
	}
	// What docker compose up would apply to the application beyond its
	// files: .env and the resolved service configuration (digests only).
	a := p.Customer.Application
	cfg, err := ComposeConfigFunc(a.WorkingDir, a.Project, a.ComposeFiles)
	if err != nil {
		return nil, fmt.Errorf("application configuration: %w", err)
	}
	inputs, err := appInputDigests(a.WorkingDir, cfg, a.Service)
	if err != nil {
		return nil, err
	}
	out["app-dotenv"], out["app-resolved-service"] = inputs["dotenv"], inputs["resolved_service_config"]
	for i, k := range p.Customer.FrontDoor.OperatorKeys {
		d, err := fileDigest(p.Resolve(k))
		if err != nil {
			return nil, err
		}
		out[fmt.Sprintf("operator-key-%d", i+1)] = d
	}
	rt, err := renderCustomerRuntime(p)
	if err != nil {
		return nil, err
	}
	out["compose-runtime"] = sha256Hex(rt)
	for _, cutover := range []bool{false, true} {
		m, err := renderCustomerEdge(p, cutover)
		if err != nil {
			return nil, err
		}
		out[map[bool]string{false: "compose-edge-prepared", true: "compose-edge-cutover"}[cutover]] = sha256Hex(m)
	}
	if _, data, _, err := p.dependencyManifest(); err == nil {
		out["dependency-manifest"] = sha256Hex(data)
	}
	cert, key, ca, clientCA := p.customerTLSPaths()
	tlsFiles := map[string]string{"tls_certificate": cert, "tls_key": key, "tls_ca": ca, "tls_client_ca": clientCA}
	if t := p.Customer.TLS; t.Source == TLSFiles && t.ClientAuth == "require" {
		tlsFiles["tls_probe_client_certificate"], tlsFiles["tls_probe_client_key"] = p.Resolve(t.ProbeClientCertFile), p.Resolve(t.ProbeClientKeyFile)
	}
	for name, f := range tlsFiles {
		if f == "" {
			continue
		}
		if d, err := fileDigest(f); err == nil {
			out[name] = d
		} else {
			out[name] = "generated at apply"
		}
	}
	return out, nil
}

func sha256Hex(b []byte) string { return release.SHA256Hex(b) }

// jsonString renders v for messages.
func jsonString(v any) string {
	b, _ := json.Marshal(v)
	return string(b)
}
