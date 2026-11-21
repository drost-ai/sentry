package localctl

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/drost-ai/sentry/internal/adapters"
	"github.com/drost-ai/sentry/internal/contract"
	"github.com/drost-ai/sentry/internal/deps"
	"github.com/drost-ai/sentry/internal/emergency"
	"github.com/drost-ai/sentry/internal/groupconfig"
	"github.com/drost-ai/sentry/internal/metadataconfig"
)

// CustomerProfileFormat identifies a customer Compose preview profile
// (E04, docs/customer-profile.md): an existing customer application behind
// the independent front door and the Sentry gateway, installed from a
// verified release. It has no fixture and no loopback-only listeners
// except the platform API and the front door control port.
const CustomerProfileFormat = "drost.sentry.customer-profile.v1"

// CustomerProfile is the customer's declared installation. It is the
// customer's versioned customization: drostctl reads it and never rewrites
// it; Revision and Owner record who changed it and when it changed.
type CustomerProfile struct {
	Activation       string                         `json:"activation,omitempty"`
	ObservationStart string                         `json:"observation_start,omitempty"`
	CustodyRuntime   string                         `json:"custody_runtime,omitempty"`
	GroupRetention   *groupconfig.Config            `json:"group_retention,omitempty"`
	Metadata         *metadataconfig.Config         `json:"metadata,omitempty"`
	Format           string                         `json:"format"`
	Revision         int                            `json:"revision"`
	Owner            string                         `json:"owner"`
	Installation     string                         `json:"installation"`
	StateDir         string                         `json:"state_dir"`
	Release          CustomerRelease                `json:"release"`
	Application      CustomerApp                    `json:"application"`
	Adapter          string                         `json:"adapter"`
	FrontDoor        CustomerFrontDoor              `json:"front_door"`
	TLS              CustomerTLS                    `json:"tls"`
	Platform         PlatformProfile                `json:"platform"`
	Gateway          CustomerGateway                `json:"gateway"`
	Catalog          *CatalogProfile                `json:"catalog,omitempty"`
	Archive          *ArchiveProfile                `json:"archive,omitempty"`
	BodyInspection   *contract.BodyInspectionPolicy `json:"body_inspection,omitempty"`
	Target           CustomerTarget                 `json:"target"`
	Clients          []ClientProfile                `json:"clients"`
	// IncidentProtectionSeconds is Profile.IncidentProtectionSeconds.
	IncidentProtectionSeconds int64 `json:"incident_protection_seconds,omitempty"`
	// ReferenceProfile is Profile.ReferenceProfile.
	ReferenceProfile string `json:"reference_profile,omitempty"`
	// Dependencies says how third-party components the installation runs
	// (the PostgreSQL image of a Compose-managed catalog) are acquired.
	Dependencies *CustomerDependencies `json:"dependencies,omitempty"`
	// Resources places the installation's containers in host resources the
	// operator manages.
	Resources *CustomerResources `json:"resources,omitempty"`
}

// CustomerResources names host resources the installation runs in.
// CgroupParent is a systemd slice the operator created (for example with
// CPUQuota, MemoryMax and MemorySwapMax): every Sentry container of the
// installation, in both Compose projects, is started in it, so they share
// its limits. drostctl does not create, change or remove the slice.
type CustomerResources struct {
	CgroupParent string `json:"cgroup_parent,omitempty"`
}

// systemdSliceName is a systemd slice unit name, as Docker's systemd
// cgroup driver accepts for cgroup_parent.
var systemdSliceName = regexp.MustCompile(`^[A-Za-z0-9:_.][A-Za-z0-9:_.-]*\.slice$`)

// cgroupParent is the slice every Sentry container runs in, or empty.
func (cp *CustomerProfile) cgroupParent() string {
	if cp == nil || cp.Resources == nil {
		return ""
	}
	return cp.Resources.CgroupParent
}

// CustomerDependencies selects the acquisition of pinned third-party
// components: upstream (default) pulls a missing one from its origin by
// digest; offline never contacts a registry and loads a missing one from
// CacheDir (made with drostctl deps fetch), or stops.
type CustomerDependencies struct {
	Acquisition string `json:"acquisition,omitempty"`
	CacheDir    string `json:"cache_dir,omitempty"`
}

// CustomerRelease names the verified release the installation runs.
type CustomerRelease struct {
	Dir         string `json:"dir"`
	TrustPolicy string `json:"trust_policy"`
}

// CustomerApp identifies the customer's application by stable Compose
// identity: project, service, port and network, never a container address.
type CustomerApp struct {
	Project string `json:"compose_project"`
	Service string `json:"service"`
	Port    int    `json:"port"`
	Network string `json:"network"`
	// ComposeFiles and WorkingDir are how the customer runs the project;
	// a reviewed application change plan edits only these files.
	ComposeFiles []string `json:"compose_files"`
	WorkingDir   string   `json:"working_dir"`
	// Hostname is the name clients use; ClientPort the port in their URLs.
	Hostname   string `json:"hostname"`
	ClientPort int    `json:"client_port"`
}

// CustomerFrontDoor places the independent front door.
type CustomerFrontDoor struct {
	// Listen is the host address and port clients connect to after
	// cutover; StagingListen a host loopback address and port used to
	// verify the path before cutover.
	Listen        string `json:"listen"`
	StagingListen string `json:"staging_listen"`
	ControlListen string `json:"control_listen"`
	// Subnet is the private IPv4 prefix of the Sentry-owned edge network.
	Subnet        string `json:"subnet"`
	TrustRevision int    `json:"trust_revision"`
	// OperatorKeys are the operator restoration public key files.
	OperatorKeys []string `json:"operator_keys"`
	// ClientNetworks are existing networks whose members reach the front
	// door directly (qualification clients); the front door joins them.
	ClientNetworks []string `json:"client_networks,omitempty"`
}

// CustomerTLS is the certificate Sentry presents for the application.
type CustomerTLS struct {
	// Source files (operator-supplied) or local_ca (a labeled local test
	// CA for evaluation only).
	Source   string `json:"source"`
	CertFile string `json:"cert_file,omitempty"`
	KeyFile  string `json:"key_file,omitempty"`
	// CAFile is the CA that issued the certificate: Sentry's verification
	// probes and drostctl verify trust it.
	CAFile       string `json:"ca_file,omitempty"`
	ClientAuth   string `json:"client_auth"`
	ClientCAFile string `json:"client_ca_file,omitempty"`
	// ProbeClientCertFile and ProbeClientKeyFile (source files with
	// client_auth require) are a client certificate the client CA
	// accepts, which Sentry's independent verification probes present.
	// local_ca issues one.
	ProbeClientCertFile string `json:"probe_client_cert_file,omitempty"`
	ProbeClientKeyFile  string `json:"probe_client_key_file,omitempty"`
	MinVersion          string `json:"min_version"`
	HTTP2               bool   `json:"http2"`
}

// CustomerGateway configures the gateway.
type CustomerGateway struct {
	QualificationPeaks   bool            `json:"qualification_peaks,omitempty"`
	Producer             string          `json:"producer"`
	CaptureFailurePolicy string          `json:"capture_failure_policy"`
	TLSChannelBinding    bool            `json:"tls_channel_binding,omitempty"`
	Limits               json.RawMessage `json:"limits,omitempty"`
}

// CustomerTarget is the target identity and, optionally, replacements for
// the adapter's presets (each non-nil field replaces the preset field).
type CustomerTarget struct {
	ID               string                  `json:"id"`
	Routes           []contract.RouteDef     `json:"routes,omitempty"`
	ProtectedRoutes  []contract.RouteDef     `json:"protected_routes,omitempty"`
	ProtectedMethods []string                `json:"protected_methods,omitempty"`
	SafeValueHeaders []string                `json:"safe_value_headers,omitempty"`
	Limits           *contract.TargetLimits  `json:"limits,omitempty"`
	Samples          []contract.CanarySample `json:"samples,omitempty"`
}

// Container-side ports of the customer topology.
const (
	customerPlatformPort  = "18080"
	customerGatewayPort   = "18443"
	customerFrontDoorPort = "8443"
	customerControlPort   = "9480"
	customerRestorePort   = "9443"
	customerRestoreHealth = "9481"
)

// Network aliases on the Sentry networks.
const (
	aliasPlatform    = "sentry-platform"
	aliasGateway     = "sentry-gateway"
	aliasRestoration = "sentry-restoration"
	aliasFrontDoor   = "sentry-frontdoor"
)

// loadCustomerProfile strictly decodes a customer profile and maps it onto
// the profile engine: an E02 proxy-v2 edge whose only trusted sender is
// the front door, the adapter's target presets with the customer's
// replacements, no fixture.
func loadCustomerProfile(data []byte, abs string) (*Profile, error) {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	var cp CustomerProfile
	if err := dec.Decode(&cp); err != nil {
		return nil, fmt.Errorf("customer profile: %w", err)
	}
	p := &Profile{Format: CustomerProfileFormat, Installation: cp.Installation, Mode: ModeCompose, StateDir: cp.StateDir,
		Platform: cp.Platform, Gateway: GatewayProfile{Producer: cp.Gateway.Producer, CaptureFailurePolicy: cp.Gateway.CaptureFailurePolicy, Limits: cp.Gateway.Limits, QualificationPeaks: cp.Gateway.QualificationPeaks},
		CustodyRuntime: cp.CustodyRuntime, Clients: cp.Clients, Catalog: cp.Catalog, Archive: cp.Archive, Metadata: cp.Metadata, GroupRetention: cp.GroupRetention, IncidentProtectionSeconds: cp.IncidentProtectionSeconds, ReferenceProfile: cp.ReferenceProfile, path: abs, Customer: &cp}
	sum := sha256.Sum256(data)
	p.customerDigest = hex.EncodeToString(sum[:])
	if a, err := adapters.Lookup(cp.Adapter); err == nil && a.Kind == adapters.KindApplication {
		p.adapter = a
	}
	p.Target = p.customerTarget()
	p.Edge = &EdgeProfile{Kind: EdgeProxyV2, Trust: EdgeTrust{RuleID: cp.Installation + "-frontdoor", Revision: max(cp.FrontDoor.TrustRevision, 1)},
		Protocols: EdgeProtocols{HTTP2: cp.TLS.HTTP2, UpstreamAltSvc: "strip"}, BodyInspection: cp.BodyInspection}
	if fd, err := p.frontDoorAddr(); err == nil {
		p.Edge.Trust.Senders = []string{fd.String() + "/32"}
	}
	if p.Edge.BodyInspection == nil && p.adapter != nil {
		p.Edge.BodyInspection = p.adapter.BodyInspection
	}
	p.Edge.TLS = &EdgeTLS{Source: cp.TLS.Source, CertFile: cp.TLS.CertFile, KeyFile: cp.TLS.KeyFile, ClientAuth: cp.TLS.ClientAuth,
		ClientCAFile: cp.TLS.ClientCAFile, MinVersion: cp.TLS.MinVersion}
	if cp.StateDir != "" {
		state, previous, err := p.customerActivation(time.Now())
		if err != nil {
			return nil, err
		}
		p.activation, p.observationStart, p.observationStore = state.mode, state.start, state.store
		p.previousObservationStore = previous
	}
	return p, nil
}

// customer reports a customer Compose preview profile.
func (p *Profile) customer() bool { return p.Customer != nil }

// customerTarget is the adapter preset with the profile's replacements.
func (p *Profile) customerTarget() TargetProfile {
	ct := p.Customer.Target
	t := TargetProfile{ID: ct.ID}
	if a := p.adapter; a != nil && a.Target != nil {
		t.Routes, t.ProtectedRoutes, t.ProtectedMethods, t.SafeValueHeaders, t.Limits, t.Samples =
			a.Target.Routes, a.Target.ProtectedRoutes, a.Target.ProtectedMethods, a.Target.SafeValueHeaders, a.Target.Limits, a.Target.Samples
	}
	if ct.Routes != nil {
		t.Routes = ct.Routes
	}
	if ct.ProtectedRoutes != nil {
		t.ProtectedRoutes = ct.ProtectedRoutes
	}
	if ct.ProtectedMethods != nil {
		t.ProtectedMethods = ct.ProtectedMethods
	}
	if ct.SafeValueHeaders != nil {
		t.SafeValueHeaders = ct.SafeValueHeaders
	}
	if ct.Limits != nil {
		t.Limits = *ct.Limits
	}
	if ct.Samples != nil {
		t.Samples = ct.Samples
	}
	return t
}

// frontDoorAddr is the front door's fixed address on the edge network:
// the tenth address of the subnet.
func (p *Profile) frontDoorAddr() (netip.Addr, error) {
	pfx, err := netip.ParsePrefix(p.Customer.FrontDoor.Subnet)
	if err != nil {
		return netip.Addr{}, err
	}
	a := pfx.Masked().Addr().As4()
	a[3] += 10
	return netip.AddrFrom4(a), nil
}

func hostPort(addr string) (string, int, error) {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return "", 0, err
	}
	n, err := strconv.Atoi(port)
	if err != nil || n < 1 || n > 65535 {
		return "", 0, fmt.Errorf("port %q", port)
	}
	if ip := net.ParseIP(host); ip == nil || ip.To4() == nil {
		return "", 0, fmt.Errorf("%q must be an IPv4 address (IPv6 is not qualified)", host)
	}
	return host, n, nil
}

// validateCustomer checks a customer profile before anything is created.
// Each error names the supported alternative; nothing falls back to a
// lower-coverage topology.
func (p *Profile) validateCustomer() []error {
	cp := p.Customer
	var errs []error
	add := func(format string, args ...any) { errs = append(errs, fmt.Errorf(format, args...)) }
	if cp.Revision < 1 || strings.TrimSpace(cp.Owner) == "" {
		add("revision (from 1) and owner record who owns this customization; both are required")
	}
	if !contract.ValidName(cp.Installation) || len(cp.Installation) > 40 {
		add("installation must match the name grammar and be at most 40 characters")
	}
	if cp.StateDir == "" {
		add("state_dir is required")
	}
	if r := cp.Resources; r != nil && (len(r.CgroupParent) > 255 || !systemdSliceName.MatchString(r.CgroupParent) || r.CgroupParent == "-.slice") {
		add("resources.cgroup_parent must name a systemd slice the operator created (for example drost-sentry.slice), not a path or another unit")
	}
	if cp.Release.Dir == "" || cp.Release.TrustPolicy == "" {
		add("release.dir and release.trust_policy are required: a customer installation runs only verified release images")
	}
	a := cp.Application
	if a.Project == "" || !contract.ValidName(strings.ReplaceAll(a.Service, "_", "-")) || a.Network == "" {
		add("application needs compose_project, service and network (from drostctl discover)")
	}
	if a.Port < 1 || a.Port > 65535 {
		add("application.port must be the service's HTTP port inside its network")
	}
	if a.Hostname == "" || strings.ContainsAny(a.Hostname, " /:") || len(a.Hostname) > 253 {
		add("application.hostname must be the DNS name clients use")
	}
	if a.ClientPort < 1 || a.ClientPort > 65535 {
		add("application.client_port must be the port in client URLs (443 for https://hostname/)")
	}
	if len(a.ComposeFiles) == 0 || a.WorkingDir == "" {
		add("application.compose_files and working_dir are required (from drostctl discover) for the reviewed application change")
	}
	if p.adapter == nil {
		add("adapter %q is not in this release's catalog (drostctl profile adapters lists it)", cp.Adapter)
	} else if p.adapter.ServicePort != 0 && p.adapter.ServicePort != a.Port {
		add("adapter %s expects service port %d, the profile says %d", p.adapter.Ref(), p.adapter.ServicePort, a.Port)
	}
	fd := cp.FrontDoor
	listenHost, listenPort, err := hostPort(fd.Listen)
	if err != nil {
		add("front_door.listen: %v", err)
	}
	stageHost, stagePort, err := hostPort(fd.StagingListen)
	if err != nil {
		add("front_door.staging_listen: %v", err)
	} else if !net.ParseIP(stageHost).IsLoopback() {
		add("front_door.staging_listen must be a host loopback address: it is for verification before cutover")
	}
	ctlHost, ctlPort, err := hostPort(fd.ControlListen)
	if err != nil {
		add("front_door.control_listen: %v", err)
	} else if !net.ParseIP(ctlHost).IsLoopback() {
		add("front_door.control_listen must be a host loopback address: the control port is never published beyond the host")
	}
	if err := loopbackListen("platform.listen", p.Platform.Listen); err != nil {
		add("%v (the admin and agent API stay on host loopback in the preview)", err)
	}
	ports := map[int]string{}
	for name, port := range map[string]int{"front_door.listen": listenPort, "front_door.staging_listen": stagePort, "front_door.control_listen": ctlPort, "platform.listen": portOf(p.Platform.Listen)} {
		if port == 0 {
			continue
		}
		if other, dup := ports[port]; dup && !(name == "front_door.listen" && listenHost != "0.0.0.0" && listenHost != stageHost) {
			add("%s and %s use port %d", name, other, port)
		}
		ports[port] = name
	}
	if pfx, err := netip.ParsePrefix(fd.Subnet); err != nil || !pfx.Addr().Is4() || !pfx.Addr().IsPrivate() || pfx.Bits() < 16 || pfx.Bits() > 28 || pfx != pfx.Masked() {
		add("front_door.subnet must be a private IPv4 network prefix /16-/28 that no other Docker network uses")
	}
	if len(fd.OperatorKeys) == 0 {
		add("front_door.operator_keys: at least one operator restoration public key (drostctl emergency keygen) is required; emergency restoration is part of the supported topology")
	}
	for _, k := range fd.OperatorKeys {
		if pk, err := emergency.LoadPublicKey(p.Resolve(k)); err != nil {
			add("front_door.operator_keys %s: %v", k, err)
		} else if pk.Role != emergency.RoleOperator {
			add("front_door.operator_keys %s is a %s key, not an operator restoration key", k, pk.Role)
		}
	}
	t := cp.TLS
	switch t.Source {
	case TLSFiles:
		for name, f := range map[string]string{"cert_file": t.CertFile, "key_file": t.KeyFile, "ca_file": t.CAFile} {
			if f == "" {
				add("tls.%s is required with source files", name)
			} else if _, err := os.Stat(p.Resolve(f)); err != nil {
				add("tls.%s: %v", name, err)
			}
		}
		if t.KeyFile != "" {
			if info, err := os.Stat(p.Resolve(t.KeyFile)); err == nil && info.Mode().Perm()&0o077 != 0 {
				add("tls.key_file must be readable by its owner only (chmod 600)")
			}
		}
	case TLSLocalCA:
		if t.CertFile != "" || t.KeyFile != "" || t.CAFile != "" || t.ClientCAFile != "" {
			add("tls.source local_ca issues its own files; remove cert_file, key_file, ca_file and client_ca_file")
		}
	default:
		add("tls.source must be files (operator certificate) or local_ca (labeled local test CA, evaluation only)")
	}
	switch t.ClientAuth {
	case "none":
	case "request", "require":
		if t.Source == TLSFiles && t.ClientCAFile == "" {
			add("tls.client_auth %s needs tls.client_ca_file", t.ClientAuth)
		}
	default:
		add("tls.client_auth must be none, request or require (declare what the application requires today)")
	}
	if d := cp.Dependencies; d != nil {
		if d.Acquisition != "" && d.Acquisition != deps.ModeUpstream && d.Acquisition != deps.ModeOffline {
			add("dependencies.acquisition must be %s or %s", deps.ModeUpstream, deps.ModeOffline)
		}
		if d.CacheDir != "" {
			if info, err := os.Stat(p.Resolve(d.CacheDir)); err != nil || !info.IsDir() {
				add("dependencies.cache_dir %s is not a directory", d.CacheDir)
			}
		}
	}
	probe := t.ProbeClientCertFile != "" || t.ProbeClientKeyFile != ""
	switch {
	case t.Source == TLSFiles && t.ClientAuth == "require":
		// Independent verification of every control is a request through
		// the client path: without a certificate it is refused.
		for name, f := range map[string]string{"probe_client_cert_file": t.ProbeClientCertFile, "probe_client_key_file": t.ProbeClientKeyFile} {
			if f == "" {
				add("tls.%s is required with client_auth require: Sentry's verification probes present it (a client certificate tls.client_ca_file accepts)", name)
			} else if _, err := os.Stat(p.Resolve(f)); err != nil {
				add("tls.%s: %v", name, err)
			}
		}
		if t.ProbeClientKeyFile != "" {
			if info, err := os.Stat(p.Resolve(t.ProbeClientKeyFile)); err == nil && info.Mode().Perm()&0o077 != 0 {
				add("tls.probe_client_key_file must be readable by its owner only (chmod 600)")
			}
		}
	case probe && t.Source == TLSLocalCA:
		add("tls.source local_ca issues the probe client certificate; remove probe_client_cert_file and probe_client_key_file")
	case probe:
		add("tls.probe_client_cert_file and probe_client_key_file apply only with client_auth require")
	}
	if t.MinVersion != "1.2" && t.MinVersion != "1.3" {
		add("tls.min_version must be 1.2 or 1.3")
	}
	if !contract.ValidName(p.Gateway.Producer) {
		add("gateway.producer must match the name grammar")
	}
	if p.Gateway.CaptureFailurePolicy != contract.CaptureAvailabilityPreferred && p.Gateway.CaptureFailurePolicy != contract.CaptureEvidenceRequired {
		add("gateway.capture_failure_policy must be chosen explicitly: availability_preferred or evidence_required (neither opens the restoration path)")
	}
	if !contract.ValidName(cp.Target.ID) {
		add("target.id must match the name grammar")
	}
	if b := p.Edge.BodyInspection; b != nil && (b.MaxInspectBytes < 1 || b.MaxInspectBytes > contract.CeilingMaxInspectBytes) {
		add("body_inspection.max_inspect_bytes must be within 1-%d", contract.CeilingMaxInspectBytes)
	}
	return errs
}

func portOf(addr string) int {
	_, port, err := net.SplitHostPort(addr)
	if err != nil {
		return 0
	}
	n, _ := strconv.Atoi(port)
	return n
}

// Customer layout: the edge project's own subtree, so its mounts never
// expose runtime secrets and its state survives runtime removal.
func (l Layout) edgeRoot() string        { return filepath.Join(l.Root, "edge") }
func (l Layout) edgeConfig() string      { return filepath.Join(l.edgeRoot(), "config") }
func (l Layout) edgeKeys() string        { return filepath.Join(l.edgeRoot(), "keys") }
func (l Layout) edgeState() string       { return filepath.Join(l.edgeRoot(), "frontdoor-state") }
func (l Layout) frontDoorKey() string    { return filepath.Join(l.edgeKeys(), "frontdoor.key") }
func (l Layout) frontDoorPublic() string { return filepath.Join(l.Root, "frontdoor-receipt-key.json") }
func (l Layout) edgeComposeFile() string { return filepath.Join(l.edgeRoot(), "compose.json") }
func (l Layout) customerProbeCA() string { return filepath.Join(l.SecretsPlatform, "probe-ca.pem") }

// probeClientCert and probeClientKey are the client certificate the
// platform's verification probes present (client_auth require).
func (l Layout) probeClientCert() string { return filepath.Join(l.SecretsPlatform, "probe-client.crt") }
func (l Layout) probeClientKey() string  { return filepath.Join(l.SecretsPlatform, "probe-client.key") }

// platformFrontDoorKey is the platform's copy of the front door receipt
// public key, in the directory mounted into the platform container.
func (l Layout) platformFrontDoorKey() string {
	return filepath.Join(l.SecretsPlatform, "frontdoor-receipt-key.json")
}
func (l Layout) tlsLive() string      { return filepath.Join(l.Root, "tls-live") }
func (l Layout) appChangeDir() string { return filepath.Join(l.Root, "app-change") }

// checkpointsFile sits next to the state directory, not inside it, so
// recording progress never changes what the reviewed plan describes.
func (l Layout) checkpointsFile() string { return l.Root + ".checkpoints.json" }

// customerDirList is the customer-only directories (none for a local
// profile).
func (p *Profile) customerDirList() []string {
	if !p.customer() {
		return nil
	}
	l := p.Layout()
	dirs := l.customerDirs()
	if p.observing() {
		dirs = append(dirs, l.observationMinutes(), p.sizingStore(), l.observationEdgeState())
	}
	return dirs
}

func (l Layout) customerDirs() []string {
	return []string{l.edgeRoot(), l.edgeConfig(), l.edgeKeys(), l.edgeState(), l.appChangeDir(), l.tlsLive()}
}

// operatorKeyName is the file name an operator public key gets in the
// edge configuration.
func operatorKeyName(i int) string { return fmt.Sprintf("operator-%d.pub", i+1) }

// customerComposeProjects are the two projects a customer installation
// owns.
func (p *Profile) edgeComposeProject() string { return "drost-sentry-" + p.Installation + "-edge" }

func (p *Profile) edgeNetworkName() string    { return "drost-sentry-" + p.Installation + "-edge" }
func (p *Profile) runtimeNetworkName() string { return "drost-sentry-" + p.Installation + "-runtime" }

// errNoRelease is returned when the release directory cannot be read.
var errNoRelease = errors.New("release")
