package localctl

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/drost-ai/sentry/internal/contract"
	"github.com/drost-ai/sentry/internal/credential"
	"github.com/drost-ai/sentry/internal/durable"
	"github.com/drost-ai/sentry/internal/groupconfig"
	"github.com/drost-ai/sentry/internal/metadataconfig"
	"github.com/drost-ai/sentry/internal/seal"
)

// Formats of drostctl documents.
const (
	PlanFormat  = "drost.sentry.local-plan.v1"
	OwnedFormat = "drost.sentry.local-owned.v1"
)

// Binaries drostctl runs.
var Binaries = []string{"sentry-platform", "sentry-gateway", "sentry-fixture"}

// Layout is the state directory structure. Each component's secrets live in
// their own directory so container mounts give a component only its own.
type Layout struct {
	Root, SecretsPlatform, SecretsGateway, SecretsClients, Config, PlatformState, GatewayState, Logs, Run string
}

// Layout returns the profile's state layout.
func (p *Profile) Layout() Layout {
	root := p.Resolve(p.StateDir)
	return Layout{
		Root: root, SecretsPlatform: filepath.Join(root, "secrets", "platform"), SecretsGateway: filepath.Join(root, "secrets", "gateway"),
		SecretsClients: filepath.Join(root, "secrets", "clients"), Config: filepath.Join(root, "config"),
		PlatformState: filepath.Join(root, "platform-state"), GatewayState: filepath.Join(root, "gateway-state"),
		Logs: filepath.Join(root, "logs"), Run: filepath.Join(root, "run"),
	}
}

// BinDir returns the directory holding the Sentry binaries.
func (p *Profile) Bins() string {
	if p.BinDirPath == "" {
		return p.Resolve("bin")
	}
	return p.Resolve(p.BinDirPath)
}

// Addresses returns how components reach each other in the profile's mode.
type Addresses struct {
	PlatformListen, GatewayListen, FixtureListen, IntrospectListen string // as bound by the process
	PlatformURL, UpstreamURL, ProbeURL                             string // as seen by other components
	HostPlatformURL, HostGatewayURL, HostIntrospectURL             string // as seen from the host
}

// Addresses computes the addresses for the profile's mode.
func (p *Profile) Addresses() Addresses {
	if p.customer() {
		return p.customerAddresses()
	}
	a := Addresses{HostPlatformURL: "http://" + p.Platform.Listen, HostGatewayURL: "http://" + p.Gateway.Listen, HostIntrospectURL: "http://" + p.Fixture.IntrospectionListen}
	scheme := "http://"
	if e := p.edge(); e != nil && e.TLS != nil {
		scheme = "https://"
		a.HostGatewayURL = scheme + p.Gateway.Listen
	}
	if p.Mode == ModeCompose {
		a.PlatformListen, a.GatewayListen, a.FixtureListen, a.IntrospectListen = "0.0.0.0:18080", "0.0.0.0:18443", "0.0.0.0:18081", "0.0.0.0:18082"
		a.PlatformURL, a.UpstreamURL, a.ProbeURL = "http://platform:18080", "http://fixture:18081", scheme+"gateway:18443"
		return a
	}
	a.PlatformListen, a.GatewayListen, a.FixtureListen, a.IntrospectListen = p.Platform.Listen, p.Gateway.Listen, p.Fixture.Listen, p.Fixture.IntrospectionListen
	a.PlatformURL, a.UpstreamURL, a.ProbeURL = "http://"+p.Platform.Listen, "http://"+p.Fixture.Listen, scheme+p.Gateway.Listen
	if e := p.edge(); e != nil && e.Proxy != nil {
		// Verification probes arrive the way clients do: through the proxy.
		a.ProbeURL = "http://" + e.Proxy.Listen
	}
	return a
}

// PlatformConfig renders the platform configuration (paths relative to the
// config directory, valid both natively and inside containers).
func (p *Profile) PlatformConfig() map[string]any {
	a := p.Addresses()
	cfg := map[string]any{
		"format": "drost.sentry.platform-config.v1", "installation": p.Installation, "state_dir": "../platform-state",
		"key_file": "../secrets/platform/platform.key", "listen": a.PlatformListen,
		"admin_token_sha256_file": "../secrets/platform/admin.token.sha256", "probe_key_file": "../secrets/platform/probe.key",
	}
	if p.Mode == ModeCompose {
		// Containers listen on the isolated compose network; the host only
		// publishes loopback ports, and admin requests arrive from the
		// network gateway address.
		cfg["allow_non_loopback_listen"] = true
		cfg["admin_allow_non_loopback"] = true
	}
	if p.CustodyRuntime != "" {
		cfg["custody_runtime"] = p.CustodyRuntime
	}
	if p.GroupRetention != nil {
		cfg["group_retention"] = p.GroupRetention
	}
	if p.Metadata != nil {
		cfg["metadata"] = p.Metadata
	}
	if p.IncidentProtectionSeconds != 0 {
		cfg["incident_protection_seconds"] = p.IncidentProtectionSeconds
	}
	if c := p.platformCatalogConfig(); c != nil {
		cfg["catalog"] = c
		if !p.customer() || p.releaseReads(platformFeatureCatalogBootstrap) {
			cfg["catalog_bootstrap_file"] = "../secrets/platform/catalog-bootstrap.id"
		}
	}
	if a := p.platformArchiveConfig(); a != nil {
		cfg["archive"] = a
	}
	if e := p.edge(); e != nil {
		if e.TLS != nil {
			cfg["probe_ca_file"] = "../secrets/platform/edge-ca.pem"
		}
		if e.Recovery.EmergencyKey {
			cfg["emergency_key_file"] = "../secrets/platform/emergency.key"
		}
	}
	if p.customer() {
		cfg["probe_ca_file"] = "../secrets/platform/probe-ca.pem"
		// The front door's audit is reconciled against the receipt key
		// recorded here, by a platform that reads the field (an older
		// release's platform would refuse it).
		if p.releaseReads(platformFeatureFrontDoors) {
			cfg["frontdoors"] = []map[string]any{{"target": p.Target.ID, "installation": p.Installation, "receipt_key_file": "../secrets/platform/frontdoor-receipt-key.json"}}
		}
		if p.Customer.TLS.ClientAuth == "require" && p.releaseReads(platformFeatureProbeClient) {
			cfg["probe_client_cert_file"], cfg["probe_client_key_file"] = "../secrets/platform/probe-client.crt", "../secrets/platform/probe-client.key"
		}
	}
	return cfg
}

// GatewayConfig renders the gateway configuration.
func (p *Profile) GatewayConfig() map[string]any {
	a := p.Addresses()
	cfg := map[string]any{
		"format": "drost.sentry.gateway-config.v1", "installation": p.Installation, "target": p.Target.ID, "producer": p.Gateway.Producer,
		"listen": a.GatewayListen, "upstream": a.UpstreamURL, "platform_url": a.PlatformURL, "state_dir": "../gateway-state",
		"spool_key_file": "../secrets/gateway/spool.key", "producer_token_file": "../secrets/gateway/producer.token",
		"executor_token_file": "../secrets/gateway/executor.token", "probe_key_file": "../secrets/gateway/probe.key",
		"capture_failure_policy": p.Gateway.CaptureFailurePolicy, "limits": json.RawMessage("{}"),
	}
	if len(p.Gateway.Limits) > 0 {
		cfg["limits"] = p.Gateway.Limits
	}
	if p.Mode == ModeCompose {
		cfg["allow_non_loopback_listen"] = true
		cfg["allow_non_loopback_upstream"] = true
	}
	if p.edge() != nil {
		cfg = p.gatewayConfigV2(cfg, a)
		if p.customer() {
			p.customerGatewayTLS(cfg)
			if p.Customer.Gateway.TLSChannelBinding && !p.observing() {
				cfg["tls_channel_binding"] = true
			}
		}
	}
	if p.Gateway.QualificationPeaks && !p.observing() && (!p.customer() || p.releaseReads(contract.PlatformFeatureGatewayQualificationPeaks)) {
		diagnostics, ok := cfg["diagnostics"].(map[string]any)
		if !ok {
			diagnostics = map[string]any{}
			cfg["diagnostics"] = diagnostics
		}
		diagnostics["qualification_peaks"] = true
	}
	if p.observing() {
		cfg["activation"] = ActivationObserving
		cfg["observation"] = map[string]string{"report_dir": observationDirInContainer, "route_id": "upstream"}
		// The reviewed plan retains the desired active policy. This
		// process is forward-only and cannot enforce capture requirements.
		cfg["capture_failure_policy"] = contract.CaptureAvailabilityPreferred
		for _, key := range []string{"state_dir", "platform_url", "spool_key_file", "producer_token_file", "executor_token_file", "probe_key_file", "ingress_receipts"} {
			delete(cfg, key)
		}
	}
	return cfg
}

func renderJSON(v any) []byte {
	data, _ := json.MarshalIndent(v, "", "  ")
	return append(data, '\n')
}

// PlannedResource is one local resource the plan creates, keeps or updates.
type PlannedResource struct {
	Kind   string `json:"kind"`
	Path   string `json:"path"`
	Action string `json:"action"` // create | keep | update
}

// PlannedProcess is a component drostctl will run.
type PlannedProcess struct {
	Name   string   `json:"name"`
	Binary string   `json:"binary"`
	Args   []string `json:"args"`
	Listen []string `json:"listen"`
}

// Plan is the reviewable change set. Server-side state (principals, grants,
// target configuration) is reconciled through the admin API at start and is
// listed for review.
type Plan struct {
	Activation                  string                 `json:"activation,omitempty"`
	ObservationStart            int64                  `json:"observation_start_unix,omitempty"`
	ObservationStore            string                 `json:"observation_store,omitempty"`
	DesiredCaptureFailurePolicy string                 `json:"desired_capture_failure_policy,omitempty"`
	CustodyRuntime              string                 `json:"custody_runtime,omitempty"`
	GroupRetention              *groupconfig.Config    `json:"group_retention,omitempty"`
	GroupRetentionClock         string                 `json:"group_retention_clock,omitempty"`
	Metadata                    *metadataconfig.Config `json:"metadata,omitempty"`
	Format                      string                 `json:"format"`
	Installation                string                 `json:"installation"`
	Mode                        string                 `json:"mode"`
	Profile                     string                 `json:"profile"`
	ProfileDigest               string                 `json:"profile_digest"`
	Binaries                    map[string]string      `json:"binaries"`
	Artifacts                   map[string]string      `json:"artifacts,omitempty"`
	// ComposeManifest is the generated manifest start runs, verbatim, so
	// the reviewed plan shows every service, privilege, mount and port.
	ComposeManifest json.RawMessage `json:"compose_manifest,omitempty"`
	// Edge (v2 profiles) is the edge posture the plan installs.
	Edge *EdgePlan `json:"edge,omitempty"`
	// Catalog is the catalog backend and its secret references.
	Catalog *CatalogPlan `json:"catalog"`
	// Archive (E03) is the archive and key provider references.
	Archive *ArchivePlan `json:"archive,omitempty"`
	// IncidentProtectionSeconds is the reviewed incident protection horizon.
	IncidentProtectionSeconds int64 `json:"incident_protection_seconds,omitempty"`
	// ReferenceProfile is the supported reference configuration the
	// profile declares and matches.
	ReferenceProfile string `json:"reference_profile,omitempty"`
	// Customer (E04) is the customer installation's reviewable posture.
	Customer    *CustomerPlan     `json:"customer,omitempty"`
	StateDir    string            `json:"state_dir"`
	Resources   []PlannedResource `json:"resources"`
	Processes   []PlannedProcess  `json:"processes"`
	Reconcile   []string          `json:"reconcile_at_start"`
	Unsupported []string          `json:"not_performed"`
	Digest      string            `json:"digest"`
}

func fileDigest(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

func (l Layout) dirs() []string {
	return []string{l.Root, filepath.Join(l.Root, "secrets"), l.SecretsPlatform, l.SecretsGateway, l.SecretsClients, l.Config, l.PlatformState, l.GatewayState, l.Logs, l.Run}
}

// files maps planned files to their desired content (nil = generated secret,
// created only if absent and never shown).
func (p *Profile) files() map[string][]byte {
	l := p.Layout()
	files := map[string][]byte{
		filepath.Join(l.SecretsPlatform, "platform.key"):       nil,
		filepath.Join(l.SecretsPlatform, "probe.key"):          nil,
		filepath.Join(l.SecretsPlatform, "admin.token.sha256"): nil,
		filepath.Join(l.SecretsGateway, "spool.key"):           nil,
		filepath.Join(l.SecretsGateway, "probe.key"):           nil,
		filepath.Join(l.SecretsClients, "admin.token"):         nil,
		filepath.Join(l.Config, "platform.json"):               renderJSON(p.PlatformConfig()),
		filepath.Join(l.Config, "gateway.json"):                renderJSON(p.GatewayConfig()),
	}
	if p.observing() {
		for _, path := range []string{
			filepath.Join(l.SecretsPlatform, "platform.key"), filepath.Join(l.SecretsPlatform, "probe.key"),
			filepath.Join(l.SecretsPlatform, "admin.token.sha256"), filepath.Join(l.SecretsGateway, "spool.key"),
			filepath.Join(l.SecretsGateway, "probe.key"), filepath.Join(l.SecretsClients, "admin.token"),
			filepath.Join(l.Config, "platform.json"),
		} {
			delete(files, path)
		}
		if collection, err := p.observationCollectionPlan(); err == nil {
			files[l.observationPlan()] = renderJSON(collection)
		}
	}
	if p.customer() {
		p.customerFiles(files)
	} else if p.Mode == ModeCompose {
		files[composeFile(p)] = renderComposeManifest(p)
	}
	if e := p.edge(); e != nil && e.Recovery.EmergencyKey {
		files[filepath.Join(l.SecretsPlatform, "emergency.key")] = nil
	}
	for _, g := range p.extraGateways() {
		files[l.gatewayConfig(g.Producer)] = renderJSON(p.extraGatewayConfig(g))
		files[filepath.Join(l.gatewaySecrets(g.Producer), "spool.key")] = nil
		files[filepath.Join(l.gatewaySecrets(g.Producer), "probe.key")] = nil
	}
	return files
}

// BuildPlan validates the profile and computes the plan against the current
// state, without changing anything.
func BuildPlan(p *Profile) (*Plan, error) {
	return buildPlan(p, true)
}

// Only capture publication after independent route verification can build
// the new posture while the old installation metadata still exists.
func buildPlan(p *Profile, checkActivation bool) (*Plan, error) {
	if err := p.Validate(); err != nil {
		return nil, err
	}
	plan := &Plan{CustodyRuntime: p.CustodyRuntime, Format: PlanFormat, Installation: p.Installation, Mode: p.Mode, Profile: p.Path(), ProfileDigest: p.Digest(),
		Binaries: map[string]string{}, StateDir: p.Layout().Root, Catalog: p.catalogPlan(), Archive: p.archivePlan(), Metadata: p.Metadata, GroupRetention: p.GroupRetention, IncidentProtectionSeconds: p.IncidentProtectionSeconds, ReferenceProfile: p.ReferenceProfile}
	if p.customer() {
		plan.Activation, plan.ObservationStart, plan.ObservationStore = p.activation, p.observationStart, p.observationStore
		if checkActivation {
			if err := p.checkActivationBinding(); err != nil {
				return nil, err
			}
		}
		if err := p.verifyObservingRelease(); err != nil {
			return nil, err
		}
	}
	if p.observing() {
		plan.DesiredCaptureFailurePolicy = p.Gateway.CaptureFailurePolicy
		plan.Catalog, plan.Archive = nil, nil
		if _, err := p.observationCollectionPlan(); err != nil {
			return nil, err
		}
	} else if p.GroupRetention != nil {
		plan.GroupRetentionClock = "sealed_after_durable_publication"
	}
	if p.Mode == ModeNative {
		for _, b := range Binaries {
			d, err := fileDigest(filepath.Join(p.Bins(), b))
			if err != nil {
				return nil, fmt.Errorf("binary %s: %w (run make build)", b, err)
			}
			plan.Binaries[b] = d
		}
	} else if p.customer() {
		artifacts, err := p.customerArtifactDigests()
		if err != nil {
			return nil, err
		}
		plan.Artifacts = artifacts
		if plan.ComposeManifest, err = renderCustomerRuntime(p); err != nil {
			return nil, err
		}
		if plan.Customer, err = p.customerPlan(); err != nil {
			return nil, err
		}
	} else {
		artifacts, err := composeArtifacts(p)
		if err != nil {
			return nil, err
		}
		plan.Artifacts = artifacts
		plan.ComposeManifest = renderComposeManifest(p)
	}
	if p.edge() != nil && !p.customer() {
		var tlsArtifacts map[string]string
		plan.Edge, tlsArtifacts = p.edgePlan()
		if len(tlsArtifacts) > 0 && plan.Artifacts == nil {
			plan.Artifacts = map[string]string{}
		}
		for k, v := range tlsArtifacts {
			plan.Artifacts[k] = v
		}
	}
	for _, d := range append(append(p.Layout().dirs(), p.extraDirs()...), p.customerDirList()...) {
		action := "create"
		if info, err := os.Stat(d); err == nil {
			if !info.IsDir() {
				return nil, fmt.Errorf("%s exists and is not a directory", d)
			}
			action = "keep"
		}
		plan.Resources = append(plan.Resources, PlannedResource{Kind: "dir", Path: d, Action: action})
	}
	files := p.files()
	paths := make([]string, 0, len(files))
	for path := range files {
		paths = append(paths, path)
	}
	sort.Strings(paths)
	for _, path := range paths {
		want := files[path]
		kind := "secret"
		if want != nil {
			kind = "config"
		}
		action := "create"
		if have, err := os.ReadFile(path); err == nil {
			action = "keep"
			if want != nil && !bytes.Equal(have, want) {
				action = "update"
			}
		}
		plan.Resources = append(plan.Resources, PlannedResource{Kind: kind, Path: path, Action: action})
	}
	a := p.Addresses()
	if p.Mode == ModeNative {
		l := p.Layout()
		plan.Processes = []PlannedProcess{
			{Name: "platform", Binary: filepath.Join(p.Bins(), "sentry-platform"), Args: []string{"serve", "-config", filepath.Join(l.Config, "platform.json")}, Listen: []string{a.PlatformListen}},
			{Name: "fixture", Binary: filepath.Join(p.Bins(), "sentry-fixture"), Args: []string{"serve", "-listen", a.FixtureListen, "-introspection-listen", a.IntrospectListen}, Listen: []string{a.FixtureListen, a.IntrospectListen}},
			{Name: "gateway", Binary: filepath.Join(p.Bins(), "sentry-gateway"), Args: []string{"serve", "-config", filepath.Join(l.Config, "gateway.json")}, Listen: []string{a.GatewayListen}},
		}
		plan.Processes = append(plan.Processes, p.edgeProcesses()...)
	} else if p.customer() {
		plan.Processes = p.customerProcesses()
	} else {
		plan.Processes = []PlannedProcess{{Name: "compose", Binary: "docker", Args: []string{"compose", "--project-name", p.composeProject(), "-f", composeFile(p), "--env-file", os.DevNull, "up", "-d", "--build"}, Listen: []string{p.Platform.Listen, p.Gateway.Listen, p.Fixture.IntrospectionListen}}}
	}
	plan.Reconcile = []string{
		"principal " + p.Gateway.Producer + "-producer (producer, target " + p.Target.ID + ")",
		"principal " + p.Gateway.Producer + "-executor (executor, target " + p.Target.ID + ")",
	}
	for _, g := range p.extraGateways() {
		plan.Reconcile = append(plan.Reconcile, "principal "+g.Producer+"-producer (producer, target "+p.Target.ID+")", "principal "+g.Producer+"-executor (executor, target "+p.Target.ID+")")
	}
	plan.Reconcile = append(plan.Reconcile, "target configuration "+p.Target.ID)
	if len(p.extraGateways()) > 0 {
		plan.Reconcile = append(plan.Reconcile, "gateway membership of "+p.Target.ID+" (every gateway of the profile)")
	}
	for _, c := range p.Clients {
		item := "principal " + c.Name + " (" + c.Role + ")"
		if c.Grant != nil {
			item += " with standing grant [" + strings.Join(c.Grant.Capabilities, ",") + "]"
		}
		plan.Reconcile = append(plan.Reconcile, item)
	}
	if p.observing() {
		plan.Reconcile = []string{"private observation minute collection; capture and agent authority disabled"}
	}
	plan.Unsupported = []string{"no host firewall, systemd, DNS, certificate or cloud changes", "no changes to other Docker networks or containers", "no Kubernetes resources"}
	if p.customer() {
		plan.Unsupported = append(plan.Unsupported, "no ACME or certificate issuance (tls.source files is the operator's certificate; local_ca is a labeled local test CA)",
			"HTTP/3, h2c, IPv6, rootless Docker and Docker Desktop are not part of the preview", "no application image or source change; application Compose files change only through an approved change plan",
			"no automatic traffic restoration: the restoration path opens only under an operator activation")
	} else if p.edge() != nil {
		plan.Unsupported = append(plan.Unsupported, "no ACME or certificate management (local_ca is a local test CA)", "HTTP/3, h2c and IPv6 are not offered or qualified",
			"proxy fixtures are simulations; no provider load balancer, CDN or ingress is configured")
	}
	plan.Digest = planDigest(plan)
	return plan, nil
}

func planDigest(p *Plan) string {
	c := *p
	c.Digest = ""
	data, _ := json.Marshal(c)
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

// Owned is the ownership manifest: what drostctl created and may manage.
type Owned struct {
	Activation       string            `json:"activation,omitempty"`
	ObservationStart int64             `json:"observation_start_unix,omitempty"`
	ObservationStore string            `json:"observation_store,omitempty"`
	Format           string            `json:"format"`
	Installation     string            `json:"installation"`
	Mode             string            `json:"mode"`
	ProfileDigest    string            `json:"profile_digest"`
	PlanDigest       string            `json:"plan_digest"`
	AppliedAt        time.Time         `json:"applied_at"`
	Binaries         map[string]string `json:"binaries"`
	Artifacts        map[string]string `json:"artifacts,omitempty"`
	Created          []PlannedResource `json:"created"`
	Principals       map[string]string `json:"principals,omitempty"`
	Grants           map[string]string `json:"grants,omitempty"`
}

func ownedPath(l Layout) string { return filepath.Join(l.Root, "owned.json") }

// LoadOwned reads the ownership manifest.
func LoadOwned(p *Profile) (*Owned, error) {
	data, err := os.ReadFile(ownedPath(p.Layout()))
	if err != nil {
		return nil, fmt.Errorf("no ownership manifest (run drostctl local apply first): %w", err)
	}
	var o Owned
	return &o, json.Unmarshal(data, &o)
}

func saveOwned(p *Profile, o *Owned) error {
	return writeFile(ownedPath(p.Layout()), renderJSON(o), 0o600, true)
}

func writeFile(path string, data []byte, mode os.FileMode, overwrite bool) error {
	flags := os.O_CREATE | os.O_WRONLY | os.O_TRUNC
	if !overwrite {
		flags = os.O_CREATE | os.O_WRONLY | os.O_EXCL
	}
	tmp := path
	if overwrite {
		tmp = path + ".tmp"
	}
	f, err := os.OpenFile(tmp, flags, mode)
	if err != nil {
		return err
	}
	_, werr := f.Write(data)
	serr := f.Sync()
	cerr := f.Close()
	if err := errors.Join(werr, serr, cerr); err != nil {
		os.Remove(tmp)
		return err
	}
	if overwrite {
		if err := os.Rename(tmp, path); err != nil {
			return err
		}
	}
	return durable.SyncDirs([]string{filepath.Dir(path)})
}

// ErrPlanDrift means the state changed since the plan was reviewed.
var ErrPlanDrift = errors.New("plan does not match the current profile, executable artifacts or state; review a fresh plan")

// Apply creates the planned local resources. It refuses a plan whose digest
// no longer matches, never overwrites keys or tokens, and records everything
// it creates in the ownership manifest.
func Apply(p *Profile, reviewed *Plan, out io.Writer) (*Plan, error) {
	unlock, err := lockProfileOperation(p)
	if err != nil {
		return nil, err
	}
	defer unlock()
	return applyProfile(p, reviewed, out)
}
func applyProfile(p *Profile, reviewed *Plan, out io.Writer) (*Plan, error) {
	plan, err := BuildPlan(p)
	if err != nil {
		return nil, err
	}
	if reviewed != nil && reviewed.Digest != plan.Digest {
		u, err := loadCatalogUpgrade(p)
		if err != nil {
			return nil, err
		}
		// Only an unfinished catalog upgrade can be resumed under its own
		// reviewed plan. Once it completed, that plan is as stale as any
		// other and is refused as drift.
		resume := p.Mode == ModeNative && u != nil && u.Phase != "complete" && u.PlanDigest == reviewed.Digest && u.ProfileDigest == p.Digest() && reviewed.ProfileDigest == p.Digest() && bytes.Equal(renderJSON(reviewed.Binaries), renderJSON(plan.Binaries)) && bytes.Equal(renderJSON(reviewed.Artifacts), renderJSON(plan.Artifacts))
		if !resume {
			return nil, ErrPlanDrift
		}
	}
	if !p.observing() {
		if err := errors.Join(p.catalogPreflight(), p.archivePreflight()); err != nil {
			return nil, fmt.Errorf("%w (nothing was changed)", err)
		}
	}
	candidate := ""
	if p.Mode == ModeNative {
		candidate, err = p.pinPlatform(plan.Binaries["sentry-platform"])
		if err != nil {
			return nil, err
		}
	}
	if p.Mode == ModeNative {
		checks := []struct {
			bin string
			cfg map[string]any
		}{{"sentry-platform", p.PlatformConfig()}, {"sentry-gateway", p.GatewayConfig()}}
		for _, g := range p.extraGateways() {
			checks = append(checks, struct {
				bin string
				cfg map[string]any
			}{"sentry-gateway", p.extraGatewayConfig(g)})
		}
		for _, check := range checks {
			tmp, err := os.CreateTemp("", "drostctl-check-*.json")
			if err != nil {
				return nil, err
			}
			cfg := check.cfg
			tmp.Write(renderJSON(cfg))
			tmp.Close()
			executable := filepath.Join(p.Bins(), check.bin)
			if check.bin == "sentry-platform" {
				executable = candidate
			}
			cmd := exec.Command(executable, "check-config", "-config", tmp.Name())
			msg, err := cmd.CombinedOutput()
			os.Remove(tmp.Name())
			if err != nil {
				return nil, fmt.Errorf("%s rejected its generated configuration (nothing was changed): %s", check.bin, strings.TrimSpace(string(msg)))
			}
		}
	}
	owned, err := LoadOwned(p)
	if err != nil {
		owned = &Owned{Format: OwnedFormat, Installation: p.Installation, Mode: p.Mode, Principals: map[string]string{}, Grants: map[string]string{}}
	}
	l := p.Layout()
	created := func(kind, path string) {
		owned.Created = append(owned.Created, PlannedResource{Kind: kind, Path: path, Action: "create"})
		fmt.Fprintf(out, "  created %s %s\n", kind, path)
	}
	for _, d := range append(append(l.dirs(), p.extraDirs()...), p.customerDirList()...) {
		if _, err := os.Stat(d); errors.Is(err, os.ErrNotExist) {
			if err := os.MkdirAll(d, 0o700); err != nil {
				return nil, err
			}
			created("dir", d)
		}
		if err := os.Chmod(d, 0o700); err != nil {
			return nil, err
		}
	}
	if !p.observing() {
		if err := p.prepareActiveKeys(created); err != nil {
			return nil, err
		}
	}
	if p.customer() {
		if err := p.applyCustomer(created); err != nil {
			return nil, err
		}
	} else if err := p.applyEdge(created); err != nil {
		return nil, err
	}
	if !p.observing() {
		if err := p.prepareAdminCredential(created); err != nil {
			return nil, err
		}
	}
	for path, want := range p.files() {
		if want == nil {
			continue
		}
		have, err := os.ReadFile(path)
		if err == nil && bytes.Equal(have, want) {
			continue
		}
		if err := writeFile(path, want, 0o600, true); err != nil {
			return nil, err
		}
		if err != nil {
			created("config", path)
		} else {
			fmt.Fprintf(out, "  updated config %s\n", path)
		}
	}
	if !p.observing() {
		if err := p.prepareArchive(out, candidate); err != nil {
			return nil, err
		}
		if err := p.migrateCatalog(out, candidate, func() string {
			if reviewed != nil {
				return reviewed.Digest
			}
			return plan.Digest
		}()); err != nil {
			return nil, err
		}
	}
	if p.edge() != nil || p.customer() {
		// Generated TLS material now exists: record its digests, so a later
		// change to it is drift.
		if plan, err = BuildPlan(p); err != nil {
			return nil, err
		}
	}
	owned.Activation, owned.ObservationStart, owned.ObservationStore = p.activation, p.observationStart, p.observationStore
	owned.ProfileDigest, owned.PlanDigest, owned.AppliedAt, owned.Binaries, owned.Artifacts, owned.Mode = p.Digest(), plan.Digest, time.Now().UTC(), plan.Binaries, plan.Artifacts, p.Mode
	if err := writeFile(filepath.Join(l.Root, "plan.json"), renderJSON(plan), 0o600, true); err != nil {
		return nil, err
	}
	if err := saveOwned(p, owned); err != nil {
		return nil, err
	}
	if p.Mode == ModeNative && p.postgres() != nil {
		if err := p.finishNativeUpgrade(plan, out); err != nil {
			return nil, err
		}
	}
	return plan, nil
}

func (p *Profile) prepareActiveKeys(created func(kind, path string)) error {
	l := p.Layout()
	if err := p.preparePostgres(created); err != nil {
		return err
	}
	keys := []struct{ path, purpose string }{
		{filepath.Join(l.SecretsPlatform, "platform.key"), "platform-evidence"},
		{filepath.Join(l.SecretsGateway, "spool.key"), "gateway-spool"},
		{filepath.Join(l.SecretsPlatform, "probe.key"), "verification-probe"},
	}
	if e := p.edge(); e != nil && e.Recovery.EmergencyKey {
		keys = append(keys, struct{ path, purpose string }{filepath.Join(l.SecretsPlatform, "emergency.key"), "emergency-activation"})
	}
	for _, g := range p.extraGateways() {
		keys = append(keys, struct{ path, purpose string }{filepath.Join(l.gatewaySecrets(g.Producer), "spool.key"), "gateway-spool"})
	}
	// Local archive and preservation key rings: the first key of a ring
	// that has none (rotation adds the next one; none is ever replaced).
	for _, ring := range p.localRings() {
		if entries, _ := filepath.Glob(filepath.Join(ring, "archive-*.key")); len(entries) == 0 {
			if err := os.MkdirAll(ring, 0o700); err != nil {
				return err
			}
			keys = append(keys, struct{ path, purpose string }{filepath.Join(ring, "archive-1.key"), "archive-key-ring"})
		}
	}
	for _, k := range keys {
		if _, err := os.Stat(k.path); errors.Is(err, os.ErrNotExist) {
			if _, err := seal.GenerateKeyFile(k.path, k.purpose); err != nil {
				return err
			}
			created("key", k.path)
		}
	}
	probeSrc := filepath.Join(l.SecretsPlatform, "probe.key")
	srcData, err := os.ReadFile(probeSrc)
	if err != nil {
		return err
	}
	probeDsts := []string{filepath.Join(l.SecretsGateway, "probe.key")}
	for _, g := range p.extraGateways() {
		probeDsts = append(probeDsts, filepath.Join(l.gatewaySecrets(g.Producer), "probe.key"))
	}
	for _, probeDst := range probeDsts {
		if dstData, err := os.ReadFile(probeDst); err == nil {
			if !bytes.Equal(srcData, dstData) {
				return errors.New("platform and gateway probe keys differ; refusing to overwrite either")
			}
		} else {
			if err := writeFile(probeDst, srcData, 0o600, false); err != nil {
				return err
			}
			created("key", probeDst)
		}
	}
	return nil
}

func (p *Profile) prepareAdminCredential(created func(kind, path string)) error {
	l := p.Layout()
	adminToken := filepath.Join(l.SecretsClients, "admin.token")
	adminDigest := filepath.Join(l.SecretsPlatform, "admin.token.sha256")
	if _, err := os.Stat(adminToken); errors.Is(err, os.ErrNotExist) {
		token, digest := credential.NewToken("admin")
		if err := writeFile(adminToken, []byte(token+"\n"), 0o600, false); err != nil {
			return err
		}
		created("credential", adminToken)
		if err := writeFile(adminDigest, []byte(digest+"\n"), 0o600, true); err != nil {
			return err
		}
		created("credential-digest", adminDigest)
	} else if _, err := os.Stat(adminDigest); errors.Is(err, os.ErrNotExist) {
		data, _ := os.ReadFile(adminToken)
		if err := writeFile(adminDigest, []byte(credential.Digest(strings.TrimSpace(string(data)))+"\n"), 0o600, false); err != nil {
			return err
		}
		created("credential-digest", adminDigest)
	}
	return nil
}

func port(addr string) string {
	_, p, _ := net.SplitHostPort(addr)
	return p
}
