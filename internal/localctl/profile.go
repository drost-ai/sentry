// Package localctl implements drostctl's local profile lifecycle: validate a
// profile, compute a reviewable plan, apply it (local files only, refusing
// drift), start and stop owned processes, reconcile platform-side principals,
// grants and target configuration through the admin API, and verify the
// running foundation end to end.
//
// drostctl never opens the platform catalog or gateway spool; it links
// neither package (enforced by internal/architecture). It only mutates
// resources it created and records in the ownership manifest.
package localctl

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/drost-ai/sentry/internal/adapters"
	"github.com/drost-ai/sentry/internal/contract"
	"github.com/drost-ai/sentry/internal/groupconfig"
	"github.com/drost-ai/sentry/internal/metadataconfig"
)

// ProfileFormat identifies a local profile.
const ProfileFormat = "drost.sentry.local-profile.v1"

// Modes.
const (
	ModeNative  = "native"
	ModeCompose = "compose"
)

// Profile is the operator's declared local installation.
type Profile struct {
	activation               string
	observationStart         int64
	observationStore         string
	previousObservationStore string
	captureCompose           string
	CustodyRuntime           string                 `json:"custody_runtime,omitempty"`
	GroupRetention           *groupconfig.Config    `json:"group_retention,omitempty"`
	Metadata                 *metadataconfig.Config `json:"metadata,omitempty"`
	Format                   string                 `json:"format"`
	Installation             string                 `json:"installation"`
	Mode                     string                 `json:"mode"`
	StateDir                 string                 `json:"state_dir"`
	BinDirPath               string                 `json:"bin_dir,omitempty"`
	Platform                 PlatformProfile        `json:"platform"`
	Fixture                  FixtureProfile         `json:"fixture"`
	Gateway                  GatewayProfile         `json:"gateway"`
	Target                   TargetProfile          `json:"target"`
	Clients                  []ClientProfile        `json:"clients"`
	// Edge (v2 profiles) declares the E02 edge profile.
	Edge *EdgeProfile `json:"edge,omitempty"`
	// IncidentProtectionSeconds is the platform's incident protection
	// horizon (platform.Config.IncidentProtectionSeconds): how long each
	// incident claim on cited evidence lasts. Empty keeps claims until they
	// are released otherwise. The reference profile qualifies 3600 with a
	// protection budget of 2,048 records and 128 MiB.
	IncidentProtectionSeconds int64 `json:"incident_protection_seconds,omitempty"`
	// ReferenceProfile declares that this installation runs a supported
	// reference configuration (internal/refprofile, deploy/reference/): the
	// profile still states every setting, and drostctl refuses one that
	// differs from the configuration the name was qualified with.
	ReferenceProfile string `json:"reference_profile,omitempty"`
	// Catalog (E03) selects the catalog backend (default bbolt).
	Catalog *CatalogProfile `json:"catalog,omitempty"`
	// Archive (E03) enables archival and preservation.
	Archive *ArchiveProfile `json:"archive,omitempty"`
	// Customer (E04) is the customer Compose preview profile this profile
	// was mapped from (see customer.go); nil for local profiles.
	Customer *CustomerProfile `json:"-"`

	path           string
	customerDigest string
	adapter        *adapters.Adapter
	rel            *customerRelease
	relErr         error
}

// PlatformProfile configures the platform listener (host-visible address).
type PlatformProfile struct {
	Listen string `json:"listen"`
}

// FixtureProfile configures the harmless upstream.
type FixtureProfile struct {
	Listen              string `json:"listen"`
	IntrospectionListen string `json:"introspection_listen"`
}

// GatewayProfile configures the capture gateway.
type GatewayProfile struct {
	QualificationPeaks   bool            `json:"qualification_peaks,omitempty"`
	Producer             string          `json:"producer"`
	Listen               string          `json:"listen"`
	CaptureFailurePolicy string          `json:"capture_failure_policy"`
	Limits               json.RawMessage `json:"limits,omitempty"`
}

// TargetProfile is the platform-owned target configuration to install.
type TargetProfile struct {
	ID               string                  `json:"id"`
	Routes           []contract.RouteDef     `json:"routes"`
	ProtectedRoutes  []contract.RouteDef     `json:"protected_routes"`
	ProtectedMethods []string                `json:"protected_methods,omitempty"`
	SafeValueHeaders []string                `json:"safe_value_headers,omitempty"`
	Limits           contract.TargetLimits   `json:"limits"`
	Samples          []contract.CanarySample `json:"samples"`
}

// ClientProfile is a reader or defender principal and its standing grant.
type ClientProfile struct {
	Name  string        `json:"name"`
	Role  string        `json:"role"`
	Grant *GrantProfile `json:"grant,omitempty"`
}

// GrantProfile is the grant to delegate (targets default to the profile's).
type GrantProfile struct {
	Capabilities []string                  `json:"capabilities"`
	Modes        []string                  `json:"modes,omitempty"`
	Constraints  contract.GrantConstraints `json:"constraints"`
}

// LoadProfile reads a profile strictly: unknown fields fail.
func LoadProfile(path string) (*Profile, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var head struct {
		Format string `json:"format"`
	}
	if json.Unmarshal(data, &head) == nil && head.Format == CustomerProfileFormat {
		abs, err := filepath.Abs(path)
		if err != nil {
			return nil, err
		}
		return loadCustomerProfile(data, abs)
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	var p Profile
	if err := dec.Decode(&p); err != nil {
		return nil, fmt.Errorf("profile: %w", err)
	}
	abs, err := filepath.Abs(path)
	if err != nil {
		return nil, err
	}
	p.path = abs
	return &p, nil
}

// Dir is the directory containing the profile.
func (p *Profile) Dir() string { return filepath.Dir(p.path) }

// Path is the profile's absolute path.
func (p *Profile) Path() string { return p.path }

// Digest identifies the profile content (a customer profile by its exact
// bytes).
func (p *Profile) Digest() string {
	if p.Customer != nil {
		return p.customerDigest
	}
	data, _ := json.Marshal(p)
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

// Resolve resolves a profile-relative path.
func (p *Profile) Resolve(rel string) string {
	if filepath.IsAbs(rel) {
		return rel
	}
	return filepath.Join(p.Dir(), rel)
}

func loopbackListen(name, addr string) error {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return fmt.Errorf("%s: %w", name, err)
	}
	n, err := strconv.Atoi(port)
	if err != nil || n < 1024 || n > 65535 {
		return fmt.Errorf("%s port must be within 1024-65535", name)
	}
	ip := net.ParseIP(host)
	if host != "localhost" && (ip == nil || !ip.IsLoopback()) {
		return fmt.Errorf("%s must bind a loopback address in the local profile (got %q)", name, host)
	}
	return nil
}

// Validate checks the profile before anything is created. Every failure is
// reported before mutation.
func (p *Profile) Validate() error {
	var errs []error
	errs = append(errs, p.validateCustodyRuntime())
	if p.GroupRetention != nil {
		errs = append(errs, p.GroupRetention.Validate())
	}
	// The platform's own rule (platform.Config.Validate), checked here so a
	// profile it would refuse fails before anything is created.
	if s := p.IncidentProtectionSeconds; s != 0 {
		if s < 60 || s > 3650*86400 {
			errs = append(errs, errors.New("incident_protection_seconds must be between 60 seconds and 3650 days"))
		}
		if p.GroupRetention == nil {
			errs = append(errs, errors.New("incident_protection_seconds applies only with group_retention"))
		}
	}
	errs = append(errs, p.validateReferenceProfile())
	if p.Metadata != nil {
		errs = append(errs, p.Metadata.Validate())
		j := p.Metadata.Journal
		if j.HardCapBytes > 0 && j.RetainBytes == 0 && j.RetainSeconds == 0 {
			errs = append(errs, errors.New("journal admission cap in a profile requires an age or byte horizon"))
		}
	}
	if p.Customer != nil {
		errs = append(errs, p.validateCustomer()...)
		errs = append(errs, p.validateCatalog()...)
		errs = append(errs, p.validateArchive()...)
		errs = append(errs, p.validateTargetAndClients()...)
		return errors.Join(errs...)
	}
	switch {
	case p.Format == ProfileFormatV2:
		errs = append(errs, p.validateEdge()...)
	case p.Format != ProfileFormat:
		errs = append(errs, fmt.Errorf("format must be %s or %s", ProfileFormat, ProfileFormatV2))
	case p.Edge != nil:
		errs = append(errs, fmt.Errorf("an edge section needs format %s", ProfileFormatV2))
	}
	if !contract.ValidName(p.Installation) {
		errs = append(errs, errors.New("installation must match the name grammar"))
	}
	if p.Mode != ModeNative && p.Mode != ModeCompose {
		errs = append(errs, errors.New("mode must be native or compose"))
	}
	if p.StateDir == "" || filepath.IsAbs(p.StateDir) || strings.Contains(filepath.Clean(p.StateDir), "..") {
		errs = append(errs, errors.New("state_dir must be a relative path inside the profile directory"))
	}
	listens := map[string]string{"platform.listen": p.Platform.Listen, "gateway.listen": p.Gateway.Listen,
		"fixture.listen": p.Fixture.Listen, "fixture.introspection_listen": p.Fixture.IntrospectionListen}
	seen := map[string]string{}
	for name, addr := range listens {
		if err := loopbackListen(name, addr); err != nil {
			errs = append(errs, err)
			continue
		}
		if other, dup := seen[addr]; dup {
			errs = append(errs, fmt.Errorf("%s and %s use the same address %s", name, other, addr))
		}
		seen[addr] = name
	}
	if !contract.ValidName(p.Gateway.Producer) {
		errs = append(errs, errors.New("gateway.producer must match the name grammar"))
	}
	if p.Gateway.CaptureFailurePolicy != contract.CaptureAvailabilityPreferred && p.Gateway.CaptureFailurePolicy != contract.CaptureEvidenceRequired {
		errs = append(errs, errors.New("gateway.capture_failure_policy must be availability_preferred or evidence_required"))
	}
	errs = append(errs, p.validateCatalog()...)
	errs = append(errs, p.validateArchive()...)
	errs = append(errs, p.validateTargetAndClients()...)
	return errors.Join(errs...)
}

// validateTargetAndClients checks the target configuration and the client
// principals and grants.
func (p *Profile) validateTargetAndClients() []error {
	var errs []error
	cfg := p.TargetConfig("")
	if err := contract.ValidateDocument(cfg); len(err) > 0 {
		errs = append(errs, fmt.Errorf("target: %v", err))
	} else if err := cfg.Validate(); err != nil {
		errs = append(errs, fmt.Errorf("target: %w", err))
	}
	names := map[string]bool{}
	for _, c := range p.Clients {
		if !contract.ValidName(c.Name) || names[c.Name] {
			errs = append(errs, fmt.Errorf("client name %q is invalid or duplicated", c.Name))
		}
		names[c.Name] = true
		if c.Role != contract.RoleReader && c.Role != contract.RoleDefender && c.Role != contract.RoleCustodian {
			errs = append(errs, fmt.Errorf("client %s role must be reader, defender or custodian", c.Name))
		}
		if c.Grant != nil {
			spec := p.GrantSpec(c, "pr_aaaaaaaaaaaaaaaaaaaaaaaaaa")
			if v := contract.ValidateDocument(spec); len(v) > 0 {
				errs = append(errs, fmt.Errorf("client %s grant: %v", c.Name, v))
			} else if err := spec.Validate(c.Role); err != nil {
				errs = append(errs, fmt.Errorf("client %s grant: %w", c.Name, err))
			}
		}
	}
	return errs
}

// TargetConfig renders the target configuration for the platform. probeURL
// is the gateway address as seen from the platform.
func (p *Profile) TargetConfig(probeURL string) contract.TargetConfig {
	t := p.Target
	cfg := contract.TargetConfig{
		Format: contract.FormatTargetConfig, Target: t.ID, Routes: t.Routes, ProtectedRoutes: t.ProtectedRoutes,
		ProtectedMethods: t.ProtectedMethods, SafeValueHeaders: t.SafeValueHeaders, Limits: t.Limits, Samples: t.Samples,
		ProbeBaseURL: probeURL, CaptureFailure: p.Gateway.CaptureFailurePolicy,
	}
	if cfg.Routes == nil {
		cfg.Routes = []contract.RouteDef{}
	}
	if cfg.ProtectedRoutes == nil {
		cfg.ProtectedRoutes = []contract.RouteDef{}
	}
	if cfg.Samples == nil {
		cfg.Samples = []contract.CanarySample{}
	}
	p.targetEdge(&cfg)
	return cfg
}

// GrantSpec renders a client's standing grant.
func (p *Profile) GrantSpec(c ClientProfile, principalID string) contract.GrantSpec {
	return contract.GrantSpec{Principal: principalID, Targets: []string{p.Target.ID}, Capabilities: c.Grant.Capabilities, Modes: c.Grant.Modes,
		Constraints: c.Grant.Constraints, Note: "drostctl:" + c.Name}
}
