// Package preview holds the frozen customer Compose preview contract: the
// supported profile, platforms, capabilities, qualification applications,
// installation budgets and the evidence ledger format. The contract is
// data (contract.json) so drostctl, tests and the qualification tooling
// read the same claims; docs/preview-contract.md renders it for people.
package preview

import (
	"bytes"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

// Format identifies the preview contract document.
const Format = "drost.sentry.preview-contract.v1"

// LedgerFormat identifies an installation time/effort ledger.
const LedgerFormat = "drost.sentry.install-ledger.v1"

//go:embed contract.json
var contractJSON []byte

// Scope values for capabilities, topologies and storage options.
const (
	// ScopePreview is inside the customer preview's supported scope. A
	// preview claim still needs its qualification evidence before the
	// candidate is accepted.
	ScopePreview = "preview"
	// ScopeEvaluation exists for local evaluation profiles only.
	ScopeEvaluation = "evaluation"
	// ScopeUnqualified has code but is neither qualified nor offered.
	ScopeUnqualified = "unqualified"
	// ScopeUnavailable is absent; requests for it fail.
	ScopeUnavailable = "unavailable"
)

// Contract is the decoded preview contract.
type Contract struct {
	Format            string           `json:"format"`
	ContractVersion   string           `json:"contract_version"`
	FrozenOn          string           `json:"frozen_on"`
	Baseline          Baseline         `json:"baseline"`
	Profile           Profile          `json:"profile"`
	HostClasses       []HostClass      `json:"host_classes"`
	Platforms         []Platform       `json:"platforms"`
	Capacity          Capacity         `json:"capacity"`
	Capabilities      []Capability     `json:"capabilities"`
	Topologies        []Topology       `json:"topologies"`
	Protocols         Protocols        `json:"protocols"`
	Storage           []StorageOption  `json:"storage"`
	CapturePolicy     CapturePolicy    `json:"capture_policy"`
	Ownership         []OwnershipClass `json:"ownership"`
	Applications      []Application    `json:"applications"`
	RequiredBehaviors []string         `json:"required_behaviors"`
	Budgets           Budgets          `json:"budgets"`
	Prerequisites     []string         `json:"prerequisites"`
	Ledger            LedgerSpec       `json:"ledger"`
	SeparateGates     []Gate           `json:"separate_gates"`
}

// Baseline names the published code the contract was frozen against.
type Baseline struct {
	Commit    string `json:"commit"`
	E03Status string `json:"e03_status"`
}

// Profile summarizes the single-host reference profile and its limits.
type Profile struct {
	ID                    string `json:"id"`
	Summary               string `json:"summary"`
	Hosts                 int    `json:"hosts"`
	ControlPlaneInstances int    `json:"control_plane_instances"`
	HostFailure           string `json:"host_failure"`
	DockerTrust           string `json:"docker_trust"`
}

// HostClass is a kind of environment a run can execute on. Only classes
// with SupportClaim can back a customer support claim.
type HostClass struct {
	ID              string `json:"id"`
	Description     string `json:"description"`
	RuntimeEvidence bool   `json:"runtime_evidence"`
	SupportClaim    bool   `json:"support_claim"`
}

// VersionRange is a half-open [Min, Below) range of dotted versions.
type VersionRange struct {
	Min   string `json:"min"`
	Below string `json:"below"`
}

// Platform is an eligible operating system/architecture combination.
type Platform struct {
	ID                  string       `json:"id"`
	Role                string       `json:"role"`
	OS                  string       `json:"os"`
	Arch                string       `json:"arch"`
	KernelMin           string       `json:"kernel_min"`
	DockerEngine        VersionRange `json:"docker_engine"`
	Compose             VersionRange `json:"compose"`
	DockerMode          string       `json:"docker_mode"`
	Cgroup              string       `json:"cgroup"`
	StorageDrivers      []string     `json:"storage_drivers"`
	AddressFamily       string       `json:"address_family"`
	EligibleHostClasses []string     `json:"eligible_host_classes"`
	Distributions       string       `json:"distributions"`
}

// Capacity is the minimum and recommended host capacity.
type Capacity struct {
	MinCPUs              int    `json:"min_cpus"`
	MinMemoryMiB         int    `json:"min_memory_mib"`
	MinFreeDiskGiB       int    `json:"min_free_disk_gib"`
	RecommendedCPUs      int    `json:"recommended_cpus"`
	RecommendedMemoryMiB int    `json:"recommended_memory_mib"`
	Note                 string `json:"note"`
}

// Capability is one claim of the preview. PlatformCapability, when set,
// names the platform capability (GET /v1/capabilities) whose status must
// agree with Scope. Pending marks a preview claim whose implementing ticket
// has not landed yet; the final qualification requires none to remain.
type Capability struct {
	ID                 string `json:"id"`
	Area               string `json:"area"`
	Scope              string `json:"scope"`
	Ticket             string `json:"ticket,omitempty"`
	PlatformCapability string `json:"platform_capability,omitempty"`
	Pending            bool   `json:"pending,omitempty"`
	Note               string `json:"note"`
}

// Topology is one traffic path and how it resolves client identity.
type Topology struct {
	ID             string   `json:"id"`
	Scope          string   `json:"scope"`
	Path           []string `json:"path"`
	ClientIdentity string   `json:"client_identity"`
	Perimeter      string   `json:"perimeter"`
}

// Protocols lists client-facing protocol support.
type Protocols struct {
	ClientSide  []string `json:"client_side"`
	Unavailable []string `json:"unavailable"`
	TLS         struct {
		Termination  string   `json:"termination"`
		MinVersions  []string `json:"min_versions"`
		ClientAuth   []string `json:"client_auth"`
		Certificates string   `json:"certificates"`
	} `json:"tls"`
}

// StorageOption is a catalog or archive choice.
type StorageOption struct {
	ID    string `json:"id"`
	Scope string `json:"scope"`
	Owner string `json:"owner"`
	Image string `json:"image,omitempty"`
	Note  string `json:"note"`
}

// CapturePolicy records that the capture-failure policy is an explicit
// operator choice.
type CapturePolicy struct {
	RequiredChoice bool     `json:"required_choice"`
	Values         []string `json:"values"`
	Note           string   `json:"note"`
}

// OwnershipClass is one configuration/customization ownership class.
type OwnershipClass struct {
	Class    string `json:"class"`
	Examples string `json:"examples"`
	Method   string `json:"method"`
}

// Application is a pinned, unmodified upstream qualification application.
type Application struct {
	ID              string            `json:"id"`
	Name            string            `json:"name"`
	Project         string            `json:"project"`
	Release         string            `json:"release"`
	ReleasedOn      string            `json:"released_on"`
	Image           string            `json:"image"`
	IndexDigest     string            `json:"index_digest"`
	PlatformDigests map[string]string `json:"platform_digests"`
	License         string            `json:"license"`
	LicenseReview   string            `json:"license_review"`
	Acquisition     string            `json:"acquisition"`
	Modified        bool              `json:"modified"`
	ServicePort     int               `json:"service_port"`
	Behaviors       []string          `json:"behaviors"`
	Exercise        string            `json:"exercise"`
	Example         string            `json:"example"`
}

// ImageRef is the pinned reference: repository:tag@index-digest.
func (a Application) ImageRef() string { return a.Image + "@" + a.IndexDigest }

// Budgets are the frozen installation usability budgets.
type Budgets struct {
	ReadyToVerifiedActionMaxSeconds   int    `json:"ready_to_verified_action_max_seconds"`
	ActiveHumanMaxSeconds             int    `json:"active_human_max_seconds"`
	IndependentFreshInstallsRequired  int    `json:"independent_fresh_installs_required"`
	ApplicationsCoveredRequired       int    `json:"applications_covered_required"`
	CoreSourceEditsAllowed            int    `json:"core_source_edits_allowed"`
	UndocumentedPrivilegedCmdsAllowed int    `json:"undocumented_privileged_commands_allowed"`
	BuilderInterventionsAllowed       int    `json:"builder_interventions_allowed"`
	ClockStarts                       string `json:"clock_starts"`
	ClockStops                        string `json:"clock_stops"`
	ExcludedWaitsReported             bool   `json:"excluded_waits_reported"`
	Relaxation                        string `json:"relaxation"`
	BuilderRehearsals                 string `json:"builder_rehearsals"`
}

// LedgerSpec fixes the fields every installation run must record.
type LedgerSpec struct {
	Format         string   `json:"format"`
	RequiredFields []string `json:"required_fields"`
	RunClasses     []string `json:"run_classes"`
	PhaseKinds     []string `json:"phase_kinds"`
	Phases         []string `json:"phases"`
}

// Gate is a separately owned proof the preview does not claim.
type Gate struct {
	ID     string `json:"id"`
	Owner  string `json:"owner"`
	Status string `json:"status"`
	Note   string `json:"note"`
}

// Raw returns the embedded contract bytes exactly as frozen.
func Raw() []byte { return append([]byte(nil), contractJSON...) }

// Load decodes and validates the embedded contract.
func Load() (*Contract, error) { return Parse(contractJSON) }

// Parse strictly decodes and validates a contract document.
func Parse(data []byte) (*Contract, error) {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	var c Contract
	if err := dec.Decode(&c); err != nil {
		return nil, fmt.Errorf("preview contract: %w", err)
	}
	if dec.More() {
		return nil, errors.New("preview contract: trailing data")
	}
	if err := c.Validate(); err != nil {
		return nil, err
	}
	return &c, nil
}

var (
	idPattern      = regexp.MustCompile(`^[a-z][a-z0-9_.-]{2,63}$`)
	digestPattern  = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)
	commitPattern  = regexp.MustCompile(`^[0-9a-f]{40}$`)
	ticketPattern  = regexp.MustCompile(`^CP-(0[1-9]|1[0-6])$`)
	datePattern    = regexp.MustCompile(`^20[0-9]{2}-[01][0-9]-[0-3][0-9]$`)
	versionPattern = regexp.MustCompile(`^[0-9]+(\.[0-9]+){0,2}$`)
)

var (
	scopes         = set(ScopePreview, ScopeEvaluation, ScopeUnqualified, ScopeUnavailable)
	areas          = set("deployment", "capture", "evidence", "actions", "api", "telemetry", "agents")
	knownBehaviors = set("session_auth", "token_auth", "api", "upload", "download", "streaming", "websocket")
	// Licenses accepted for a qualification application under the
	// permissive dependency preference (docs/dependencies.md).
	permissiveLicenses = set("MIT", "Apache-2.0", "BSD-2-Clause", "BSD-3-Clause", "Apache-2.0 OR GPL-2.0-only")
)

func set(values ...string) map[string]bool {
	m := make(map[string]bool, len(values))
	for _, v := range values {
		m[v] = true
	}
	return m
}

// Validate checks the contract's internal consistency. It does not decide
// whether any claim has been qualified: that is the qualification report's
// job.
func (c *Contract) Validate() error {
	var errs []string
	fail := func(format string, args ...any) { errs = append(errs, fmt.Sprintf(format, args...)) }

	if c.Format != Format {
		fail("format %q, want %q", c.Format, Format)
	}
	if c.ContractVersion == "" || !strings.HasPrefix(c.ContractVersion, c.FrozenOn) {
		fail("contract_version %q must start with frozen_on %q", c.ContractVersion, c.FrozenOn)
	}
	if !datePattern.MatchString(c.FrozenOn) {
		fail("frozen_on %q is not a date", c.FrozenOn)
	}
	if !commitPattern.MatchString(c.Baseline.Commit) {
		fail("baseline.commit %q is not a full commit ID", c.Baseline.Commit)
	}
	if !strings.Contains(c.Baseline.E03Status, "SC-17") {
		fail("baseline.e03_status must keep the SC-17 AWS gate visible")
	}
	if c.Profile.Hosts != 1 || c.Profile.ControlPlaneInstances != 1 {
		fail("the preview profile is one host with one control plane")
	}

	classes := map[string]HostClass{}
	for _, h := range c.HostClasses {
		if !idPattern.MatchString(h.ID) {
			fail("host class id %q", h.ID)
		}
		if _, dup := classes[h.ID]; dup {
			fail("duplicate host class %q", h.ID)
		}
		if h.SupportClaim && !h.RuntimeEvidence {
			fail("host class %q claims support without runtime evidence", h.ID)
		}
		classes[h.ID] = h
	}
	for _, id := range []string{"linux_host", "linux_vm", "docker_desktop_vm", "emulated", "cross_build"} {
		if _, ok := classes[id]; !ok {
			fail("host class %q must be defined so runs are labeled", id)
		}
	}

	roles := map[string]string{}
	for _, p := range c.Platforms {
		if p.OS != "linux" {
			fail("platform %s: only linux hosts are eligible", p.ID)
		}
		if p.ID != p.OS+"-"+p.Arch {
			fail("platform id %q must be os-arch", p.ID)
		}
		roles[p.Arch] = p.Role
		for _, r := range []struct {
			name string
			vr   VersionRange
		}{{"docker_engine", p.DockerEngine}, {"compose", p.Compose}} {
			if !versionPattern.MatchString(r.vr.Min) || !versionPattern.MatchString(r.vr.Below) || CompareVersions(r.vr.Min, r.vr.Below) >= 0 {
				fail("platform %s %s range [%s, %s) is invalid", p.ID, r.name, r.vr.Min, r.vr.Below)
			}
		}
		if p.DockerMode != "rootful" || p.AddressFamily != "ipv4" {
			fail("platform %s: preview is rootful Docker over IPv4", p.ID)
		}
		for _, hc := range p.EligibleHostClasses {
			if h, ok := classes[hc]; !ok || !h.SupportClaim {
				fail("platform %s lists host class %q that cannot back a support claim", p.ID, hc)
			}
		}
	}
	if roles["amd64"] != "primary" || roles["arm64"] != "secondary" {
		fail("platforms must be linux/amd64 primary and linux/arm64 secondary, got %v", roles)
	}
	if c.Capacity.MinCPUs < 1 || c.Capacity.MinMemoryMiB < 1024 || c.Capacity.MinFreeDiskGiB < 1 ||
		c.Capacity.RecommendedCPUs < c.Capacity.MinCPUs || c.Capacity.RecommendedMemoryMiB < c.Capacity.MinMemoryMiB {
		fail("capacity is inconsistent: %+v", c.Capacity)
	}

	seen := map[string]bool{}
	for _, cp := range c.Capabilities {
		if !idPattern.MatchString(cp.ID) || seen[cp.ID] {
			fail("capability id %q missing, malformed or duplicated", cp.ID)
		}
		seen[cp.ID] = true
		if !areas[cp.Area] || !strings.HasPrefix(cp.ID, cp.Area+".") {
			fail("capability %s: area %q", cp.ID, cp.Area)
		}
		if !scopes[cp.Scope] {
			fail("capability %s: scope %q", cp.ID, cp.Scope)
		}
		if cp.Ticket != "" && !ticketPattern.MatchString(cp.Ticket) {
			fail("capability %s: ticket %q is not an implementation ticket CP-01..CP-16", cp.ID, cp.Ticket)
		}
		if cp.Pending && (cp.Scope != ScopePreview || cp.Ticket == "") {
			fail("capability %s: only a preview claim with its ticket can be pending", cp.ID)
		}
		if strings.TrimSpace(cp.Note) == "" {
			fail("capability %s has no note", cp.ID)
		}
	}
	for _, id := range []string{"evidence.archive_s3", "evidence.key_provider_aws_kms"} {
		if cp, ok := c.Capability(id); !ok || cp.Scope != ScopeUnqualified || !strings.Contains(cp.Note, "SC-17") {
			fail("%s must stay unqualified behind SC-17", id)
		}
	}
	if cp, ok := c.Capability("agents.ai_reasoning"); !ok || cp.Scope != ScopeUnavailable {
		fail("agents.ai_reasoning must be unavailable")
	}

	topo := map[string]Topology{}
	for _, t := range c.Topologies {
		if !scopes[t.Scope] || len(t.Path) < 3 {
			fail("topology %s: scope %q, path %v", t.ID, t.Scope, t.Path)
		}
		topo[t.ID] = t
	}
	if t := topo["reference-l4"]; t.Scope != ScopePreview || !strings.Contains(strings.Join(t.Path, " "), "PROXY v2") {
		fail("reference-l4 must be the preview topology through a PROXY v2 front door")
	}
	if t := topo["operator-restoration"]; t.Scope != ScopePreview || !strings.Contains(t.Perimeter, "never activated automatically") {
		fail("operator-restoration must be a preview path that is never automatic")
	}
	for _, s := range c.Storage {
		if !scopes[s.Scope] || (s.Owner != "installation" && s.Owner != "customer") {
			fail("storage %s: scope %q owner %q", s.ID, s.Scope, s.Owner)
		}
		if s.Image != "" && !digestPattern.MatchString(s.Image[strings.LastIndex(s.Image, "@")+1:]) {
			fail("storage %s image is not pinned by digest", s.ID)
		}
	}
	if !c.CapturePolicy.RequiredChoice || len(c.CapturePolicy.Values) != 2 {
		fail("capture policy must be an explicit choice between two values")
	}

	if len(c.Applications) != 2 {
		fail("exactly two qualification applications, got %d", len(c.Applications))
	}
	covered := map[string]bool{}
	projects := map[string]bool{}
	sessions := false
	for _, a := range c.Applications {
		if projects[a.Project] {
			fail("applications must be unrelated; %s repeats a project", a.Project)
		}
		projects[a.Project] = true
		lower := strings.ToLower(a.Image + " " + a.Project + " " + a.Name)
		if strings.Contains(lower, "drost") || strings.Contains(lower, "sentry") {
			fail("application %s must not be a Drost or Sentry component", a.ID)
		}
		if a.Modified || a.Acquisition != "direct_upstream" {
			fail("application %s must be an unmodified upstream image acquired directly", a.ID)
		}
		if !digestPattern.MatchString(a.IndexDigest) {
			fail("application %s index digest %q", a.ID, a.IndexDigest)
		}
		for _, plat := range []string{"linux/amd64", "linux/arm64"} {
			if !digestPattern.MatchString(a.PlatformDigests[plat]) {
				fail("application %s has no %s digest", a.ID, plat)
			}
		}
		if !permissiveLicenses[a.License] || a.LicenseReview == "" {
			fail("application %s license %q not reviewed as permissive", a.ID, a.License)
		}
		if !datePattern.MatchString(a.ReleasedOn) || a.ReleasedOn >= c.FrozenOn {
			fail("application %s release date %q must precede the freeze", a.ID, a.ReleasedOn)
		}
		if a.ServicePort < 1 || a.ServicePort > 65535 || a.Example == "" {
			fail("application %s port/example", a.ID)
		}
		for _, b := range a.Behaviors {
			if !knownBehaviors[b] {
				fail("application %s behavior %q", a.ID, b)
			}
			covered[b] = true
			if b == "session_auth" {
				sessions = true
			}
		}
	}
	if !sessions {
		fail("at least one application must exercise sessions and authentication")
	}
	for _, b := range c.RequiredBehaviors {
		if !covered[b] {
			fail("required behavior %q is not covered by the applications", b)
		}
	}

	b := c.Budgets
	if b.ReadyToVerifiedActionMaxSeconds != 1800 || b.ActiveHumanMaxSeconds != 600 ||
		b.IndependentFreshInstallsRequired != 3 || b.ApplicationsCoveredRequired != 2 ||
		b.CoreSourceEditsAllowed != 0 || b.UndocumentedPrivilegedCmdsAllowed != 0 || b.BuilderInterventionsAllowed != 0 ||
		!b.ExcludedWaitsReported || !strings.HasPrefix(b.Relaxation, "none") {
		fail("budgets differ from the frozen preview goals: %+v", b)
	}
	if len(c.Prerequisites) == 0 {
		fail("prerequisites must be declared")
	}
	if c.Ledger.Format != LedgerFormat || len(c.Ledger.RequiredFields) == 0 || len(c.Ledger.Phases) == 0 {
		fail("ledger specification incomplete")
	}
	gates := map[string]bool{}
	for _, g := range c.SeparateGates {
		gates[g.ID] = g.Status == "open"
	}
	for _, id := range []string{"e03-sc17-aws", "hosted-ci-signing", "legal-publication", "independent-install", "ai-evaluation"} {
		if !gates[id] {
			fail("separate gate %q must be listed open", id)
		}
	}
	if len(errs) > 0 {
		sort.Strings(errs)
		return fmt.Errorf("preview contract invalid:\n  %s", strings.Join(errs, "\n  "))
	}
	return nil
}

// Capability returns the named capability.
func (c *Contract) Capability(id string) (Capability, bool) {
	for _, cp := range c.Capabilities {
		if cp.ID == id {
			return cp, true
		}
	}
	return Capability{}, false
}

// Platform returns the platform for an architecture.
func (c *Contract) Platform(arch string) (Platform, bool) {
	for _, p := range c.Platforms {
		if p.Arch == arch {
			return p, true
		}
	}
	return Platform{}, false
}

// Application returns the qualification application with this id.
func (c *Contract) Application(id string) (Application, bool) {
	for _, a := range c.Applications {
		if a.ID == id {
			return a, true
		}
	}
	return Application{}, false
}

// InRange reports whether version v is inside [r.Min, r.Below).
func (r VersionRange) InRange(v string) bool {
	return CompareVersions(v, r.Min) >= 0 && CompareVersions(v, r.Below) < 0
}

// CompareVersions compares dotted numeric versions ("27.3.1"), ignoring a
// leading "v" and any pre-release or build suffix after the numeric part.
// Missing components count as zero.
func CompareVersions(a, b string) int {
	pa, pb := versionParts(a), versionParts(b)
	for i := 0; i < len(pa) || i < len(pb); i++ {
		var x, y int
		if i < len(pa) {
			x = pa[i]
		}
		if i < len(pb) {
			y = pb[i]
		}
		if x != y {
			if x < y {
				return -1
			}
			return 1
		}
	}
	return 0
}

func versionParts(v string) []int {
	v = strings.TrimPrefix(strings.TrimSpace(v), "v")
	if i := strings.IndexAny(v, "-+ "); i >= 0 {
		v = v[:i]
	}
	var out []int
	for _, f := range strings.Split(v, ".") {
		n, err := strconv.Atoi(f)
		if err != nil {
			break
		}
		out = append(out, n)
	}
	return out
}
