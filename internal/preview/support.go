package preview

import (
	"bytes"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
)

// SupportFormat identifies the support matrix document.
const SupportFormat = "drost.sentry.support-matrix.v1"

// Support levels, weakest first. Only customer_qualified (independent
// acceptance) supports a customer claim without qualification; the
// others say exactly what was shown.
const (
	LevelBuilt             = "built"
	LevelEligible          = "eligible"
	LevelDevelopmentTested = "development_tested"
	LevelBuilderQualified  = "builder_qualified"
	LevelCustomerQualified = "customer_qualified"
)

//go:embed support.json
var supportJSON []byte

// SupportMatrix is what this release's evidence shows per platform and the
// exact host tuples it ran on. docs/support-matrix.md renders it.
type SupportMatrix struct {
	Format          string            `json:"format"`
	ContractVersion string            `json:"contract_version"`
	Levels          map[string]string `json:"levels"`
	Platforms       []PlatformSupport `json:"platforms"`
	Tested          []TestedTuple     `json:"tested"`
}

// PlatformSupport is one contract platform's standing.
type PlatformSupport struct {
	Platform          string `json:"platform"`
	Built             bool   `json:"built"`
	DevelopmentTested bool   `json:"development_tested"`
	// Qualification is builder_qualified, customer_qualified or none.
	Qualification string `json:"qualification"`
}

// TestedTuple is an exact host combination a recorded run used.
type TestedTuple struct {
	ID              string `json:"id"`
	Platform        string `json:"platform"`
	OperatingSystem string `json:"operating_system"`
	Kernel          string `json:"kernel"`
	DockerEngine    string `json:"docker_engine"`
	Compose         string `json:"compose"`
	// StorageDriver is the engine's storage backend the run used
	// (overlay2, or overlayfs for Docker's containerd image store): a
	// qualification on one backend says nothing about the other.
	StorageDriver string   `json:"storage_driver"`
	HostClasses   []string `json:"host_classes"`
	Applications  []string `json:"applications"`
	Level         string   `json:"level"`
	Record        string   `json:"record"`
}

// HostSupport is a host's standing in the matrix.
type HostSupport struct {
	Platform string `json:"platform"`
	// Level is the strongest level shown for this host: a tested tuple's
	// level when the host matches it exactly and is eligible, otherwise eligible (or
	// built, for a host outside the contract). Development-tested tuples
	// record historical evidence independently of current eligibility.
	Level         string `json:"level"`
	MatchingTuple string `json:"matching_tuple,omitempty"`
	Statement     string `json:"statement"`
}

// LoadSupport returns the release's support matrix.
func LoadSupport() (*SupportMatrix, error) {
	var m SupportMatrix
	dec := json.NewDecoder(bytes.NewReader(supportJSON))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&m); err != nil {
		return nil, fmt.Errorf("support matrix: %w", err)
	}
	if m.Format != SupportFormat {
		return nil, errors.New("support matrix: unexpected format")
	}
	return &m, nil
}

// Platform returns a platform's standing.
func (m *SupportMatrix) Platform(id string) (PlatformSupport, bool) {
	for _, p := range m.Platforms {
		if p.Platform == id {
			return p, true
		}
	}
	return PlatformSupport{}, false
}

// ForHost places a host in the matrix. eligible is the contract's verdict
// on the host; a host matches a tested tuple only with the same platform,
// operating system, Docker Engine and Compose versions, storage driver and
// a host class the tuple lists.
func (m *SupportMatrix) ForHost(platform, operatingSystem, docker, compose, storageDriver, hostClass string, eligible bool) HostSupport {
	h := HostSupport{Platform: platform, Level: LevelBuilt}
	if eligible {
		h.Level = LevelEligible
	}
	for _, t := range m.Tested {
		if t.Platform != platform || t.OperatingSystem != operatingSystem || t.DockerEngine != docker || t.Compose != compose || t.StorageDriver == "" || t.StorageDriver != storageDriver || !contains(t.HostClasses, hostClass) {
			continue
		}
		if !eligible && (t.Level == LevelBuilderQualified || t.Level == LevelCustomerQualified) {
			continue
		}
		h.Level, h.MatchingTuple = t.Level, t.ID
		h.Statement = fmt.Sprintf("this host matches the tested tuple %s: %s", t.ID, m.Levels[t.Level])
		return h
	}
	p, _ := m.Platform(platform)
	switch {
	case !eligible && p.DevelopmentTested:
		h.Statement = fmt.Sprintf("%s is built and development-tested only; this host is not eligible for a supported installation", platform)
	case !eligible:
		h.Statement = fmt.Sprintf("%s: this host is not eligible for a supported installation", platform)
	case p.Qualification == "none":
		h.Statement = fmt.Sprintf("%s is built but not qualified on any Linux host: this host is eligible and unqualified", platform)
	default:
		h.Statement = fmt.Sprintf("%s is %s on other tuples (docs/support-matrix.md); this exact combination is eligible and unqualified", platform, p.Qualification)
	}
	return h
}

func contains(list []string, v string) bool {
	for _, x := range list {
		if x == v {
			return true
		}
	}
	return false
}

// SupportGeneratedBegin and SupportGeneratedEnd delimit the part of
// docs/support-matrix.md rendered from support.json; a test keeps them
// identical.
const (
	SupportGeneratedBegin = "<!-- BEGIN GENERATED: internal/preview/support.json -->"
	SupportGeneratedEnd   = "<!-- END GENERATED -->"
)

// RenderMarkdown renders the matrix for the public document.
func (m *SupportMatrix) RenderMarkdown() string {
	var b strings.Builder
	p := func(format string, args ...any) { fmt.Fprintf(&b, format, args...) }
	p("Support matrix `%s` for preview contract `%s`.\n\n", m.Format, m.ContractVersion)
	p("### Levels\n\n| Level | Meaning |\n| --- | --- |\n")
	for _, l := range []string{LevelBuilt, LevelEligible, LevelDevelopmentTested, LevelBuilderQualified, LevelCustomerQualified} {
		p("| `%s` | %s |\n", l, m.Levels[l])
	}
	p("\n### Platforms\n\n| Platform | Built | Development-tested | Qualification |\n| --- | --- | --- | --- |\n")
	yes := map[bool]string{true: "yes", false: "no"}
	for _, pl := range m.Platforms {
		q := "`" + pl.Qualification + "`"
		if pl.Qualification == "none" {
			q = "**none**: not qualified on any Linux host"
		}
		p("| `%s` | %s | %s | %s |\n", pl.Platform, yes[pl.Built], yes[pl.DevelopmentTested], q)
	}
	p("\n### Tested host tuples\n\n| Tuple | Operating system, kernel | Docker Engine | Compose | Storage | Host classes | Applications | Level | Record |\n| --- | --- | --- | --- | --- | --- | --- | --- | --- |\n")
	for _, t := range m.Tested {
		p("| `%s` | %s, %s | %s | %s | %s | %s | %s | `%s` | [%s](%s) |\n", t.ID, t.OperatingSystem, t.Kernel, t.DockerEngine, t.Compose, t.StorageDriver,
			strings.Join(t.HostClasses, ", "), strings.Join(t.Applications, "; "), t.Level, t.Record, strings.TrimPrefix(t.Record, "docs/"))
	}
	return b.String()
}
