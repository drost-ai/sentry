// Package adapters is the versioned catalog of supported integration
// adapters (E04 CP-04). An adapter is data, not code: a named owner, a
// version, the combinations it was qualified with, the privileges it
// needs, the settings the application must have, the target presets it
// supplies and the command that checks it. A customer profile names an
// adapter by id and version and may replace its presets; the plan binds
// the adapter's digest, so a changed adapter is a reviewed change.
package adapters

import (
	"bytes"
	"crypto/sha256"
	"embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/drost-ai/sentry/internal/contract"
)

// Format identifies an adapter manifest.
const Format = "drost.sentry.adapter.v1"

// Adapter kinds.
const (
	KindApplication = "application"
	KindEdge        = "edge"
)

//go:embed catalog/*.json
var catalogFS embed.FS

// Adapter is one adapter manifest.
type Adapter struct {
	Format              string                         `json:"format"`
	ID                  string                         `json:"id"`
	Version             int                            `json:"version"`
	Kind                string                         `json:"kind"`
	Owner               string                         `json:"owner"`
	Description         string                         `json:"description"`
	Qualified           []Qualified                    `json:"qualified"`
	ServicePort         int                            `json:"service_port"`
	HealthPath          string                         `json:"health_path"`
	Privileges          []string                       `json:"privileges"`
	ApplicationSettings []string                       `json:"application_settings"`
	Target              *TargetPreset                  `json:"target,omitempty"`
	BodyInspection      *contract.BodyInspectionPolicy `json:"body_inspection,omitempty"`
	Conformance         string                         `json:"conformance"`

	digest string
}

// Qualified is a combination the adapter was qualified with: Platforms
// lists only platforms a recorded run qualified it on, and Evidence says
// at which level of the support matrix (docs/support-matrix.md).
type Qualified struct {
	Application string   `json:"application"`
	Release     string   `json:"release"`
	Image       string   `json:"image"`
	Platforms   []string `json:"platforms"`
	Evidence    string   `json:"evidence,omitempty"`
}

// TargetPreset is the target configuration an application adapter
// supplies when the profile does not.
type TargetPreset struct {
	Routes           []contract.RouteDef     `json:"routes"`
	ProtectedRoutes  []contract.RouteDef     `json:"protected_routes"`
	ProtectedMethods []string                `json:"protected_methods,omitempty"`
	SafeValueHeaders []string                `json:"safe_value_headers,omitempty"`
	Limits           contract.TargetLimits   `json:"limits"`
	Samples          []contract.CanarySample `json:"samples"`
}

// Ref is "id@version".
func (a *Adapter) Ref() string { return a.ID + "@" + strconv.Itoa(a.Version) }

// Digest is the SHA-256 of the adapter manifest as shipped.
func (a *Adapter) Digest() string { return a.digest }

var idPattern = regexp.MustCompile(`^[a-z][a-z0-9-]{1,62}$`)

// Validate checks an adapter manifest.
func (a *Adapter) Validate() error {
	var errs []string
	if a.Format != Format || !idPattern.MatchString(a.ID) || a.Version < 1 {
		errs = append(errs, "format, id or version")
	}
	if a.Kind != KindApplication && a.Kind != KindEdge {
		errs = append(errs, "kind must be application or edge")
	}
	if strings.TrimSpace(a.Owner) == "" || strings.TrimSpace(a.Description) == "" || strings.TrimSpace(a.Conformance) == "" {
		errs = append(errs, "owner, description and conformance are required")
	}
	if a.Privileges == nil || a.ApplicationSettings == nil || a.Qualified == nil {
		errs = append(errs, "privileges, application_settings and qualified must be listed (empty when none)")
	}
	for _, q := range a.Qualified {
		if q.Application == "" || q.Release == "" || q.Image == "" || len(q.Platforms) == 0 {
			errs = append(errs, "qualified combinations need application, release, image and platforms")
		}
	}
	if a.Kind == KindApplication {
		if a.Target == nil {
			errs = append(errs, "an application adapter supplies a target preset")
		} else {
			cfg := a.TargetConfig("preset")
			if v := contract.ValidateDocument(cfg); len(v) > 0 {
				errs = append(errs, fmt.Sprintf("target preset: %v", v))
			} else if err := cfg.Validate(); err != nil {
				errs = append(errs, "target preset: "+err.Error())
			}
		}
		if !strings.HasPrefix(a.HealthPath, "/") {
			errs = append(errs, "health_path must be an absolute path")
		}
		if a.ServicePort < 0 || a.ServicePort > 65535 {
			errs = append(errs, "service_port")
		}
		if len(a.Privileges) > 0 {
			errs = append(errs, "application adapters need no privileges")
		}
	}
	if len(errs) > 0 {
		return fmt.Errorf("adapter %s: %s", a.ID, strings.Join(errs, "; "))
	}
	return nil
}

// TargetConfig renders the preset as a target configuration for target.
func (a *Adapter) TargetConfig(target string) contract.TargetConfig {
	t := a.Target
	return contract.TargetConfig{Format: contract.FormatTargetConfig, Target: target, Routes: t.Routes, ProtectedRoutes: t.ProtectedRoutes,
		ProtectedMethods: t.ProtectedMethods, SafeValueHeaders: t.SafeValueHeaders, Limits: t.Limits, Samples: t.Samples,
		CaptureFailure: contract.CaptureAvailabilityPreferred}
}

// All loads and validates the embedded catalog, sorted by id.
func All() ([]*Adapter, error) {
	entries, err := fs.Glob(catalogFS, "catalog/*.json")
	if err != nil {
		return nil, err
	}
	var out []*Adapter
	seen := map[string]bool{}
	for _, name := range entries {
		data, err := catalogFS.ReadFile(name)
		if err != nil {
			return nil, err
		}
		a, err := Parse(data)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", name, err)
		}
		if seen[a.ID] {
			return nil, fmt.Errorf("adapter %s is defined twice", a.ID)
		}
		seen[a.ID] = true
		out = append(out, a)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out, nil
}

// Parse strictly decodes and validates one adapter manifest.
func Parse(data []byte) (*Adapter, error) {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	var a Adapter
	if err := dec.Decode(&a); err != nil {
		return nil, err
	}
	if err := a.Validate(); err != nil {
		return nil, err
	}
	sum := sha256.Sum256(data)
	a.digest = hex.EncodeToString(sum[:])
	return &a, nil
}

// ErrUnknown is returned for an adapter reference the catalog lacks.
var ErrUnknown = errors.New("unknown adapter")

// Lookup resolves "id@version" (or "id" for the only version).
func Lookup(ref string) (*Adapter, error) {
	all, err := All()
	if err != nil {
		return nil, err
	}
	id, ver, hasVer := strings.Cut(ref, "@")
	for _, a := range all {
		if a.ID != id {
			continue
		}
		if hasVer && ver != strconv.Itoa(a.Version) {
			return nil, fmt.Errorf("%w: %s (this release has %s)", ErrUnknown, ref, a.Ref())
		}
		return a, nil
	}
	return nil, fmt.Errorf("%w: %s", ErrUnknown, ref)
}
