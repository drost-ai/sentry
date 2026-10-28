// Package deps manages the third-party components a customer installation
// runs but Drost does not build (E04 CP-03): their pinned identities, the
// ways they may be acquired (directly from upstream, or from a cache the
// customer made from upstream) and the verification that an acquired copy
// is exactly the pinned one. Nothing here ever resolves a tag: a component
// is fetched by its platform manifest digest and accepted only when its
// image configuration digest, and for a cached archive every layer, match
// the manifest.
package deps

import (
	"bytes"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"
)

// ManifestFormat identifies a dependency manifest.
const ManifestFormat = "drost.sentry.dependency-manifest.v1"

//go:embed runtime-dependencies.json
var builtin []byte

// Builtin returns the dependency manifest compiled into this program. A
// release carries its own copy (document runtime-dependencies), which takes
// precedence for installations of that release.
func Builtin() []byte { return append([]byte(nil), builtin...) }

// Manifest lists the pinned third-party components.
type Manifest struct {
	Format     string      `json:"format"`
	ReviewedOn string      `json:"reviewed_on"`
	Note       string      `json:"note"`
	Components []Component `json:"components"`
}

// Component is one third-party OCI image.
type Component struct {
	Name         string     `json:"name"`
	Kind         string     `json:"kind"`
	Purpose      string     `json:"purpose"`
	RequiredWhen string     `json:"required_when"`
	Origin       string     `json:"origin"`
	Tag          string     `json:"tag"`
	IndexDigest  string     `json:"index_digest"`
	Platforms    []Platform `json:"platforms"`
	Contents     string     `json:"contents"`
	Licenses     []string   `json:"licenses"`
	Source       string     `json:"source"`
	Delivery     Delivery   `json:"delivery"`
	Ownership    string     `json:"ownership"`
}

// Platform is one platform image of a component.
type Platform struct {
	OS              string `json:"os"`
	Arch            string `json:"arch"`
	ManifestDigest  string `json:"manifest_digest"`
	ConfigDigest    string `json:"config_digest"`
	CompressedBytes int64  `json:"compressed_bytes"`
}

// Delivery states each acquisition route and whether it is offered.
type Delivery struct {
	DirectUpstream      string `json:"direct_upstream"`
	CustomerCache       string `json:"customer_cache"`
	DrostRedistribution string `json:"drost_redistribution"`
}

var (
	digestPattern = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)
	namePattern   = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,62}$`)
	originPattern = regexp.MustCompile(`^[a-z0-9.-]+(:[0-9]+)?(/[a-z0-9._-]+)+$`)
)

// Decode reads a manifest strictly: unknown fields, trailing data and
// incomplete pins are refused.
func Decode(data []byte) (*Manifest, error) {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	var m Manifest
	if err := dec.Decode(&m); err != nil {
		return nil, fmt.Errorf("dependency manifest: %w", err)
	}
	if dec.More() {
		return nil, errors.New("dependency manifest: trailing data")
	}
	return &m, m.Validate()
}

// Validate checks that every component is pinned completely.
func (m *Manifest) Validate() error {
	if m.Format != ManifestFormat {
		return fmt.Errorf("dependency manifest format must be %s", ManifestFormat)
	}
	seen := map[string]bool{}
	for _, c := range m.Components {
		switch {
		case !namePattern.MatchString(c.Name) || seen[c.Name]:
			return fmt.Errorf("dependency %q: invalid or repeated name", c.Name)
		case c.Kind != "oci-image":
			return fmt.Errorf("dependency %s: kind must be oci-image", c.Name)
		case !originPattern.MatchString(c.Origin):
			return fmt.Errorf("dependency %s: origin must be a registry repository", c.Name)
		case !digestPattern.MatchString(c.IndexDigest):
			return fmt.Errorf("dependency %s: index_digest must be sha256:<64 hex>", c.Name)
		case len(c.Platforms) == 0:
			return fmt.Errorf("dependency %s: no platforms", c.Name)
		case len(c.Licenses) == 0 || c.Source == "" || c.Ownership == "":
			return fmt.Errorf("dependency %s: licenses, source and ownership are required", c.Name)
		case c.Delivery.DirectUpstream == "" || c.Delivery.CustomerCache == "" || c.Delivery.DrostRedistribution == "":
			return fmt.Errorf("dependency %s: every delivery route must be stated", c.Name)
		}
		seen[c.Name] = true
		arches := map[string]bool{}
		for _, p := range c.Platforms {
			if p.OS != "linux" || (p.Arch != "amd64" && p.Arch != "arm64") || arches[p.Arch] {
				return fmt.Errorf("dependency %s: platform %s/%s is invalid or repeated", c.Name, p.OS, p.Arch)
			}
			if !digestPattern.MatchString(p.ManifestDigest) || !digestPattern.MatchString(p.ConfigDigest) {
				return fmt.Errorf("dependency %s linux/%s: manifest_digest and config_digest must be sha256:<64 hex>", c.Name, p.Arch)
			}
			arches[p.Arch] = true
		}
	}
	return nil
}

// Find returns a component's image for a platform.
func (m *Manifest) Find(name, arch string) (Component, Platform, error) {
	for _, c := range m.Components {
		if c.Name != name {
			continue
		}
		for _, p := range c.Platforms {
			if p.Arch == arch {
				return c, p, nil
			}
		}
		return c, Platform{}, fmt.Errorf("dependency %s has no pinned image for linux/%s (pinned: %s); no other image is substituted", name, arch, c.arches())
	}
	return Component{}, Platform{}, fmt.Errorf("dependency %s is not in the dependency manifest", name)
}

func (c Component) arches() string {
	var out []string
	for _, p := range c.Platforms {
		out = append(out, "linux/"+p.Arch)
	}
	return strings.Join(out, ", ")
}

// PullReference is the only reference a component is ever pulled by: the
// origin at the platform manifest digest.
func (c Component) PullReference(p Platform) string { return c.Origin + "@" + p.ManifestDigest }

// LocalReference is the engine-local tag drostctl gives a verified image
// and the installation's Compose project runs (with pull_policy never), so
// Compose cannot fetch anything itself.
func (c Component) LocalReference(p Platform) string {
	return "drost-sentry-dep-" + c.Name + ":" + c.Tag + "-" + p.Arch + "-" + strings.TrimPrefix(p.ConfigDigest, "sha256:")[:12]
}
