package localctl

import (
	"context"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/drost-ai/sentry/internal/deps"
	"github.com/drost-ai/sentry/internal/release"
)

// releaseDependencyDocument names the dependency manifest a release
// carries among its documents.
const releaseDependencyDocument = "runtime-dependencies"

// dependencyManifest returns the dependency manifest that governs the
// installation: the one its verified release carries, or, for a release
// that carries none, the one compiled into drostctl. It also says which.
func (p *Profile) dependencyManifest() (*deps.Manifest, []byte, string, error) {
	r, err := p.release()
	if err != nil {
		return nil, nil, "", err
	}
	if doc, ok := r.Verified.Manifest.Document(releaseDependencyDocument); ok {
		dir := p.Resolve(p.Customer.Release.Dir)
		data, err := os.ReadFile(filepath.Join(dir, doc.File))
		if err != nil {
			return nil, nil, "", err
		}
		if release.SHA256Hex(data) != doc.SHA256 {
			return nil, nil, "", fmt.Errorf("release document %s does not match the signed manifest", doc.File)
		}
		m, err := deps.Decode(data)
		return m, data, "release " + r.Verified.Manifest.Version, err
	}
	data := deps.Builtin()
	m, err := deps.Decode(data)
	return m, data, "drostctl (release " + r.Verified.Manifest.Version + " carries no dependency manifest)", err
}

// requiredDependencies are the third-party components this installation
// runs and owns.
func (p *Profile) requiredDependencies() []string {
	if p.composePostgres() {
		return []string{"postgresql"}
	}
	return nil
}

func (p *Profile) dependencyAcquisition() (mode, cacheDir string) {
	mode = deps.ModeUpstream
	if d := p.Customer.Dependencies; d != nil {
		if d.Acquisition != "" {
			mode = d.Acquisition
		}
		if d.CacheDir != "" {
			cacheDir = p.Resolve(d.CacheDir)
		}
	}
	return mode, cacheDir
}

// dependencyImage is a required component's pinned image for the engine's
// architecture.
func (p *Profile) dependencyImage(name string) (deps.Component, deps.Platform, error) {
	r, err := p.release()
	if err != nil {
		return deps.Component{}, deps.Platform{}, err
	}
	m, _, _, err := p.dependencyManifest()
	if err != nil {
		return deps.Component{}, deps.Platform{}, err
	}
	return m.Find(name, r.Arch)
}

// ensureDependencies acquires and verifies every required component
// (prepare step dependencies).
func (p *Profile) ensureDependencies(out io.Writer) (string, error) {
	mode, cacheDir := p.dependencyAcquisition()
	var done []string
	for _, name := range p.requiredDependencies() {
		c, plat, err := p.dependencyImage(name)
		if err != nil {
			return "", err
		}
		detail, err := deps.Ensure(context.Background(), c, plat, mode, cacheDir, out)
		if err != nil {
			return "", err
		}
		done = append(done, name+": "+detail)
	}
	if len(done) == 0 {
		return "no third-party component to acquire", nil
	}
	return strings.Join(done, "; "), nil
}

// dependencyPlan describes the third-party components for the plan.
func (p *Profile) dependencyPlan() ([]string, error) {
	_, _, source, err := p.dependencyManifest()
	if err != nil {
		return nil, err
	}
	mode, cacheDir := p.dependencyAcquisition()
	var out []string
	out = append(out, "dependency manifest: from "+source)
	for _, name := range p.requiredDependencies() {
		c, plat, err := p.dependencyImage(name)
		if err != nil {
			return nil, err
		}
		acq := "acquisition upstream: pulled by digest from " + c.Origin + " when the engine does not hold it"
		if mode == deps.ModeOffline {
			acq = "acquisition offline: no registry is contacted; loaded from the verified cache " + cacheDir + " when the engine does not hold it"
			if cacheDir == "" {
				acq = "acquisition offline: must already be in the Docker engine (drostctl deps load)"
			}
		}
		out = append(out, fmt.Sprintf("%s: %s (linux/%s manifest %s, configuration %s), run as %s with pull_policy never; %s; owned by this installation; licenses: %s; Drost redistribution: %s",
			name, c.PullReference(plat), plat.Arch, plat.ManifestDigest, plat.ConfigDigest, c.LocalReference(plat), acq, strings.Join(c.Licenses, "; "), c.Delivery.DrostRedistribution))
	}
	if pg := p.postgres(); pg != nil && !pg.Compose {
		out = append(out, "postgresql: customer-supplied PostgreSQL 17 referenced by DSN files, adopted: drostctl never pulls, stops, upgrades, re-owns or deletes it; Sentry uses its own schema and roles")
	}
	return out, nil
}

// DependencyManifest is the dependency manifest governing the
// installation and where it comes from.
func (p *Profile) DependencyManifest() (*deps.Manifest, string, error) {
	m, _, source, err := p.dependencyManifest()
	return m, source, err
}

// DependencyState is one required component as the engine holds it.
type DependencyState struct {
	Component      string `json:"component"`
	Arch           string `json:"arch"`
	LocalReference string `json:"local_reference"`
	PullReference  string `json:"pull_reference"`
	ConfigDigest   string `json:"config_digest"`
	Present        bool   `json:"present_and_verified"`
	Next           string `json:"next,omitempty"`
}

// DependencyReport is drostctl deps status.
type DependencyReport struct {
	Source      string            `json:"manifest_source"`
	Acquisition string            `json:"acquisition"`
	CacheDir    string            `json:"cache_dir,omitempty"`
	Required    []DependencyState `json:"required"`
	Adopted     []string          `json:"adopted"`
}

// DependencyStatus reports the installation's required components and
// whether the engine holds each pinned image (by configuration digest).
func (p *Profile) DependencyStatus(ctx context.Context) (*DependencyReport, error) {
	_, _, source, err := p.dependencyManifest()
	if err != nil {
		return nil, err
	}
	mode, cacheDir := p.dependencyAcquisition()
	rep := &DependencyReport{Source: source, Acquisition: mode, CacheDir: cacheDir, Required: []DependencyState{}, Adopted: []string{}}
	for _, name := range p.requiredDependencies() {
		c, plat, err := p.dependencyImage(name)
		if err != nil {
			return rep, err
		}
		st := DependencyState{Component: name, Arch: plat.Arch, LocalReference: c.LocalReference(plat), PullReference: c.PullReference(plat), ConfigDigest: plat.ConfigDigest}
		st.Present = deps.ImageID(ctx, plat.ConfigDigest) == plat.ConfigDigest
		if !st.Present {
			st.Next = "drostctl install prepare acquires it (" + mode + ")"
			if mode == deps.ModeOffline && cacheDir == "" {
				st.Next = "drostctl deps fetch on a connected host, then drostctl deps load -cache DIR here"
			}
		}
		rep.Required = append(rep.Required, st)
	}
	if pg := p.postgres(); pg != nil && !pg.Compose {
		rep.Adopted = append(rep.Adopted, "postgresql (customer-supplied, by DSN files): not acquired, changed or removed by drostctl")
	}
	return rep, nil
}
