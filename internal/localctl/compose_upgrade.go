package localctl

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

// All Docker observations are bounded and side effect free. Tests replace this
// boundary; process-global Docker environment is filtered just as for Compose.
var upgradeDocker = func(args ...string) ([]byte, error) {
	return boundedDocker(90*time.Second, args...)
}

func boundedDocker(timeout time.Duration, args ...string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, "docker", args...)
	cmd.Env = composeEnviron(os.Environ())
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	b, err := cmd.Output()
	if err != nil {
		return nil, fmt.Errorf("Docker upgrade command failed: %w: %s", err, strings.TrimSpace(stderr.String()))
	}
	return b, nil
}

const containerWitnessFormat = "drost.sentry.container-witness.v1"

type ownedContainer struct {
	Format  string `json:"format"`
	ID      string `json:"id"`
	Image   string `json:"image"`
	Created string `json:"created"`
	Witness string `json:"witness_sha256"`
}
type upgradeContainerInspect struct {
	ID      string
	Image   string
	Created string
	State   struct{ Running bool }
	Config  struct {
		Cmd    []string
		Labels map[string]string
	}
	Mounts []struct {
		Type, Source, Destination string
		RW                        bool
	}
}

func (p *Profile) inspectOwnedPlatform(id string) (*ownedContainer, bool, error) {
	b, err := upgradeDocker("inspect", "--type", "container", id)
	if err != nil {
		return nil, false, err
	}
	var rows []upgradeContainerInspect
	if err := json.Unmarshal(b, &rows); err != nil || len(rows) != 1 {
		return nil, false, errors.New("invalid platform container observation")
	}
	c := rows[0]
	if len(c.ID) != 64 || c.Image == "" || c.Created == "" {
		return nil, false, errors.New("platform container has no immutable identity")
	}
	labels := c.Config.Labels
	for k, v := range map[string]string{"com.docker.compose.project": p.composeProject(), "com.docker.compose.service": "platform", "ai.drost.sentry.installation": p.Installation, "ai.drost.sentry.component": "platform"} {
		if labels[k] != v {
			return nil, false, fmt.Errorf("refused platform container: ownership label %s differs", k)
		}
	}
	want := []string{"/sentry/sentry-platform", "serve", "-config", "/state/config/platform.json"}
	if !equalStrings(c.Config.Cmd, want) {
		return nil, false, errors.New("recorded container does not run the platform role")
	}
	for dst, src := range map[string]string{"/state/config/platform.json": filepath.Join(p.Layout().Config, "platform.json"), "/state/secrets/platform": p.Layout().SecretsPlatform, "/state/platform-state": p.Layout().PlatformState} {
		found := false
		for _, m := range c.Mounts {
			if m.Destination == dst && m.Type == "bind" && filepath.Clean(m.Source) == filepath.Clean(src) {
				found = true
				if dst != "/state/platform-state" && m.RW {
					return nil, false, errors.New("platform configuration/secret mount is writable")
				}
			}
		}
		if !found {
			return nil, false, fmt.Errorf("platform container has a different %s binding", dst)
		}
	}
	// Docker does not promise mount-array order. Keep exact mount facts while
	// making repeated observations of one immutable object canonical.
	sort.Slice(c.Mounts, func(i, j int) bool {
		a, b := c.Mounts[i], c.Mounts[j]
		if a.Destination != b.Destination {
			return a.Destination < b.Destination
		}
		if a.Type != b.Type {
			return a.Type < b.Type
		}
		if a.Source != b.Source {
			return a.Source < b.Source
		}
		return !a.RW && b.RW
	})
	for i := 1; i < len(c.Mounts); i++ {
		if c.Mounts[i-1].Destination == c.Mounts[i].Destination {
			return nil, false, errors.New("platform observation repeats a mount destination")
		}
	}
	// The witness excludes only mutable runtime state; replacement/reconfiguration
	// cannot be confused with the exact object authorized by stop_intent.
	raw, _ := json.Marshal(struct {
		Format, ID, Image, Created string
		Config                     any
		Mounts                     any
	}{containerWitnessFormat, c.ID, c.Image, c.Created, c.Config, c.Mounts})
	return &ownedContainer{Format: containerWitnessFormat, ID: c.ID, Image: c.Image, Created: c.Created, Witness: sha256Hex(raw)}, c.State.Running, nil
}
func equalStrings(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}
func (p *Profile) ownedPlatform() (*ownedContainer, bool, error) {
	b, err := upgradeDocker("ps", "-a", "--no-trunc", "--filter", "label=com.docker.compose.project="+p.composeProject(), "--filter", "label=com.docker.compose.service=platform", "--format", "{{.ID}}")
	if err != nil {
		return nil, false, err
	}
	ids := strings.Fields(string(b))
	if len(ids) == 0 {
		return nil, false, nil
	}
	if len(ids) != 1 {
		return nil, false, errors.New("multiple platform containers require explicit reconciliation")
	}
	return p.inspectOwnedPlatform(ids[0])
}
func (p *Profile) composeCatalogCommand(verb, imageID string) ([]byte, error) {
	manifest, err := p.pinComposePlatform(imageID)
	if err != nil {
		return nil, err
	}
	service := "catalog-migrate"
	if verb == "preflight-archive" {
		service = "catalog-preflight"
	}
	args := []string{"compose", "--project-name", p.composeProject(), "-f", manifest, "--env-file", os.DevNull, "run", "--rm", "--no-deps", "-T", "--entrypoint", "/sentry/sentry-platform", service, verb, "-config", "/state/config/platform.json"}
	if service == "catalog-migrate" {
		args = append(args, "-owner-dsn-file", "/run/sentry-postgres/owner.dsn", "-runtime-role", p.postgres().RuntimeRole)
	}
	return upgradeDocker(args...)
}
func (p *Profile) composeUpgradeDriver(imageID string) (upgradeDriver, error) {
	var m composeManifest
	b, err := os.ReadFile(composeFile(p))
	if err != nil {
		return upgradeDriver{}, err
	}
	if err = json.Unmarshal(b, &m); err != nil {
		return upgradeDriver{}, err
	}
	image := m.Services["platform"].Image
	if imageID == "" {
		b, err = upgradeDocker("image", "inspect", "--format", "{{.Id}}", image)
		if err != nil {
			return upgradeDriver{}, err
		}
		imageID = strings.TrimSpace(string(b))
	}
	if p.customer() {
		r, err := p.release()
		if err != nil {
			return upgradeDriver{}, err
		}
		// The engine's image ID is the released configuration digest on the
		// classic image store or its manifest digest on Docker's containerd
		// image store.
		if !r.Runtime.Image.Identifies(imageID) {
			return upgradeDriver{}, errors.New("runtime image differs from the reviewed release digest")
		}
	}
	if !strings.HasPrefix(imageID, "sha256:") || len(imageID) != 71 {
		return upgradeDriver{}, errors.New("candidate runtime image has no content identity")
	}
	config, err := fileDigest(filepath.Join(p.Layout().Config, "platform.json"))
	if err != nil {
		return upgradeDriver{}, err
	}
	owner, err := fileDigest(filepath.Join(p.Layout().postgresSecrets(), "owner.dsn"))
	if err != nil {
		return upgradeDriver{}, err
	}
	runtime, err := fileDigest(filepath.Join(p.Layout().SecretsPlatform, "pg-runtime.dsn"))
	if err != nil {
		return upgradeDriver{}, err
	}
	d := upgradeDriver{CandidateSHA: strings.TrimPrefix(imageID, "sha256:"), ConfigSHA: config, SecretRefsSHA: sha256Hex([]byte(owner + ":" + runtime))}
	d.Preflight = func() error {
		if p.Archive == nil {
			return nil
		}
		_, err := p.composeCatalogCommand("preflight-archive", imageID)
		return err
	}
	d.Inspect = func() (upgradeInspection, error) {
		b, err := p.composeCatalogCommand("inspect-catalog", imageID)
		var s upgradeInspection
		if err != nil {
			return s, err
		}
		err = json.Unmarshal(b, &s)
		return s, err
	}
	d.Capture = func() (*pidRecord, string, bool, error) {
		c, running, err := p.ownedPlatform()
		if err != nil || c == nil {
			return nil, "", running, err
		}
		return nil, c.ID, running, nil
	}
	d.ContainerWitness = func(id string) (*ownedContainer, error) { c, _, err := p.inspectOwnedPlatform(id); return c, err }
	d.Stop = func(u *catalogUpgrade) error {
		c, _, err := p.inspectOwnedPlatform(u.OldContainer)
		if err != nil {
			return err
		}
		if u.ContainerWitness == nil || *u.ContainerWitness != *c {
			return errors.New("platform container changed after the durable stop intent")
		}
		if _, err := upgradeDocker("stop", "--time", "15", c.ID); err != nil {
			return err
		}
		after, running, err := p.inspectOwnedPlatform(c.ID)
		if err != nil {
			return err
		}
		if running || *after != *c {
			return errors.New("owned platform container exit was not confirmed")
		}
		return nil
	}
	d.Migrate = func() error { _, err := p.composeCatalogCommand("migrate-catalog", imageID); return err }
	return d, nil
}
func (p *Profile) prepareComposeUpgrade(out io.Writer) (string, error) {
	return p.prepareComposeUpgradeImage("", out)
}
func (p *Profile) prepareComposeUpgradeImage(imageID string, out io.Writer) (string, error) {
	d, err := p.composeUpgradeDriver(imageID)
	if err != nil {
		return "", err
	}
	u, err := prepareCatalogUpgrade(p, p.Digest(), d)
	if err != nil {
		return "", err
	}
	if u != nil {
		fmt.Fprintln(out, "  PostgreSQL catalog upgrade migrated; candidate start is fenced until artifacts are ready")
	}
	return p.pinComposePlatform("sha256:" + d.CandidateSHA)
}

func (p *Profile) allowComposePlatformStart(manifest string) error {
	if !p.composePostgres() {
		return nil
	}
	u, err := loadCatalogUpgrade(p)
	if err != nil || u == nil {
		return err
	}
	imageID, err := pinnedComposeImage(manifest)
	if err != nil {
		return err
	}
	d, err := p.composeUpgradeDriver(imageID)
	if err != nil {
		return err
	}
	s, err := d.Inspect()
	if err != nil {
		return err
	}
	if s.Current < u.SchemaFloor || s.Supported < u.SchemaFloor || s.TargetSHA != u.TargetSHA || s.HistorySHA != u.HistorySHA || (u.CatalogID != "" && s.CatalogID != u.CatalogID) {
		return errors.New("platform image fails the catalog target/history/schema floor")
	}
	if u.Phase != "complete" {
		if u.Phase != "migrated" && u.Phase != "artifacts_ready" && u.Phase != "started" {
			return errors.New("catalog upgrade unfinished; prepare must resume before platform start")
		}
		if d.CandidateSHA != u.CandidateSHA || d.ConfigSHA != u.ConfigSHA || d.SecretRefsSHA != u.SecretRefsSHA {
			return errors.New("catalog upgrade candidate/config/credentials changed")
		}
		owned, err := fileDigest(ownedPath(p.Layout()))
		if err != nil {
			return err
		}
		u.ArtifactsReady = true
		u.FinalOwnedSHA = owned
		u.Phase = "artifacts_ready"
		return u.save(p)
	}
	return nil
}
func (p *Profile) finishComposeUpgrade() error {
	if !p.composePostgres() {
		return nil
	}
	u, err := loadCatalogUpgrade(p)
	if err != nil || u == nil || u.Phase == "complete" {
		return err
	}
	c, running, err := p.ownedPlatform()
	if err != nil {
		return err
	}
	if !running || c == nil || strings.TrimPrefix(c.Image, "sha256:") != u.CandidateSHA {
		return errors.New("candidate platform instance was not confirmed")
	}
	d, err := p.composeUpgradeDriver(c.Image)
	if err != nil {
		return err
	}
	s, err := d.Inspect()
	if err != nil {
		return err
	}
	if s.TargetSHA != u.TargetSHA || s.HistorySHA != u.HistorySHA || s.Current < u.SchemaFloor || s.Installation != p.Installation {
		return errors.New("candidate initialized a different catalog")
	}
	if u.CatalogID != "" && s.CatalogID != u.CatalogID {
		return errors.New("catalog identity changed during candidate start")
	}
	if u.CatalogID == "" && s.CatalogID != u.BootstrapCatalogID {
		return errors.New("candidate bootstrap identity differs from durable intent")
	}
	if s.CatalogID == "" {
		return errors.New("candidate has not initialized the catalog")
	}
	u.CatalogID = s.CatalogID
	u.Phase = "complete"
	return u.save(p)
}

// Only admitted content IDs appear in the runtime execution manifest. Services
// sharing the platform image are pinned together; unrelated images are untouched.
// Catalog commands always use no-deps and cannot start the other services.
func (p *Profile) pinComposePlatform(imageID string) (string, error) {
	if !strings.HasPrefix(imageID, "sha256:") || len(imageID) != 71 || !artifactDigestRE.MatchString(strings.TrimPrefix(imageID, "sha256:")) {
		return "", errors.New("invalid pinned runtime image")
	}
	raw, err := p.reviewedComposeManifest()
	if err != nil {
		return "", err
	}
	var m composeManifest
	if err := json.Unmarshal(raw, &m); err != nil {
		return "", err
	}
	shared := m.Services["platform"].Image
	names := []string{"platform", "catalog-migrate", "catalog-preflight"}
	for _, name := range []string{"fixture", "gateway"} {
		if svc, ok := m.Services[name]; ok && svc.Image == shared {
			names = append(names, name)
		}
	}
	for _, name := range names {
		svc, ok := m.Services[name]
		if !ok && name == "catalog-preflight" {
			continue
		}
		if !ok {
			return "", errors.New("missing pinned runtime service")
		}
		svc.Image = imageID
		svc.Build = nil
		svc.PullPolicy = "never"
		m.Services[name] = svc
	}
	path := filepath.Join(p.Layout().Root, "upgrade-artifacts", "compose-"+strings.TrimPrefix(imageID, "sha256:")+".json")
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return "", err
	}
	if err := writeFile(path, renderJSON(m), 0600, true); err != nil {
		return "", err
	}
	return path, nil
}
func pinnedComposeImage(path string) (string, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	var m composeManifest
	if err := json.Unmarshal(raw, &m); err != nil {
		return "", err
	}
	return m.Services["platform"].Image, nil
}
