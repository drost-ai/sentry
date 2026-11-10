package localctl

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func testOwnedContainer(p *Profile) upgradeContainerInspect {
	c := upgradeContainerInspect{ID: strings.Repeat("a", 64), Image: "sha256:" + strings.Repeat("b", 64), Created: "2026-11-09T00:00:00Z"}
	c.Config.Cmd = []string{"/sentry/sentry-platform", "serve", "-config", "/state/config/platform.json"}
	c.Config.Labels = map[string]string{"com.docker.compose.project": p.composeProject(), "com.docker.compose.service": "platform", "ai.drost.sentry.installation": p.Installation, "ai.drost.sentry.component": "platform"}
	for dst, src := range map[string]string{"/state/config/platform.json": filepath.Join(p.Layout().Config, "platform.json"), "/state/secrets/platform": p.Layout().SecretsPlatform, "/state/platform-state": p.Layout().PlatformState} {
		c.Mounts = append(c.Mounts, struct {
			Type, Source, Destination string
			RW                        bool
		}{"bind", src, dst, dst == "/state/platform-state"})
	}
	c.State.Running = true
	return c
}
func TestComposeUpgradeOwnershipRefusesForeignBindings(t *testing.T) {
	p := upgradeTestProfile(t)
	original := upgradeDocker
	defer func() { upgradeDocker = original }()
	for _, alter := range []func(*upgradeContainerInspect){
		func(c *upgradeContainerInspect) { c.Config.Labels["ai.drost.sentry.installation"] = "another" },
		func(c *upgradeContainerInspect) { c.Config.Cmd[1] = "not-serve" },
		func(c *upgradeContainerInspect) { c.Mounts[0].Source = "/another/root" },
		func(c *upgradeContainerInspect) {
			for i := range c.Mounts {
				if c.Mounts[i].Destination == "/state/secrets/platform" {
					c.Mounts[i].RW = true
				}
			}
		},
	} {
		c := testOwnedContainer(p)
		alter(&c)
		upgradeDocker = func(args ...string) ([]byte, error) {
			if args[0] != "inspect" {
				t.Fatal("foreign container caused a mutation", args)
			}
			return json.Marshal([]upgradeContainerInspect{c})
		}
		if _, _, err := p.inspectOwnedPlatform(c.ID); err == nil {
			t.Fatal("foreign role/mount/labels admitted")
		}
	}
}
func TestComposeUpgradeStopUsesOnlyDurablyWitnessedID(t *testing.T) {
	p := upgradeTestProfile(t)
	for _, dir := range []string{p.Layout().Config, p.Layout().postgresSecrets(), p.Layout().SecretsPlatform} {
		if err := os.MkdirAll(dir, 0700); err != nil {
			t.Fatal(err)
		}
	}
	for _, path := range []string{composeFile(p), filepath.Join(p.Layout().Config, "platform.json"), filepath.Join(p.Layout().postgresSecrets(), "owner.dsn"), filepath.Join(p.Layout().SecretsPlatform, "pg-runtime.dsn")} {
		content := []byte("test")
		if path == composeFile(p) {
			content = renderJSON(composeManifest{Services: map[string]composeService{"platform": {Image: "candidate"}}})
		}
		if err := os.WriteFile(path, content, 0600); err != nil {
			t.Fatal(err)
		}
	}
	original := upgradeDocker
	defer func() { upgradeDocker = original }()
	c := testOwnedContainer(p)
	r, err := p.release()
	if err != nil {
		t.Fatal(err)
	}
	c.Image = r.Runtime.Image.ConfigDigest
	stops := 0
	upgradeDocker = func(args ...string) ([]byte, error) {
		switch args[0] {
		case "image":
			return []byte(c.Image), nil
		case "inspect":
			if args[len(args)-1] != c.ID {
				t.Fatal("observed a replacement name instead of exact ID", args)
			}
			return json.Marshal([]upgradeContainerInspect{c})
		case "stop":
			if args[len(args)-1] != c.ID {
				t.Fatal("stopped by name", args)
			}
			stops++
			c.State.Running = false
			return nil, nil
		default:
			return nil, errors.New("unexpected Docker action")
		}
	}
	d, err := p.composeUpgradeDriver("")
	if err != nil {
		t.Fatal(err)
	}
	w, _, err := p.inspectOwnedPlatform(c.ID)
	if err != nil {
		t.Fatal(err)
	}
	u := &catalogUpgrade{OldContainer: c.ID, ContainerWitness: w}
	c.Image = "sha256:" + strings.Repeat("c", 64)
	if err := d.Stop(u); err == nil || stops != 0 {
		t.Fatal("changed container was signaled", err, stops)
	}
	c.Image = w.Image
	if err := d.Stop(u); err != nil || stops != 1 || c.State.Running {
		t.Fatal("exact container stop not confirmed", err, stops)
	}
}

func TestComposeCatalogExecutionKeepsAdmittedImageAfterTagMoves(t *testing.T) {
	p := upgradeTestProfile(t)
	p.Catalog.PostgreSQL.Compose = true
	for _, dir := range []string{p.Layout().Config, p.Layout().postgresSecrets(), p.Layout().SecretsPlatform} {
		if err := os.MkdirAll(dir, 0700); err != nil {
			t.Fatal(err)
		}
	}
	for _, path := range []string{filepath.Join(p.Layout().Config, "platform.json"), filepath.Join(p.Layout().postgresSecrets(), "owner.dsn"), filepath.Join(p.Layout().SecretsPlatform, "pg-runtime.dsn")} {
		if err := os.WriteFile(path, []byte("test"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	r, err := p.release()
	if err != nil {
		t.Fatal(err)
	}
	a := r.Runtime.Image.ConfigDigest
	// Exercise the reviewed generated manifest. Unreviewed build directives
	// are now refused before pinning, rather than normalized into execution.
	generated, err := renderCustomerRuntime(p)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(composeFile(p), generated, 0600); err != nil {
		t.Fatal(err)
	}
	original := upgradeDocker
	defer func() { upgradeDocker = original }()
	tag := a
	lookups, executed := 0, 0
	upgradeDocker = func(args ...string) ([]byte, error) {
		if args[0] == "image" {
			lookups++
			return []byte(tag), nil
		}
		if args[0] != "compose" {
			t.Fatal("unexpected action", args)
		}
		file := ""
		for i, arg := range args {
			if arg == "-f" {
				file = args[i+1]
			}
		}
		raw, err := os.ReadFile(file)
		if err != nil {
			return nil, err
		}
		var pinned composeManifest
		if err := json.Unmarshal(raw, &pinned); err != nil {
			return nil, err
		}
		for _, name := range []string{"platform", "catalog-migrate"} {
			svc := pinned.Services[name]
			if svc.Image != a || svc.Build != nil || svc.PullPolicy != "never" {
				t.Fatal("mutable image executed", name, svc)
			}
		}
		if !strings.Contains(strings.Join(args, " "), "--no-deps") {
			t.Fatal("migration may start unrelated dependencies")
		}
		executed++
		return json.Marshal(upgradeInspection{Current: 11, Supported: 11})
	}
	d, err := p.composeUpgradeDriver("")
	if err != nil {
		t.Fatal(err)
	}
	tag = "sha256:" + strings.Repeat("c", 64)
	if _, err := d.Inspect(); err != nil {
		t.Fatal(err)
	}
	if err := d.Migrate(); err != nil {
		t.Fatal(err)
	}
	if lookups != 1 || executed != 2 {
		t.Fatal("artifact was resolved again after admission", lookups, executed)
	}
	if _, err := p.composeUpgradeDriver(""); err == nil {
		t.Fatal("tag drift from reviewed release admitted")
	}
	raw, err := os.ReadFile(composeFile(p))
	if err != nil {
		t.Fatal(err)
	}
	var changed composeManifest
	if err := json.Unmarshal(raw, &changed); err != nil {
		t.Fatal(err)
	}
	svc := changed.Services["platform"]
	svc.Command = []string{"/unreviewed-customer-program"}
	changed.Services["platform"] = svc
	if err := os.WriteFile(composeFile(p), renderJSON(changed), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Inspect(); !errors.Is(err, ErrArtifactDrift) {
		t.Fatal("customer manifest drift executed after image admission", err)
	}
	if executed != 2 {
		t.Fatal("unreviewed customer manifest reached Docker execution", executed)
	}
}

func TestCustomerPostgresRequiresBootstrapCapableRelease(t *testing.T) {
	if platformFeatureCatalogBootstrap != "catalog_bootstrap_identity_v1" {
		t.Fatal("bootstrap feature drift")
	}
	original := testPlatformFeatures
	var old []string
	for _, feature := range original {
		if feature != platformFeatureCatalogBootstrap {
			old = append(old, feature)
		}
	}
	testPlatformFeatures = old
	t.Cleanup(func() { testPlatformFeatures = original })
	path := writeCustomerProfile(t, func(m map[string]any) {
		m["catalog"] = map[string]any{"backend": "postgresql", "postgresql": map[string]any{"schema": "sentry", "runtime_role": "runtime", "compose": true}}
	})
	p, err := LoadProfile(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := BuildPlan(p); err == nil || !strings.Contains(err.Error(), "bootstrap") {
		t.Fatal("unreadable bootstrap configuration admitted", err)
	}
	if _, exists := p.PlatformConfig()["catalog_bootstrap_file"]; exists {
		t.Fatal("old release given unknown configuration")
	}
}

func TestComposeOwnershipWitnessCanonicalizesMountOrder(t *testing.T) {
	p := upgradeTestProfile(t)
	original := upgradeDocker
	defer func() { upgradeDocker = original }()
	c := testOwnedContainer(p)
	upgradeDocker = func(args ...string) ([]byte, error) {
		if args[0] != "inspect" {
			t.Fatal("unexpected mutation", args)
		}
		return json.Marshal([]upgradeContainerInspect{c})
	}
	first, _, err := p.inspectOwnedPlatform(c.ID)
	if err != nil {
		t.Fatal(err)
	}
	originalMounts := append(c.Mounts[:0:0], c.Mounts...)
	if len(originalMounts) != 3 {
		t.Fatal("fixture must have three mandatory mounts")
	}
	for _, order := range [][3]int{{0, 1, 2}, {0, 2, 1}, {1, 0, 2}, {1, 2, 0}, {2, 0, 1}, {2, 1, 0}} {
		c.Mounts = append(c.Mounts[:0:0], originalMounts[order[0]], originalMounts[order[1]], originalMounts[order[2]])
		next, _, err := p.inspectOwnedPlatform(c.ID)
		if err != nil {
			t.Fatal(err)
		}
		if *first != *next {
			t.Fatal("same exact mount set changed ownership witness")
		}
	}

	// Unrelated additional writable mounts still alter the exact witness; an
	// observation reorder must never authorize a real reconfiguration.
	c.Mounts = append(c.Mounts, struct {
		Type, Source, Destination string
		RW                        bool
	}{"bind", "/other/private", "/extra", true})
	changed, _, err := p.inspectOwnedPlatform(c.ID)
	if err != nil {
		t.Fatal(err)
	}
	if first.Witness == changed.Witness {
		t.Fatal("canonicalization hid real mount change")
	}
}

func TestCanonicalContainerWitnessStillRefusesRealChangesBeforeStop(t *testing.T) {
	p := upgradeTestProfile(t)
	for _, dir := range []string{p.Layout().Config, p.Layout().postgresSecrets(), p.Layout().SecretsPlatform} {
		if err := os.MkdirAll(dir, 0700); err != nil {
			t.Fatal(err)
		}
	}
	for _, path := range []string{composeFile(p), filepath.Join(p.Layout().Config, "platform.json"), filepath.Join(p.Layout().postgresSecrets(), "owner.dsn"), filepath.Join(p.Layout().SecretsPlatform, "pg-runtime.dsn")} {
		data := []byte("test")
		if path == composeFile(p) {
			data = renderJSON(composeManifest{Services: map[string]composeService{"platform": {Image: "candidate"}}})
		}
		if err := os.WriteFile(path, data, 0600); err != nil {
			t.Fatal(err)
		}
	}
	old := upgradeDocker
	defer func() { upgradeDocker = old }()
	c := testOwnedContainer(p)
	r, err := p.release()
	if err != nil {
		t.Fatal(err)
	}
	c.Image = r.Runtime.Image.ConfigDigest
	stops := 0
	upgradeDocker = func(args ...string) ([]byte, error) {
		switch args[0] {
		case "image":
			return []byte(c.Image), nil
		case "inspect":
			return json.Marshal([]upgradeContainerInspect{c})
		case "stop":
			stops++
			return nil, nil
		}
		return nil, errors.New("unexpected Docker operation")
	}
	d, err := p.composeUpgradeDriver("")
	if err != nil {
		t.Fatal(err)
	}
	witness, _, err := p.inspectOwnedPlatform(c.ID)
	if err != nil {
		t.Fatal(err)
	}
	c.Mounts = append(c.Mounts, struct {
		Type, Source, Destination string
		RW                        bool
	}{"bind", "/new/source", "/extra", true})
	if err := d.Stop(&catalogUpgrade{OldContainer: c.ID, ContainerWitness: witness}); err == nil {
		t.Fatal("real mount addition authorized stop")
	}
	if stops != 0 {
		t.Fatal("changed object was signaled", stops)
	}
	c.Mounts = c.Mounts[:len(c.Mounts)-1]
	c.Image = "sha256:" + strings.Repeat("c", 64)
	if err := d.Stop(&catalogUpgrade{OldContainer: c.ID, ContainerWitness: witness}); err == nil {
		t.Fatal("real image change authorized stop")
	}
	if stops != 0 {
		t.Fatal("changed image was signaled", stops)
	}
}
