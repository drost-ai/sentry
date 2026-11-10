package localctl

import (
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/drost-ai/sentry/internal/seal"
)

func composeBuildFixture(t *testing.T) (*Profile, string) {
	t.Helper()
	root, p := composeRepo(t)
	p.Catalog = &CatalogProfile{Backend: "postgresql", PostgreSQL: &PostgreSQLProfile{Compose: true, Schema: "sentry_catalog", RuntimeRole: "sentry_runtime"}}
	applied(t, p)
	for _, dir := range []string{p.Layout().Config, p.Layout().SecretsPlatform, p.Layout().SecretsGateway} {
		if err := os.MkdirAll(dir, 0700); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := seal.GenerateKeyFile(filepath.Join(p.Layout().SecretsPlatform, "platform.key"), "platform-evidence"); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"platform", "gateway"} {
		if err := os.WriteFile(filepath.Join(p.Layout().Config, name+".json"), []byte("{}"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	return p, root
}

func TestComposeBuildReceiptCapturesUniqueReferenceAndReusesExactImage(t *testing.T) {
	p, _ := composeBuildFixture(t)
	origBuild, origDocker := buildComposeRuntime, upgradeDocker
	t.Cleanup(func() { buildComposeRuntime, upgradeDocker = origBuild, origDocker })
	want := "sha256:" + strings.Repeat("a", 64)
	foreign := "sha256:" + strings.Repeat("b", 64)
	refs := map[string]string{p.composeImage(): foreign}
	builds := 0
	retained := ""
	buildComposeRuntime = func(_ *Profile, path string, _ io.Writer) error {
		builds++
		raw, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		var m composeManifest
		if err := json.Unmarshal(raw, &m); err != nil {
			return err
		}
		ref := m.Services["platform"].Image
		if ref == p.composeImage() || !strings.HasPrefix(ref, p.composeProject()+"-build:") {
			t.Fatal("build result depends on shared tag", ref)
		}
		if m.Services["platform"].Build == nil {
			t.Fatal("builder lost reviewed build specification")
		}
		retained = ref
		refs[ref] = want
		refs[p.composeImage()] = foreign // Another build moves the shared tag.
		return nil
	}
	upgradeDocker = func(args ...string) ([]byte, error) {
		if args[0] == "compose" || args[0] == "ps" {
			return nil, nil
		} // No existing platform.
		if args[0] != "image" || args[1] != "inspect" {
			t.Fatal("unexpected Docker action", args)
		}
		ref := args[len(args)-1]
		if ref == want {
			return []byte(want), nil
		}
		if id, ok := refs[ref]; ok {
			return []byte(id), nil
		}
		return nil, errors.New("No such image")
	}
	for range 2 {
		got, err := p.composeBuiltRuntime(io.Discard)
		if err != nil {
			t.Fatal(err)
		}
		if got != want {
			t.Fatal("shared mutable tag selected different code", got)
		}
	}
	if builds != 1 || refs[retained] != want {
		t.Fatal("unchanged inputs rebuilt or retained reference lost", builds, retained)
	}
}

func TestComposeBuildReceiptRefusesInputDriftAndAuthenticatedRecordTampering(t *testing.T) {
	for _, variant := range []string{"during-build", "receipt", "mode", "scope"} {
		t.Run(variant, func(t *testing.T) {
			p, root := composeBuildFixture(t)
			oldBuild, oldDocker := buildComposeRuntime, upgradeDocker
			t.Cleanup(func() { buildComposeRuntime, upgradeDocker = oldBuild, oldDocker })
			builds := 0
			id := "sha256:" + strings.Repeat("a", 64)
			buildComposeRuntime = func(_ *Profile, _ string, _ io.Writer) error {
				builds++
				if variant == "during-build" {
					return os.WriteFile(filepath.Join(root, "cmd/x/main.go"), []byte("changed while building"), 0600)
				}
				return nil
			}
			upgradeDocker = func(args ...string) ([]byte, error) {
				if args[0] == "compose" || args[0] == "ps" {
					return nil, nil
				}
				return []byte(id), nil
			}
			_, err := p.composeBuiltRuntime(io.Discard)
			if variant == "during-build" {
				if !errors.Is(err, ErrArtifactDrift) {
					t.Fatal("unreviewed source bound to image", err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			paths, _ := filepath.Glob(filepath.Join(p.Layout().Root, "upgrade-artifacts", "built-runtime-*.json"))
			if len(paths) != 1 {
				t.Fatal(paths)
			}
			raw, _ := os.ReadFile(paths[0])
			var r composeBuildReceipt
			if err := json.Unmarshal(raw, &r); err != nil {
				t.Fatal(err)
			}
			if variant == "receipt" {
				r.Image = "sha256:" + strings.Repeat("b", 64)
			}
			if variant == "scope" {
				r.Inputs.Installation = "another-installation"
			}
			if err := os.WriteFile(paths[0], renderJSON(r), 0600); err != nil {
				t.Fatal(err)
			}
			if variant == "mode" {
				if err := os.Chmod(paths[0], 0644); err != nil {
					t.Fatal(err)
				}
			}
			if _, err := p.composeBuiltRuntime(io.Discard); err == nil {
				t.Fatal("unverified image receipt accepted")
			}
			if builds != 1 {
				t.Fatal("corrupt provenance caused an unreviewed rebuild")
			}
		})
	}
}

func TestComposeSharedRuntimePinsAndConfigurationChangesAreSeparate(t *testing.T) {
	p, _ := composeBuildFixture(t)
	id := "sha256:" + strings.Repeat("a", 64)
	path, err := p.pinComposePlatform(id)
	if err != nil {
		t.Fatal(err)
	}
	first, err := p.pinComposeRuntimeInputs(path)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(first)
	if err != nil {
		t.Fatal(err)
	}
	var before composeManifest
	if err := json.Unmarshal(raw, &before); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"platform", "gateway", "fixture", "catalog-migrate"} {
		svc := before.Services[name]
		if svc.Image != id || svc.Build != nil || svc.PullPolicy != "never" {
			t.Fatal("shared runtime was rebuilt or selected through a mutable tag", name, svc)
		}
	}
	again, err := p.pinComposeRuntimeInputs(path)
	if err != nil || again != first {
		t.Fatal("unchanged configuration did not keep the same manifest", again, err)
	}
	if err := os.WriteFile(filepath.Join(p.Layout().Config, "platform.json"), []byte(`{"changed":true}`), 0600); err != nil {
		t.Fatal(err)
	}
	next, err := p.pinComposeRuntimeInputs(path)
	if err != nil {
		t.Fatal(err)
	}
	raw, _ = os.ReadFile(next)
	var after composeManifest
	json.Unmarshal(raw, &after)
	if after.Services["platform"].Labels["ai.drost.sentry.config-sha256"] == before.Services["platform"].Labels["ai.drost.sentry.config-sha256"] {
		t.Fatal("changed bound configuration left a running process stale")
	}
	if after.Services["gateway"].Labels["ai.drost.sentry.config-sha256"] != before.Services["gateway"].Labels["ai.drost.sentry.config-sha256"] {
		t.Fatal("unrelated gateway input changed")
	}
	if err := os.WriteFile(filepath.Join(p.Layout().SecretsPlatform, "new-secret"), []byte("test-value"), 0600); err != nil {
		t.Fatal(err)
	}
	if got, err := p.pinComposeRuntimeInputs(path); err != nil || got == next {
		t.Fatal("secret input change was not reflected", got, err)
	}
}

func TestComposeMissingProvenanceOrImageNeverRebuildsOverLivePlatform(t *testing.T) {
	for _, priorReceipt := range []bool{false, true} {
		t.Run(map[bool]string{false: "missing receipt", true: "missing retained image"}[priorReceipt], func(t *testing.T) {
			p, _ := composeBuildFixture(t)
			oldBuild, oldDocker := buildComposeRuntime, upgradeDocker
			t.Cleanup(func() { buildComposeRuntime, upgradeDocker = oldBuild, oldDocker })
			c := testOwnedContainer(p)
			builds := 0
			live, available := false, true
			buildComposeRuntime = func(*Profile, string, io.Writer) error { builds++; return nil }
			upgradeDocker = func(args ...string) ([]byte, error) {
				switch args[0] {
				case "ps":
					if live {
						return []byte(c.ID), nil
					}
					return nil, nil
				case "inspect":
					return json.Marshal([]upgradeContainerInspect{c})
				case "image":
					if !available {
						return nil, errors.New("No such image")
					}
					return []byte(c.Image), nil
				default:
					t.Fatal("unexpected Docker effect", args)
					return nil, nil
				}
			}
			if priorReceipt {
				if _, err := p.composeBuiltRuntime(io.Discard); err != nil {
					t.Fatal(err)
				}
			}
			before := builds
			live, available = true, false
			if _, err := p.composeBuiltRuntime(io.Discard); err == nil {
				t.Fatal("rebuilt over a serving platform without its exact retained image/provenance")
			}
			if builds != before {
				t.Fatal("a different runtime was built before reconciling the live owner")
			}
		})
	}
}

func TestComposeReviewedNewSourceBuildKeepsOldOwnerAndUnchangedSourceReuses(t *testing.T) {
	p, root := composeBuildFixture(t)
	oldBuild, oldDocker := buildComposeRuntime, upgradeDocker
	t.Cleanup(func() { buildComposeRuntime, upgradeDocker = oldBuild, oldDocker })
	c := testOwnedContainer(p)
	builds := 0
	live := false
	current := c.Image
	buildComposeRuntime = func(*Profile, string, io.Writer) error {
		builds++
		if builds == 2 {
			current = "sha256:" + strings.Repeat("c", 64)
		}
		return nil
	}
	upgradeDocker = func(args ...string) ([]byte, error) {
		switch args[0] {
		case "ps":
			if live {
				return []byte(c.ID), nil
			}
			return nil, nil
		case "inspect":
			return json.Marshal([]upgradeContainerInspect{c})
		case "image":
			return []byte(current), nil
		default:
			t.Fatal("unexpected effect on serving owner", args)
			return nil, nil
		}
	}
	first, err := p.composeBuiltRuntime(io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	live = true
	if err := os.WriteFile(filepath.Join(root, "cmd/x/main.go"), []byte("package main\n// reviewed update\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := p.composeBuiltRuntime(io.Discard); !errors.Is(err, ErrArtifactDrift) {
		t.Fatal("source changed without an applied review", err)
	}
	applied(t, p)
	next, err := p.composeBuiltRuntime(io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	if next == first || builds != 2 {
		t.Fatal("new source did not get its own captured result", next, builds)
	}
	// The build itself must not stop or replace the previous platform.
	if !c.State.Running || c.Image != first {
		t.Fatal("building a candidate altered the live owner")
	}
	if again, err := p.composeBuiltRuntime(io.Discard); err != nil || again != next || builds != 2 {
		t.Fatal("same code was rebuilt", again, builds, err)
	}
}

func TestComposeReceiptReuseStillRechecksReviewedInputs(t *testing.T) {
	p, root := composeBuildFixture(t)
	oldBuild, oldDocker := buildComposeRuntime, upgradeDocker
	t.Cleanup(func() { buildComposeRuntime, upgradeDocker = oldBuild, oldDocker })
	id := "sha256:" + strings.Repeat("a", 64)
	mutate := false
	builds := 0
	buildComposeRuntime = func(*Profile, string, io.Writer) error { builds++; return nil }
	upgradeDocker = func(args ...string) ([]byte, error) {
		if args[0] == "ps" {
			return nil, nil
		}
		if mutate {
			if err := os.WriteFile(filepath.Join(root, "cmd/x/main.go"), []byte("changed during image lookup"), 0600); err != nil {
				t.Fatal(err)
			}
		}
		return []byte(id), nil
	}
	if _, err := p.composeBuiltRuntime(io.Discard); err != nil {
		t.Fatal(err)
	}
	mutate = true
	if _, err := p.composeBuiltRuntime(io.Discard); !errors.Is(err, ErrArtifactDrift) {
		t.Fatal("cached image hid source drift during admission", err)
	}
	if builds != 1 {
		t.Fatal("source drift triggered a build before review")
	}
}

func TestComposeManifestDriftCannotBecomeBuildOrExecutionProvenance(t *testing.T) {
	for _, when := range []string{"before-pin", "during-build", "during-reuse"} {
		t.Run(when, func(t *testing.T) {
			p, _ := composeBuildFixture(t)
			oldBuild, oldDocker := buildComposeRuntime, upgradeDocker
			t.Cleanup(func() { buildComposeRuntime, upgradeDocker = oldBuild, oldDocker })
			id := "sha256:" + strings.Repeat("a", 64)
			mutate := false
			change := func() {
				raw, err := os.ReadFile(composeFile(p))
				if err != nil {
					t.Fatal(err)
				}
				var m composeManifest
				json.Unmarshal(raw, &m)
				s := m.Services["platform"]
				s.Command = []string{"/unreviewed-program"}
				s.Build = &composeBuild{Context: "/unreviewed-context", Dockerfile: "foreign"}
				m.Services["platform"] = s
				if err := os.WriteFile(composeFile(p), renderJSON(m), 0600); err != nil {
					t.Fatal(err)
				}
			}
			buildComposeRuntime = func(_ *Profile, path string, _ io.Writer) error {
				raw, _ := os.ReadFile(path)
				var m composeManifest
				json.Unmarshal(raw, &m)
				if m.Services["platform"].Build.Context == "/unreviewed-context" {
					t.Fatal("mutable manifest selected build inputs")
				}
				if when == "during-build" {
					change()
				}
				return nil
			}
			upgradeDocker = func(args ...string) ([]byte, error) {
				if args[0] == "ps" {
					return nil, nil
				}
				if mutate {
					change()
				}
				return []byte(id), nil
			}
			if when == "before-pin" {
				change()
				if _, err := p.pinComposePlatform(id); !errors.Is(err, ErrArtifactDrift) {
					t.Fatal("unreviewed execution manifest admitted", err)
				}
				return
			}
			if when == "during-reuse" {
				if _, err := p.composeBuiltRuntime(io.Discard); err != nil {
					t.Fatal(err)
				}
				mutate = true
			}
			if _, err := p.composeBuiltRuntime(io.Discard); !errors.Is(err, ErrArtifactDrift) {
				t.Fatal("manifest drift got authenticated as source provenance", err)
			}
		})
	}
}

func TestComposeBuildRetainedReferenceAndPrivateDirectoryAreRequired(t *testing.T) {
	for _, variant := range []string{"missing-reference", "conflicting-reference", "writable-directory"} {
		t.Run(variant, func(t *testing.T) {
			p, _ := composeBuildFixture(t)
			oldBuild, oldDocker := buildComposeRuntime, upgradeDocker
			t.Cleanup(func() { buildComposeRuntime, upgradeDocker = oldBuild, oldDocker })
			id := "sha256:" + strings.Repeat("a", 64)
			bad := false
			builds := 0
			buildComposeRuntime = func(*Profile, string, io.Writer) error { builds++; return nil }
			upgradeDocker = func(args ...string) ([]byte, error) {
				if args[0] == "ps" {
					return nil, nil
				}
				if bad && strings.HasPrefix(args[len(args)-1], p.composeProject()+"-build:") {
					if variant == "missing-reference" {
						return nil, errors.New("No such image")
					}
					return []byte("sha256:" + strings.Repeat("b", 64)), nil
				}
				return []byte(id), nil
			}
			if _, err := p.composeBuiltRuntime(io.Discard); err != nil {
				t.Fatal(err)
			}
			bad = true
			if variant == "writable-directory" {
				if err := os.Chmod(filepath.Join(p.Layout().Root, "upgrade-artifacts"), 0777); err != nil {
					t.Fatal(err)
				}
			}
			if _, err := p.composeBuiltRuntime(io.Discard); err == nil {
				t.Fatal("lost/conflicting retention or writable artifact namespace accepted")
			}
			if builds != 1 {
				t.Fatal("invalid retained state silently rebuilt code")
			}
		})
	}
}

func TestComposeGatewayReconciliationRefreshesCredentialLabelBeforeStartup(t *testing.T) {
	p, _ := composeBuildFixture(t)
	id := "sha256:" + strings.Repeat("a", 64)
	token := filepath.Join(p.Layout().SecretsGateway, "producer.token")
	if err := os.WriteFile(token, []byte("old-credential"), 0600); err != nil {
		t.Fatal(err)
	}
	path, err := p.pinComposePlatform(id)
	if err != nil {
		t.Fatal(err)
	}
	path, err = p.pinComposeRuntimeInputs(path)
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := os.ReadFile(path)
	var before composeManifest
	json.Unmarshal(raw, &before)
	oldRun := runComposeGateway
	t.Cleanup(func() { runComposeGateway = oldRun })
	reconciled, started := false, false
	runComposeGateway = func(_ *Profile, path string, _ io.Writer) error {
		if !reconciled {
			t.Fatal("gateway started before reconciliation")
		}
		started = true
		raw, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		var m composeManifest
		if err := json.Unmarshal(raw, &m); err != nil {
			return err
		}
		if m.Services["gateway"].Labels["ai.drost.sentry.config-sha256"] == before.Services["gateway"].Labels["ai.drost.sentry.config-sha256"] {
			t.Fatal("gateway retained the revoked credential label")
		}
		if m.Services["platform"].Labels["ai.drost.sentry.config-sha256"] != before.Services["platform"].Labels["ai.drost.sentry.config-sha256"] {
			t.Fatal("gateway reconciliation changed the platform admission label")
		}
		if m.Services["gateway"].Image != id {
			t.Fatal("credential refresh selected a different runtime")
		}
		return nil
	}
	err = p.reconcileAndStartComposeGateway(path, io.Discard, func(*Profile, io.Writer) error {
		reconciled = true
		return os.WriteFile(token, []byte("rotated-credential"), 0600)
	})
	if err != nil || !started {
		t.Fatal("reconciled gateway did not start", err)
	}
}
