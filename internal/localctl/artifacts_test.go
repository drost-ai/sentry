package localctl

import (
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func copyFile(t *testing.T, src, dst string) {
	t.Helper()
	data, err := os.ReadFile(src)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Dir(dst), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(dst, data, 0o600); err != nil {
		t.Fatal(err)
	}
}

// composeRepo lays out a build context like the repository's: the shipped
// manifest, Dockerfile and .dockerignore allowlist, plus a few sources.
func composeRepo(t *testing.T) (root string, p *Profile) {
	t.Helper()
	root = t.TempDir()
	for _, name := range []string{"profile.json", "compose.yaml", "Dockerfile"} {
		copyFile(t, filepath.Join("..", "..", "deploy", "compose", name), filepath.Join(root, "deploy", "compose", name))
	}
	copyFile(t, filepath.Join("..", "..", ".dockerignore"), filepath.Join(root, ".dockerignore"))
	for name, body := range map[string]string{"go.mod": "module example\n", "go.sum": "", "cmd/x/main.go": "package main\n", "internal/y/y.go": "package y\n", "README.md": "outside the context\n"} {
		path := filepath.Join(root, name)
		os.MkdirAll(filepath.Dir(path), 0o700)
		if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	p, err := LoadProfile(filepath.Join(root, "deploy", "compose", "profile.json"))
	if err != nil {
		t.Fatal(err)
	}
	return root, p
}

func planDigestOf(t *testing.T, p *Profile) string {
	t.Helper()
	plan, err := BuildPlan(p)
	if err != nil {
		t.Fatal(err)
	}
	return plan.Digest
}

func edit(t *testing.T, path, old, new string) {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), old) {
		t.Fatalf("%s does not contain %q", path, old)
	}
	if err := os.WriteFile(path, []byte(strings.Replace(string(data), old, new, 1)), 0o600); err != nil {
		t.Fatal(err)
	}
}

// PF-12 LEAD-06: a reviewed Compose plan binds what start executes. Any
// change to container privileges or mounts, the Dockerfile or the build
// sources changes the plan digest; files outside the build context do not.
func TestComposePlanBindsExecutableInputs(t *testing.T) {
	root, p := composeRepo(t)
	manifest := filepath.Join(root, "deploy", "compose", "compose.yaml")
	cases := []struct {
		name   string
		change func()
	}{
		{"read_only", func() { edit(t, manifest, "read_only: true", "read_only: false") }},
		{"capabilities", func() { edit(t, manifest, "cap_drop: [ALL]", "cap_drop: []") }},
		{"mounts", func() {
			edit(t, manifest, "/state/secrets/platform:ro", "/state/secrets/platform:rw")
		}},
		{"dockerfile", func() {
			f, _ := os.OpenFile(filepath.Join(root, "deploy", "compose", "Dockerfile"), os.O_APPEND|os.O_WRONLY, 0)
			f.WriteString("# changed\n")
			f.Close()
		}},
		{"build_source", func() {
			os.WriteFile(filepath.Join(root, "internal", "y", "y.go"), []byte("package y // changed\n"), 0o600)
		}},
		{"new_build_source", func() { os.WriteFile(filepath.Join(root, "cmd", "x", "extra.go"), []byte("package main\n"), 0o600) }},
		{"build_allowlist", func() {
			f, _ := os.OpenFile(filepath.Join(root, ".dockerignore"), os.O_APPEND|os.O_WRONLY, 0)
			f.WriteString("!README.md\n")
			f.Close()
		}},
	}
	for _, tc := range cases {
		before := planDigestOf(t, p)
		tc.change()
		if planDigestOf(t, p) == before {
			t.Errorf("%s: plan digest unchanged after changing an executable input", tc.name)
		}
	}
	before := planDigestOf(t, p)
	os.WriteFile(filepath.Join(root, "notes.txt"), []byte("not in the build context\n"), 0o600)
	if planDigestOf(t, p) != before {
		t.Error("a file outside the build allowlist changed the plan")
	}
}

// A manifest or context the plan cannot bind is refused, not silently
// unbound.
func TestComposePlanRefusesUnbindableInputs(t *testing.T) {
	root, p := composeRepo(t)
	edit(t, filepath.Join(root, ".dockerignore"), "*\n", "")
	if _, err := BuildPlan(p); err == nil || !strings.Contains(err.Error(), ".dockerignore") {
		t.Fatalf("non-allowlist .dockerignore: %v", err)
	}
	root, p = composeRepo(t)
	edit(t, filepath.Join(root, "deploy", "compose", "compose.yaml"), "    dockerfile: deploy/compose/Dockerfile\n", "")
	if _, err := BuildPlan(p); err == nil || !strings.Contains(err.Error(), "build.dockerfile") {
		t.Fatalf("manifest without a declared Dockerfile: %v", err)
	}
	// PF-12 R2-03: BuildKit prefers <Dockerfile>.dockerignore over the
	// context's file, so even a well-formed allowlist there is refused.
	root, p = composeRepo(t)
	copyFile(t, filepath.Join(root, ".dockerignore"), filepath.Join(root, "deploy", "compose", "Dockerfile.dockerignore"))
	if _, err := BuildPlan(p); err == nil || !strings.Contains(err.Error(), "Dockerfile.dockerignore") {
		t.Fatalf("Dockerfile-specific ignore file: %v", err)
	}
	for _, key := range []string{"env_file: extra.env", "additional_contexts:", "dockerfile_inline: FROM scratch"} {
		root, p = composeRepo(t)
		edit(t, filepath.Join(root, "deploy", "compose", "compose.yaml"), "  image: drost-sentry-dev:local\n", "  image: drost-sentry-dev:local\n  "+key+"\n")
		if _, err := BuildPlan(p); err == nil || !strings.Contains(err.Error(), strings.Split(key, ":")[0]) {
			t.Fatalf("manifest using %s: %v", key, err)
		}
	}
}

// Shell variables would override the applied compose.env (Compose prefers
// them) or redirect Compose; the start environment drops them.
func TestComposeEnvironmentIgnoresShellOverrides(t *testing.T) {
	got := composeEnviron([]string{"PATH=/bin", "SENTRY_UID=0", "SENTRY_STATE=/", "COMPOSE_FILE=other.yaml", "DOCKER_HOST=unix:///var/run/docker.sock"})
	if strings.Join(got, " ") != "PATH=/bin DOCKER_HOST=unix:///var/run/docker.sock" {
		t.Fatalf("compose environment %v", got)
	}
}

// Start refuses inputs that differ from the applied plan, in both modes,
// before running anything.
func TestStartRefusesArtifactDrift(t *testing.T) {
	t.Run("compose", func(t *testing.T) {
		root, p := composeRepo(t)
		plan, err := BuildPlan(p)
		if err != nil {
			t.Fatal(err)
		}
		os.MkdirAll(p.Layout().Root, 0o700)
		if err := saveOwned(p, &Owned{Format: OwnedFormat, Installation: p.Installation, Mode: p.Mode, ProfileDigest: p.Digest(), Binaries: plan.Binaries, Artifacts: plan.Artifacts}); err != nil {
			t.Fatal(err)
		}
		edit(t, filepath.Join(root, "deploy", "compose", "compose.yaml"), "read_only: true", "read_only: false")
		if err := Start(p, io.Discard); !errors.Is(err, ErrArtifactDrift) || !strings.Contains(err.Error(), "compose-manifest") {
			t.Fatalf("compose start with a changed manifest: %v", err)
		}
		status, err := Status(p)
		if err != nil {
			t.Fatal(err)
		}
		if len(status.ArtifactDrift) != 1 || status.ArtifactDrift[0] != "compose-manifest" {
			t.Fatalf("status drift %v", status.ArtifactDrift)
		}
	})
	t.Run("compose_ignore_override", func(t *testing.T) {
		// An override that appears after apply is refused at start and
		// reported as drift (absent to present).
		root, p := composeRepo(t)
		plan, err := BuildPlan(p)
		if err != nil {
			t.Fatal(err)
		}
		os.MkdirAll(p.Layout().Root, 0o700)
		if err := saveOwned(p, &Owned{Format: OwnedFormat, Installation: p.Installation, Mode: p.Mode, ProfileDigest: p.Digest(), Binaries: plan.Binaries, Artifacts: plan.Artifacts}); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(root, "deploy", "compose", "Dockerfile.dockerignore"), []byte("internal/y/y.go\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := Start(p, io.Discard); err == nil || !strings.Contains(err.Error(), "Dockerfile.dockerignore") {
			t.Fatalf("compose start with a Dockerfile-specific ignore file: %v", err)
		}
		status, err := Status(p)
		if err != nil {
			t.Fatal(err)
		}
		if len(status.ArtifactDrift) != len(plan.Artifacts) {
			t.Fatalf("status drift %v", status.ArtifactDrift)
		}
	})
	t.Run("native", func(t *testing.T) {
		dir := t.TempDir()
		copyFile(t, filepath.Join("..", "..", "deploy", "native", "profile.json"), filepath.Join(dir, "profile.json"))
		for _, b := range Binaries {
			path := filepath.Join(dir, "bin", b)
			os.MkdirAll(filepath.Dir(path), 0o700)
			os.WriteFile(path, []byte("#!/bin/sh\nexit 1\n"), 0o700)
		}
		data, _ := os.ReadFile(filepath.Join(dir, "profile.json"))
		var raw map[string]any
		json.Unmarshal(data, &raw)
		raw["bin_dir"] = "bin"
		data, _ = json.Marshal(raw)
		os.WriteFile(filepath.Join(dir, "profile.json"), data, 0o600)
		p, err := LoadProfile(filepath.Join(dir, "profile.json"))
		if err != nil {
			t.Fatal(err)
		}
		plan, err := BuildPlan(p)
		if err != nil {
			t.Fatal(err)
		}
		os.MkdirAll(p.Layout().Root, 0o700)
		if err := saveOwned(p, &Owned{Format: OwnedFormat, Installation: p.Installation, Mode: p.Mode, ProfileDigest: p.Digest(), Binaries: plan.Binaries}); err != nil {
			t.Fatal(err)
		}
		os.WriteFile(filepath.Join(dir, "bin", "sentry-gateway"), []byte("#!/bin/sh\nexit 2\n"), 0o700)
		if err := Start(p, io.Discard); !errors.Is(err, ErrArtifactDrift) || !strings.Contains(err.Error(), "sentry-gateway") {
			t.Fatalf("native start with a changed binary: %v", err)
		}
		if _, err := os.Stat(filepath.Join(p.Layout().Run, "platform.pid")); err == nil {
			t.Fatal("a process was started despite drift")
		}
	})
}
