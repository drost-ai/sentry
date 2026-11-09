package localctl

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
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

// composeRepo lays out a build context like the repository's: the Compose
// profile, Dockerfile and .dockerignore allowlist, plus a few sources.
func composeRepo(t *testing.T) (root string, p *Profile) {
	t.Helper()
	root = t.TempDir()
	for _, name := range []string{"profile.json", "Dockerfile"} {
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

// applied lays out the state an apply leaves for the Compose path: the
// owned record of the reviewed plan and the generated manifest.
func applied(t *testing.T, p *Profile) *Plan {
	t.Helper()
	plan, err := BuildPlan(p)
	if err != nil {
		t.Fatal(err)
	}
	os.MkdirAll(p.Layout().Root, 0o700)
	if err := saveOwned(p, &Owned{Format: OwnedFormat, Installation: p.Installation, Mode: p.Mode, ProfileDigest: p.Digest(), Binaries: plan.Binaries, Artifacts: plan.Artifacts}); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(composeFile(p), plan.ComposeManifest, 0o600); err != nil {
		t.Fatal(err)
	}
	return plan
}

// PF-12 LEAD-06: a reviewed Compose plan binds what start executes. Any
// change to the Dockerfile or the build sources changes the plan digest;
// files outside the build context do not. The manifest is generated from the
// profile, so a profile change (here a published port) changes it too.
func TestComposePlanBindsExecutableInputs(t *testing.T) {
	root, p := composeRepo(t)
	cases := []struct {
		name   string
		change func()
	}{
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
		{"published_port", func() {
			p.Gateway.Listen = "127.0.0.1:28444"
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

// PF-12 R3-03: the manifest is the generated, supported subset and nothing
// else. Each service has exactly the supported keys, runs read-only without
// capabilities or privilege escalation as the invoking user, mounts only its
// own configuration, secrets and state, and publishes loopback ports only.
// A manifest file in the repository is not an input: it changes nothing in
// the plan and is never what start runs.
func TestGeneratedComposeManifestIsTheSupportedSubset(t *testing.T) {
	root, p := composeRepo(t)
	plan, err := BuildPlan(p)
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	if err := json.Unmarshal(plan.ComposeManifest, &m); err != nil {
		t.Fatal(err)
	}
	keys := func(v any) string {
		var out []string
		for k := range v.(map[string]any) {
			out = append(out, k)
		}
		sort.Strings(out)
		return strings.Join(out, ",")
	}
	if got := keys(m); got != "name,networks,services" {
		t.Fatalf("top-level keys %s", got)
	}
	services := m["services"].(map[string]any)
	if got := keys(services); got != "fixture,gateway,platform" {
		t.Fatalf("services %s", got)
	}
	state := p.Layout().Root
	supported := map[string]bool{"image": true, "build": true, "user": true, "read_only": true, "cap_drop": true, "security_opt": true, "networks": true, "command": true, "volumes": true, "ports": true, "depends_on": true, "labels": true}
	for name, raw := range services {
		svc := raw.(map[string]any)
		labels := svc["labels"].(map[string]any)
		if labels["ai.drost.sentry.installation"] != p.Installation || labels["ai.drost.sentry.component"] != name {
			t.Fatalf("%s: ownership labels missing", name)
		}
		for k := range svc {
			if !supported[k] {
				t.Errorf("%s: unsupported key %s", name, k)
			}
		}
		if keys(svc["build"]) != "context,dockerfile" || svc["read_only"] != true || fmt.Sprint(svc["cap_drop"]) != "[ALL]" || fmt.Sprint(svc["security_opt"]) != "[no-new-privileges:true]" {
			t.Errorf("%s: hardening %v", name, svc)
		}
		if svc["user"] != fmt.Sprintf("%d:%d", os.Getuid(), os.Getgid()) {
			t.Errorf("%s: user %v", name, svc["user"])
		}
		for _, port := range asStrings(svc["ports"]) {
			if !strings.HasPrefix(port, "127.0.0.1:") {
				t.Errorf("%s: port %s not on loopback", name, port)
			}
		}
		for _, v := range asStrings(svc["volumes"]) {
			host := strings.SplitN(v, ":", 2)[0]
			if !strings.HasPrefix(host, state+string(filepath.Separator)) || (name != "platform" && strings.Contains(host, "platform")) || (name != "gateway" && strings.Contains(host, "gateway")) {
				t.Errorf("%s mounts %s", name, v)
			}
		}
	}
	if len(asStrings(services["fixture"].(map[string]any)["volumes"])) != 0 {
		t.Error("fixture mounts state")
	}
	if args := strings.Join(plan.Processes[0].Args, " "); !strings.Contains(args, "-f "+composeFile(p)+" --env-file "+os.DevNull) {
		t.Fatalf("compose runs %s", args)
	}
	// A hand-written manifest beside the profile, even one naming another
	// input, is not part of the plan.
	os.WriteFile(filepath.Join(root, "deploy", "compose", "compose.yaml"), []byte("services:\n  platform:\n    \"env_file\": ./unbound.env\n"), 0o600)
	os.WriteFile(filepath.Join(root, "deploy", "compose", "unbound.env"), []byte("X=1\n"), 0o600)
	if again := planDigestOf(t, p); again != plan.Digest {
		t.Error("a repository manifest changed the plan")
	}
}

func asStrings(v any) []string {
	var out []string
	if list, ok := v.([]any); ok {
		for _, x := range list {
			out = append(out, x.(string))
		}
	}
	return out
}

// Values are literal: a `$` in a path is escaped, so Compose interpolation
// cannot change it.
func TestComposeManifestValuesAreLiteral(t *testing.T) {
	_, p := composeRepo(t)
	p.StateDir = "state-$HOME"
	m := string(renderComposeManifest(p))
	if !strings.Contains(m, "state-$$HOME") || strings.Contains(strings.ReplaceAll(m, "$$", ""), "$") {
		t.Fatalf("manifest is not literal: %s", m)
	}
}

// A context the plan cannot bind is refused, not silently unbound.
func TestComposePlanRefusesUnbindableInputs(t *testing.T) {
	root, p := composeRepo(t)
	edit(t, filepath.Join(root, ".dockerignore"), "*\n", "")
	if _, err := BuildPlan(p); err == nil || !strings.Contains(err.Error(), ".dockerignore") {
		t.Fatalf("non-allowlist .dockerignore: %v", err)
	}
	// PF-12 R2-03: BuildKit prefers <Dockerfile>.dockerignore over the
	// context's file, so even a well-formed allowlist there is refused.
	root, p = composeRepo(t)
	copyFile(t, filepath.Join(root, ".dockerignore"), filepath.Join(root, "deploy", "compose", "Dockerfile.dockerignore"))
	if _, err := BuildPlan(p); err == nil || !strings.Contains(err.Error(), "Dockerfile.dockerignore") {
		t.Fatalf("Dockerfile-specific ignore file: %v", err)
	}
}

// Shell COMPOSE_* variables would redirect Compose and SENTRY_* variables are
// never Compose inputs; the start environment drops them.
func TestComposeEnvironmentIgnoresShellOverrides(t *testing.T) {
	got := composeEnviron([]string{"PATH=/bin", "SENTRY_UID=0", "SENTRY_STATE=/", "COMPOSE_FILE=other.yaml", "DOCKER_HOST=unix:///var/run/docker.sock"})
	if strings.Join(got, " ") != "PATH=/bin DOCKER_HOST=unix:///var/run/docker.sock" {
		t.Fatalf("compose environment %v", got)
	}
}

// Start refuses inputs that differ from the applied plan, in both modes,
// before running anything.
func TestStartRefusesArtifactDrift(t *testing.T) {
	t.Run("compose_manifest", func(t *testing.T) {
		// PF-12 R3-03: the applied manifest is refused if it no longer is
		// the generated one, whatever the edit (here a quoted env_file key,
		// which Compose would accept).
		_, p := composeRepo(t)
		applied(t, p)
		edit(t, composeFile(p), `"read_only": true,`, `"read_only": true, "env_file": "./unbound.env",`)
		if err := Start(p, io.Discard); !errors.Is(err, ErrArtifactDrift) || !strings.Contains(err.Error(), "compose manifest") {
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
	t.Run("compose_dockerfile", func(t *testing.T) {
		root, p := composeRepo(t)
		applied(t, p)
		f, _ := os.OpenFile(filepath.Join(root, "deploy", "compose", "Dockerfile"), os.O_APPEND|os.O_WRONLY, 0)
		f.WriteString("# changed after apply\n")
		f.Close()
		if err := Start(p, io.Discard); !errors.Is(err, ErrArtifactDrift) || !strings.Contains(err.Error(), "dockerfile") {
			t.Fatalf("compose start with a changed Dockerfile: %v", err)
		}
	})
	t.Run("compose_ignore_override", func(t *testing.T) {
		// An override that appears after apply is refused at start and
		// reported as drift (absent to present).
		root, p := composeRepo(t)
		plan := applied(t, p)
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
