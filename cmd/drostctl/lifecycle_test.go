package main

import (
	"encoding/json"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// buildBinaries compiles the real binaries into dir.
func buildBinaries(t *testing.T, dir string) {
	t.Helper()
	root, _ := filepath.Abs(filepath.Join("..", ".."))
	for _, b := range []string{"sentry-platform", "sentry-gateway", "sentry-fixture", "drostctl"} {
		cmd := exec.Command("go", "build", "-o", filepath.Join(dir, b), "./cmd/"+b)
		cmd.Dir = root
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("build %s: %v\n%s", b, err, out)
		}
	}
}

func freePort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	return ln.Addr().(*net.TCPAddr).Port
}

func writeProfile(t *testing.T, dir, binDir string, mutate func(map[string]any)) string {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("..", "..", "deploy", "native", "profile.json"))
	if err != nil {
		t.Fatal(err)
	}
	var p map[string]any
	json.Unmarshal(data, &p)
	p["bin_dir"] = binDir
	p["installation"] = "lifecycle-test"
	p["platform"] = map[string]any{"listen": fmt.Sprintf("127.0.0.1:%d", freePort(t))}
	p["fixture"] = map[string]any{"listen": fmt.Sprintf("127.0.0.1:%d", freePort(t)), "introspection_listen": fmt.Sprintf("127.0.0.1:%d", freePort(t))}
	gw := p["gateway"].(map[string]any)
	gw["listen"] = fmt.Sprintf("127.0.0.1:%d", freePort(t))
	testCatalog(t, dir, p)
	if mutate != nil {
		mutate(p)
	}
	out, _ := json.MarshalIndent(p, "", "  ")
	path := filepath.Join(dir, "profile.json")
	os.WriteFile(path, out, 0o600)
	return path
}

func drostctl(t *testing.T, bin string, args ...string) (string, error) {
	t.Helper()
	cmd := exec.Command(filepath.Join(bin, "drostctl"), append([]string{"local"}, args...)...)
	out, err := cmd.CombinedOutput()
	return string(out), err
}

// TestNativeLifecycleWithRealProcesses drives drostctl end to end with the
// real binaries: unsupported profiles fail before mutation; plan/apply
// refuse drift; start/stop/restart are idempotent; evidence survives.
func TestNativeLifecycleWithRealProcesses(t *testing.T) {
	if testing.Short() {
		t.Skip("real processes")
	}
	work := t.TempDir()
	bin := filepath.Join(work, "bin")
	buildBinaries(t, bin)

	// Unsupported configurations fail before any state exists.
	for name, mutate := range map[string]func(map[string]any){
		"public bind":     func(p map[string]any) { p["platform"] = map[string]any{"listen": "0.0.0.0:18999"} },
		"privileged port": func(p map[string]any) { p["gateway"].(map[string]any)["listen"] = "127.0.0.1:443" },
		"trusted proxies": func(p map[string]any) { p["gateway"].(map[string]any)["trusted_proxies"] = []string{"10.0.0.0/8"} },
		"escaping state":  func(p map[string]any) { p["state_dir"] = "../elsewhere" },
		"unknown field":   func(p map[string]any) { p["kubernetes"] = map[string]any{"cluster": "x"} },
		"bad grant": func(p map[string]any) {
			p["clients"].([]any)[0].(map[string]any)["grant"].(map[string]any)["capabilities"] = []string{"action.gateway.request_deny"}
		},
	} {
		dir := filepath.Join(work, "bad-"+strings.ReplaceAll(name, " ", "-"))
		os.Mkdir(dir, 0o700)
		profile := writeProfile(t, dir, bin, mutate)
		if out, err := drostctl(t, bin, "plan", "-profile", profile); err == nil {
			t.Errorf("%s: plan accepted: %s", name, out)
		}
		if _, err := os.Stat(filepath.Join(dir, ".state")); !os.IsNotExist(err) {
			t.Errorf("%s: state created by a rejected profile", name)
		}
	}

	dir := filepath.Join(work, "good")
	os.Mkdir(dir, 0o700)
	profile := writeProfile(t, dir, bin, nil)
	planFile := filepath.Join(work, "plan.json")
	if out, err := drostctl(t, bin, "plan", "-profile", profile, "-out", planFile); err != nil {
		t.Fatalf("plan: %v %s", err, out)
	}
	if out, err := drostctl(t, bin, "apply", "-profile", profile); err == nil {
		t.Fatalf("apply without a reviewed plan accepted: %s", out)
	}
	if out, err := drostctl(t, bin, "apply", "-profile", profile, "-plan", planFile); err != nil {
		t.Fatalf("apply: %v %s", err, out)
	}
	// The same reviewed plan is now stale (state changed): refused.
	if out, err := drostctl(t, bin, "apply", "-profile", profile, "-plan", planFile); err == nil || !strings.Contains(out, "nothing was changed") {
		t.Fatalf("stale plan accepted: %s", out)
	}
	for _, f := range []string{"secrets/platform/platform.key", "secrets/gateway/spool.key", "secrets/clients/admin.token"} {
		info, err := os.Stat(filepath.Join(dir, ".state", f))
		if err != nil || info.Mode().Perm() != 0o600 {
			t.Fatalf("%s: %v %v", f, err, info.Mode())
		}
	}
	t.Cleanup(func() { drostctl(t, bin, "stop", "-profile", profile) })
	if out, err := drostctl(t, bin, "start", "-profile", profile); err != nil {
		t.Fatalf("start: %v %s", err, out)
	}
	out, err := drostctl(t, bin, "verify", "-profile", profile)
	if err != nil || !strings.Contains(out, `"passed":true`) {
		t.Fatalf("verify: %v %s", err, out)
	}
	if out, err := drostctl(t, bin, "start", "-profile", profile); err != nil || strings.Count(out, "already running") != 3 {
		t.Fatalf("second start not idempotent: %v %s", err, out)
	}
	var status struct {
		ProfileDrift bool     `json:"profile_drift"`
		BinaryDrift  []string `json:"binary_drift"`
		Processes    []struct {
			Name    string `json:"name"`
			Running bool   `json:"running"`
		} `json:"processes"`
	}
	out, _ = drostctl(t, bin, "status", "-profile", profile)
	json.Unmarshal([]byte(out), &status)
	if status.ProfileDrift || len(status.BinaryDrift) != 0 || len(status.Processes) != 3 {
		t.Fatalf("status %s", out)
	}
	// Restart keeps credentials and evidence; reconciliation creates nothing new.
	out, err = drostctl(t, bin, "restart", "-profile", profile)
	if err != nil || strings.Contains(out, "created principal") || strings.Contains(out, "issued standing grant") {
		t.Fatalf("restart: %v %s", err, out)
	}
	out, err = drostctl(t, bin, "verify", "-profile", profile)
	if err != nil {
		t.Fatalf("verify after restart: %v %s", err, out)
	}
	// Recovery commands work through the admin API.
	if out, err := drostctl(t, bin, "recover", "-profile", profile, "-op", "stop-new-actions", "-reason", "lifecycle test"); err != nil || !strings.Contains(out, `"new_actions_suspended":true`) {
		t.Fatalf("recover: %v %s", err, out)
	}
	drostctl(t, bin, "recover", "-profile", profile, "-op", "resume-actions", "-reason", "lifecycle test")
	// Stop keeps state.
	if out, err := drostctl(t, bin, "stop", "-profile", profile); err != nil || !strings.Contains(out, "kept in") {
		t.Fatalf("stop: %v %s", err, out)
	}
	// The blob directory and its owner marker exist with either catalog
	// backend (the PostgreSQL catalog is in the database).
	if _, err := os.Stat(filepath.Join(dir, ".state", "platform-state", "blobs", "OWNER.json")); err != nil {
		t.Fatal("stop removed the platform state")
	}
	if os.Getenv("SENTRY_TEST_CATALOG") != "postgresql" {
		if _, err := os.Stat(filepath.Join(dir, ".state", "platform-state", "catalog.db")); err != nil {
			t.Fatal("stop removed the catalog")
		}
	}
	// A foreign process on a profile port is never displaced.
	var p map[string]any
	data, _ := os.ReadFile(profile)
	json.Unmarshal(data, &p)
	ln, err := net.Listen("tcp", p["gateway"].(map[string]any)["listen"].(string))
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	if out, err := drostctl(t, bin, "start", "-profile", profile); err == nil || !strings.Contains(out, "does not own") {
		t.Fatalf("start with a foreign listener: %v %s", err, out)
	}
}
