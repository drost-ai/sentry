package platform_test

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/drost-ai/sentry/internal/catalog/writerdiag"
	"github.com/drost-ai/sentry/internal/platform"
	"github.com/drost-ai/sentry/internal/testenv"
)

func groupReadableProfileDir(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o750); err != nil {
		t.Fatal(err)
	}
	return dir
}

// TestProfileCaptureSettings (KS-19 Q-01 P1): the capture is off unless
// SENTRY_PROFILE_DIR is set; its bounds and an owner-only directory are
// required before anything starts.
func TestProfileCaptureSettings(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "profile")
	os.Mkdir(dir, 0o700)
	env := func(m map[string]string) func(string) string { return func(k string) string { return m[k] } }
	if c, err := platform.ProfileCaptureFromEnv(env(nil)); c != nil || err != nil {
		t.Fatalf("unset: %+v %v", c, err)
	}
	c, err := platform.ProfileCaptureFromEnv(env(map[string]string{"SENTRY_PROFILE_DIR": dir, "SENTRY_PROFILE_SECONDS": "300", "SENTRY_PROFILE_CPU_SECONDS": "30"}))
	if err != nil || c.Window != 5*time.Minute || c.CPU != 30*time.Second || c.Interval != time.Minute {
		t.Fatalf("valid: %+v %v", c, err)
	}
	for name, m := range map[string]map[string]string{
		"window too long":    {"SENTRY_PROFILE_DIR": dir, "SENTRY_PROFILE_SECONDS": "1801"},
		"cpu too long":       {"SENTRY_PROFILE_DIR": dir, "SENTRY_PROFILE_CPU_SECONDS": "121"},
		"delay too long":     {"SENTRY_PROFILE_DIR": dir, "SENTRY_PROFILE_DELAY_SECONDS": "7201"},
		"not a number":       {"SENTRY_PROFILE_DIR": dir, "SENTRY_PROFILE_SECONDS": "ten"},
		"zero window":        {"SENTRY_PROFILE_DIR": dir, "SENTRY_PROFILE_SECONDS": "0"},
		"missing directory":  {"SENTRY_PROFILE_DIR": filepath.Join(dir, "absent")},
		"overflowing CPU":    {"SENTRY_PROFILE_DIR": dir, "SENTRY_PROFILE_SECONDS": "1", "SENTRY_PROFILE_CPU_SECONDS": "10000000000"},
		"overflowing window": {"SENTRY_PROFILE_DIR": dir, "SENTRY_PROFILE_SECONDS": "9223372037"},
		"overflowing delay":  {"SENTRY_PROFILE_DIR": dir, "SENTRY_PROFILE_DELAY_SECONDS": "100000000000000"},
		"negative CPU":       {"SENTRY_PROFILE_DIR": dir, "SENTRY_PROFILE_CPU_SECONDS": "-1"},
	} {
		if _, err := platform.ProfileCaptureFromEnv(env(m)); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
	open := groupReadableProfileDir(t)
	if _, err := platform.ProfileCaptureFromEnv(env(map[string]string{"SENTRY_PROFILE_DIR": open})); err == nil || !strings.Contains(err.Error(), "owner-only") {
		t.Fatalf("a group-readable directory: %v", err)
	}
}

// TestProfileCaptureIsBoundedAndOwnerOnly: a short capture writes its
// interval snapshots, one CPU profile, the allocation profile and a
// manifest whose digests match, all owner-only; the diagnostics are off
// afterwards; a second capture never overwrites the first.
func TestProfileCaptureIsBoundedAndOwnerOnly(t *testing.T) {
	env := testenv.Start(t, testenv.Options{Archive: "none", NoGateway: true})
	dir := filepath.Join(t.TempDir(), "profile")
	os.Mkdir(dir, 0o700)
	c := &platform.ProfileCapture{Dir: dir, Window: 3 * time.Second, Interval: time.Second, CPU: time.Second}
	if err := env.Platform.RunProfileCapture(context.Background(), c); err != nil {
		t.Fatal(err)
	}
	if writerdiag.Enabled() {
		t.Fatal("the writer diagnostics stayed on after the capture")
	}
	var m struct {
		SHA256 map[string]string `json:"sha256"`
	}
	raw, err := os.ReadFile(filepath.Join(dir, "manifest.json"))
	if err != nil || json.Unmarshal(raw, &m) != nil {
		t.Fatalf("manifest: %v", err)
	}
	writers := 0
	for name, sum := range m.SHA256 {
		path := filepath.Join(dir, name)
		fi, err := os.Stat(path)
		if err != nil || fi.Mode().Perm() != 0o600 {
			t.Fatalf("%s: %v %v", name, fi.Mode().Perm(), err)
		}
		data, _ := os.ReadFile(path)
		got := sha256.Sum256(data)
		if hex.EncodeToString(got[:]) != sum {
			t.Fatalf("%s digest differs from the manifest", name)
		}
		if strings.HasPrefix(name, "writer-") {
			writers++
		}
	}
	if writers < 3 || writers > 4 || m.SHA256["cpu.pprof"] == "" || m.SHA256["heap.pprof"] == "" {
		t.Fatalf("files %v", m.SHA256)
	}
	if err := env.Platform.RunProfileCapture(context.Background(), c); err == nil {
		t.Fatal("a second capture overwrote the first")
	}
}

// TestProfileCaptureValidatesDirectConfigurations (QR1-04): a capture
// built directly is checked as one from the environment is, before
// anything starts or any file is written.
func TestProfileCaptureValidatesDirectConfigurations(t *testing.T) {
	env := testenv.Start(t, testenv.Options{Archive: "none", NoGateway: true})
	dir := filepath.Join(t.TempDir(), "profile")
	os.Mkdir(dir, 0o700)
	for name, c := range map[string]*platform.ProfileCapture{
		"CPU past the window": {Dir: dir, Window: time.Second, Interval: time.Second, CPU: 2 * time.Second},
		"negative CPU":        {Dir: dir, Window: time.Second, Interval: time.Second, CPU: -time.Hour},
		"no window":           {Dir: dir, Interval: time.Second},
		"window too long":     {Dir: dir, Window: time.Hour, Interval: time.Second},
		"no interval":         {Dir: dir, Window: time.Second},
		"negative delay":      {Dir: dir, Window: time.Second, Interval: time.Second, Delay: -time.Second},
		"open directory":      {Dir: groupReadableProfileDir(t), Window: time.Second, Interval: time.Second},
	} {
		if err := env.Platform.RunProfileCapture(context.Background(), c); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if entries, _ := os.ReadDir(dir); len(entries) != 0 {
		t.Fatalf("a refused capture wrote %d files", len(entries))
	}
}

// TestProfileCaptureEndsWithItsWindow: a capture whose CPU profile spans
// its whole window returns within the window (plus the final writes).
func TestProfileCaptureEndsWithItsWindow(t *testing.T) {
	env := testenv.Start(t, testenv.Options{Archive: "none", NoGateway: true})
	dir := filepath.Join(t.TempDir(), "profile")
	os.Mkdir(dir, 0o700)
	start := time.Now()
	if err := env.Platform.RunProfileCapture(context.Background(), &platform.ProfileCapture{Dir: dir, Window: 2 * time.Second, Interval: time.Second, CPU: 2 * time.Second}); err != nil {
		t.Fatal(err)
	}
	if d := time.Since(start); d > 4*time.Second {
		t.Fatalf("a 2 s capture took %s", d)
	}
	if _, err := os.Stat(filepath.Join(dir, "manifest.json")); err != nil {
		t.Fatal(err)
	}
}
