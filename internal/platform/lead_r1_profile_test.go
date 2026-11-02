package platform_test

import (
	"github.com/drost-ai/sentry/internal/platform"
	"os"
	"path/filepath"
	"testing"
)

func TestLeadProfileCaptureRejectsOverflowedSeconds(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "profile")
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	vals := map[string]string{"SENTRY_PROFILE_DIR": dir, "SENTRY_PROFILE_SECONDS": "1", "SENTRY_PROFILE_CPU_SECONDS": "10000000000"}
	c, err := platform.ProfileCaptureFromEnv(func(k string) string { return vals[k] })
	if err == nil {
		t.Fatalf("out-of-bounds CPU seconds accepted after duration overflow: window=%v cpu=%v; capture can wait beyond its window", c.Window, c.CPU)
	}
}
