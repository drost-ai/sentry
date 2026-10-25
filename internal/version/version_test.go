package version

import (
	"strings"
	"testing"
)

func TestGetReportsComponentAndToolchain(t *testing.T) {
	info := Get("sentry-test")
	if info.Component != "sentry-test" {
		t.Fatalf("component = %q", info.Component)
	}
	if !strings.HasPrefix(info.GoVersion, "go1.") {
		t.Fatalf("unexpected Go version %q", info.GoVersion)
	}
	if !strings.Contains(info.String(), "sentry-test "+Version) {
		t.Fatalf("String() = %q", info.String())
	}
}
