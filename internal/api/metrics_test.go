package api

import (
	"strings"
	"testing"
	"time"

	"github.com/drost-ai/sentry/internal/contract"
)

func TestRenderMetricsBoundsLabels(t *testing.T) {
	now := time.Date(2026, 10, 28, 0, 0, 10, 0, time.UTC)
	seen := now.Add(-4 * time.Second)
	h := contract.Health{Status: "degraded", ServerTime: now, Components: []contract.ComponentHealth{
		{Component: "platform", Status: "ok", LastSeen: &seen, Detail: "secret-looking detail text"},
		{Component: "archive", Status: "unavailable", Detail: "no archive"},
		{Component: "producer:web/gw-1", Status: "unknown"},
	}}
	out := renderMetrics(h)
	for _, want := range []string{`sentry_component_status{component="platform"} 1`, `sentry_component_status{component="archive"} 0`,
		`sentry_component_state{component="producer:web/gw-1"} 2`, `sentry_component_last_seen_age_seconds{component="platform"} 4.000`} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in\n%s", want, out)
		}
	}
	if strings.Contains(out, "detail") {
		t.Fatal("details must stay in the health document")
	}
	for _, line := range strings.Split(out, "\n") {
		if strings.Count(line, "=") > 1 {
			t.Fatalf("more than one label: %s", line)
		}
	}
}
