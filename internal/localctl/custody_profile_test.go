package localctl

import (
	"github.com/drost-ai/sentry/internal/platform"
	"strings"
	"testing"
)

func TestCustodyRuntimeIsBoundToCustomerPlanAndRelease(t *testing.T) {
	settings := func(m map[string]any) {
		m["custody_runtime"] = "grouped-v1"
		m["group_retention"] = map[string]any{"bucket_seconds": 10, "raw_seconds": 60, "derived_seconds": 120, "journal_seconds": 600, "history_seconds": 180, "slots": 256, "max_records": 100000, "max_sources": 32, "max_protected_records": 128, "max_protected_bytes": 16 << 20}
		m["metadata"] = map[string]any{"journal": map[string]any{"retain_seconds": 600, "hard_cap_bytes": 1 << 30, "control_reserve_bytes": 8 << 20}}
		m["archive"] = map[string]any{"adapter": "local", "keys": map[string]any{"provider": "local"}}
		m["catalog"] = map[string]any{"backend": "postgresql", "postgresql": map[string]any{"compose": true, "schema": "sentry", "runtime_role": "sentry_runtime"}}
	}
	p, err := LoadProfile(writeCustomerProfile(t, settings))
	if err != nil {
		t.Fatal(err)
	}
	plan, err := BuildPlan(p)
	if err != nil {
		t.Fatal(err)
	}
	if plan.CustodyRuntime != "grouped-v1" || p.PlatformConfig()["custody_runtime"] != "grouped-v1" || p.platformArchiveConfig()["segment_max_records"] != 256 {
		t.Fatal("runtime absent from reviewed/generated inputs")
	}
	before := plan.Digest
	p.CustodyRuntime = ""
	changed, err := BuildPlan(p)
	if err != nil {
		t.Fatal(err)
	}
	if before == changed.Digest {
		t.Fatal("runtime drift did not change review digest")
	}
	testPlatformFeatures = nil
	t.Cleanup(func() { testPlatformFeatures = platform.ConfigFeatures })
	p, err = LoadProfile(writeCustomerProfile(t, settings))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := BuildPlan(p); err == nil || !strings.Contains(err.Error(), "custody runtime") {
		t.Fatal("old release accepted unreadable custody runtime", err)
	}
	if platformFeatureCustodyRuntime != platform.ConfigFeatureCustodyRuntime {
		t.Fatal("release feature mismatch")
	}
}
