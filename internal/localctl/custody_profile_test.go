package localctl

import (
	"github.com/drost-ai/sentry/internal/platform"
	"strings"
	"testing"
)

func TestCustodyRuntimeIsBoundToCustomerPlanAndRelease(t *testing.T) {
	for _, runtime := range []string{"grouped-v1", "grouped-v2", "grouped-v3", "sealed-v1"} {
		t.Run(runtime, func(t *testing.T) { checkCustodyRuntimePlan(t, runtime) })
	}
}

func checkCustodyRuntimePlan(t *testing.T, runtime string) {
	settings := func(m map[string]any) {
		m["custody_runtime"] = runtime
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
	if plan.CustodyRuntime != runtime || p.PlatformConfig()["custody_runtime"] != runtime || p.platformArchiveConfig()["segment_max_records"] != 256 {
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
	// An older release may understand v1 without understanding v2. Keep all
	// unrelated feature support, so rejection is specifically the new runtime.
	var v1Only []string
	for _, feature := range platform.ConfigFeatures {
		if feature != platform.ConfigFeatureCustodyRuntimeV2 && feature != platform.ConfigFeatureCustodyRuntimeV3 && feature != platform.ConfigFeatureSealedCustodyV1 {
			v1Only = append(v1Only, feature)
		}
	}
	testPlatformFeatures = v1Only
	t.Cleanup(func() { testPlatformFeatures = platform.ConfigFeatures })
	older, err := LoadProfile(writeCustomerProfile(t, settings))
	if err != nil {
		t.Fatal(err)
	}
	_, olderErr := BuildPlan(older)
	if runtime != "grouped-v1" {
		if olderErr == nil || !strings.Contains(olderErr.Error(), "custody runtime") {
			t.Fatal("v1-only release accepted v2", olderErr)
		}
	} else if olderErr != nil {
		t.Fatal("v1-only release lost existing v1 support", olderErr)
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
	if platformFeatureCustodyRuntimeV2 != platform.ConfigFeatureCustodyRuntimeV2 {
		t.Fatal("v2 feature mismatch")
	}
}

func TestV3FeatureNameMatchesPlatform(t *testing.T) {
	if platformFeatureCustodyRuntimeV3 != platform.ConfigFeatureCustodyRuntimeV3 {
		t.Fatal("v3 feature mismatch")
	}
}
