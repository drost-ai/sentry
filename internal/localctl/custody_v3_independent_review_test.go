package localctl

import (
	"github.com/drost-ai/sentry/internal/platform"
	"strings"
	"testing"
)

func TestReviewV2OnlyReleaseRefusesV3WithoutChangingV1V2Support(t *testing.T) {
	prior := testPlatformFeatures
	t.Cleanup(func() { testPlatformFeatures = prior })
	var features []string
	for _, feature := range platform.ConfigFeatures {
		if feature != platform.ConfigFeatureCustodyRuntimeV3 {
			features = append(features, feature)
		}
	}
	testPlatformFeatures = features
	var v2Digest string
	for _, runtime := range []string{"grouped-v1", "grouped-v2", "grouped-v3"} {
		t.Run(runtime, func(t *testing.T) {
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
			if runtime == "grouped-v3" {
				if err == nil || !strings.Contains(err.Error(), "custody runtime") {
					t.Fatal("v2-only release accepted v3", err)
				}
				testPlatformFeatures = platform.ConfigFeatures
				// A release's signed compatibility metadata is immutable. Build a
				// new full-feature release fixture; changing this helper variable
				// cannot retroactively change the already verified old release.
				p, err = LoadProfile(writeCustomerProfile(t, settings))
				if err != nil {
					t.Fatal(err)
				}
				v3, err := BuildPlan(p)
				if err != nil {
					t.Fatal(err)
				}
				if v3.CustodyRuntime != runtime || p.PlatformConfig()["custody_runtime"] != runtime {
					t.Fatal("v3 disappeared from generated configuration")
				}
				p.CustodyRuntime = "grouped-v2"
				v2, err := BuildPlan(p)
				if err != nil {
					t.Fatal(err)
				}
				if v2.Digest == v3.Digest {
					t.Fatal("v3 to v2 drift preserved reviewed plan digest")
				}
			} else if err != nil {
				t.Fatal("older supported profile regressed", runtime, err)
			} else if runtime == "grouped-v2" {
				v2Digest = plan.Digest
			}
		})
	}
	if v2Digest == "" {
		t.Fatal("v2 release control was not exercised")
	}
}
