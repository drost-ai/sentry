package localctl

import (
	"strings"
	"testing"

	"github.com/drost-ai/sentry/internal/platform"
)

func TestGroupRetentionRequiresReviewAndCompatibleRelease(t *testing.T) {
	settings := func(m map[string]any) {
		m["group_retention"] = map[string]any{
			"bucket_seconds": 10, "raw_seconds": 60, "derived_seconds": 120,
			"journal_seconds": 600, "history_seconds": 600, "slots": 256,
			"max_records": 10000, "max_sources": 32,
			"max_protected_records": 100, "max_protected_bytes": 16 << 20,
		}
		m["archive"] = map[string]any{"adapter": "local", "keys": map[string]any{"provider": "local"}}
	}
	p, err := LoadProfile(writeCustomerProfile(t, settings))
	if err != nil {
		t.Fatal(err)
	}
	plan, err := BuildPlan(p)
	if err != nil {
		t.Fatal(err)
	}
	if plan.GroupRetention == nil || plan.GroupRetention.DerivedSeconds != 120 || p.PlatformConfig()["group_retention"] == nil {
		t.Fatal("group settings absent from reviewed plan or platform configuration")
	}
	if got := p.platformArchiveConfig()["experimental_indexed_work"]; got != true {
		t.Fatal("grouped admission would use per-record archive jobs", got)
	}
	before := plan.Digest
	p.GroupRetention.RawSeconds++
	changed, err := BuildPlan(p)
	if err != nil {
		t.Fatal(err)
	}
	if before == changed.Digest {
		t.Fatal("retention-window drift was not bound to reviewed plan")
	}
	testPlatformFeatures = nil
	t.Cleanup(func() { testPlatformFeatures = platform.ConfigFeatures })
	old, err := LoadProfile(writeCustomerProfile(t, settings))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := BuildPlan(old); err == nil || !strings.Contains(err.Error(), "group retention settings") {
		t.Fatalf("old release accepted a retention policy it cannot read: %v", err)
	}
	if platformFeatureGroupRetention != platform.ConfigFeatureGroupRetention {
		t.Fatal("release feature differs")
	}
}

func TestGroupProfileRefusesUnboundedOrInsufficientCapacity(t *testing.T) {
	for _, change := range []func(map[string]any){
		func(m map[string]any) { m["raw_seconds"] = 0 },
		func(m map[string]any) { m["derived_seconds"] = 86400 },
		func(m map[string]any) { m["max_protected_bytes"] = 0 },
	} {
		p, err := LoadProfile(writeCustomerProfile(t, func(m map[string]any) {
			g := map[string]any{"bucket_seconds": 10, "raw_seconds": 60, "derived_seconds": 120,
				"journal_seconds": 600, "history_seconds": 600, "slots": 256,
				"max_records": 10000, "max_sources": 32, "max_protected_records": 100, "max_protected_bytes": 16 << 20}
			change(g)
			m["group_retention"] = g
		}))
		if err == nil {
			err = p.Validate()
		}
		if err == nil {
			t.Fatal("unsafe group retention profile accepted")
		}
	}
}
