package localctl

import (
	"strings"
	"testing"

	"github.com/drost-ai/sentry/internal/platform"
)

// The incident protection horizon the reference profile qualifies is set by
// the deployment profile, reaches the platform configuration, is bound to
// the reviewed plan, and is refused where the platform would refuse it or
// the selected release cannot read it.
func TestIncidentProtectionHorizonReachesThePlatformAndThePlan(t *testing.T) {
	group := func() map[string]any {
		return map[string]any{
			"bucket_seconds": 10, "raw_seconds": 60, "derived_seconds": 120,
			"journal_seconds": 600, "history_seconds": 600, "slots": 256,
			"max_records": 10000, "max_sources": 32,
			"max_protected_records": 100, "max_protected_bytes": 16 << 20,
		}
	}
	settings := func(seconds any, withGroups bool) func(map[string]any) {
		return func(m map[string]any) {
			if withGroups {
				m["group_retention"] = group()
			}
			m["incident_protection_seconds"] = seconds
			m["archive"] = map[string]any{"adapter": "local", "keys": map[string]any{"provider": "local"}}
		}
	}
	p, err := LoadProfile(writeCustomerProfile(t, settings(3600, true)))
	if err != nil {
		t.Fatal(err)
	}
	if got := p.PlatformConfig()["incident_protection_seconds"]; got != int64(3600) {
		t.Fatalf("platform configuration carries %v, want 3600", got)
	}
	plan, err := BuildPlan(p)
	if err != nil {
		t.Fatal(err)
	}
	p.IncidentProtectionSeconds = 7200
	changed, err := BuildPlan(p)
	if err != nil {
		t.Fatal(err)
	}
	if plan.Digest == changed.Digest {
		t.Fatal("a changed protection horizon was not bound to the reviewed plan")
	}

	without, err := LoadProfile(writeCustomerProfile(t, func(m map[string]any) {
		m["group_retention"] = group()
		m["archive"] = map[string]any{"adapter": "local", "keys": map[string]any{"provider": "local"}}
	}))
	if err != nil {
		t.Fatal(err)
	}
	if _, set := without.PlatformConfig()["incident_protection_seconds"]; set {
		t.Fatal("an unset horizon was rendered")
	}

	for name, s := range map[string]func(map[string]any){
		"too short":      settings(59, true),
		"too long":       settings(3651*86400, true),
		"without groups": settings(3600, false),
	} {
		p, err := LoadProfile(writeCustomerProfile(t, s))
		if err == nil {
			err = p.Validate()
		}
		if err == nil || !strings.Contains(err.Error(), "incident_protection_seconds") {
			t.Fatalf("%s: horizon the platform refuses was accepted: %v", name, err)
		}
	}

	testPlatformFeatures = []string{platform.ConfigFeatureGroupRetention}
	t.Cleanup(func() { testPlatformFeatures = platform.ConfigFeatures })
	old, err := LoadProfile(writeCustomerProfile(t, settings(3600, true)))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := BuildPlan(old); err == nil || !strings.Contains(err.Error(), "incident protection horizon") {
		t.Fatalf("a release that cannot read the horizon was accepted: %v", err)
	}
	if platformFeatureIncidentProtect != platform.ConfigFeatureIncidentProtection {
		t.Fatal("release feature differs")
	}
}
