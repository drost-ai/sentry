package localctl

import (
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/drost-ai/sentry/internal/pgprofile"
	"github.com/drost-ai/sentry/internal/refprofile"
)

// referenceFragment reads the shipped settings of the reference
// configuration (deploy/reference/<name>.json).
func referenceFragment(t *testing.T) map[string]any {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("..", "..", "deploy", "reference", refprofile.Name+".json"))
	if err != nil {
		t.Fatal(err)
	}
	var f map[string]any
	if err := json.Unmarshal(data, &f); err != nil {
		t.Fatal(err)
	}
	return f
}

// merge copies src into dst, object by object.
func merge(dst, src map[string]any) {
	for k, v := range src {
		if sv, ok := v.(map[string]any); ok {
			if dv, ok := dst[k].(map[string]any); ok {
				merge(dv, sv)
				continue
			}
		}
		dst[k] = v
	}
}

// referenceCustomerProfile is a customer profile that adopts the shipped
// reference settings, with change applied after them.
func referenceCustomerProfile(t *testing.T, change func(map[string]any)) (*Profile, error) {
	t.Helper()
	return LoadProfile(writeCustomerProfile(t, func(m map[string]any) {
		m["catalog"] = map[string]any{"postgresql": map[string]any{"schema": "sentry", "runtime_role": "sentry_runtime"}}
		m["archive"] = map[string]any{"adapter": "local", "keys": map[string]any{"provider": "local"}}
		merge(m, referenceFragment(t))
		if change != nil {
			change(m)
		}
	}))
}

// A customer installation that adopts the shipped reference settings runs
// what the reference configuration was qualified with: the rendered
// platform configuration and the PostgreSQL service carry its values, and
// the reviewed plan names it.
func TestReferenceProfileDeploysTheQualifiedConfiguration(t *testing.T) {
	p, err := referenceCustomerProfile(t, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := p.Validate(); err != nil {
		t.Fatal(err)
	}
	plan, err := BuildPlan(p)
	if err != nil {
		t.Fatal(err)
	}
	if plan.ReferenceProfile != refprofile.Name {
		t.Fatalf("plan names %q", plan.ReferenceProfile)
	}
	ref := refprofile.Reference()
	cfg := p.PlatformConfig()
	if cfg["custody_runtime"] != ref.CustodyRuntime || cfg["incident_protection_seconds"] != ref.IncidentProtectionSeconds {
		t.Fatalf("platform runtime %v, horizon %v", cfg["custody_runtime"], cfg["incident_protection_seconds"])
	}
	rendered, _ := json.Marshal(map[string]any{"g": cfg["group_retention"], "m": cfg["metadata"]})
	want, _ := json.Marshal(map[string]any{"g": ref.GroupRetention, "m": ref.Metadata})
	if string(rendered) != string(want) {
		t.Fatalf("platform settings\n got %s\nwant %s", rendered, want)
	}
	archive := p.platformArchiveConfig()
	if archive["segment_max_age_s"] != ref.Archive.SegmentMaxAgeSeconds || archive["overdue_after_s"] != ref.Archive.OverdueAfterSeconds || archive["segment_max_records"] != 256 || archive["experimental_indexed_work"] != true {
		t.Fatalf("archive %v", archive)
	}
	services, _ := p.composePostgresServices(composeService{}, func(host, container, mode string) string { return host + ":" + container })
	args, _ := pgprofile.Args(ref.PostgreSQLProfile)
	if got := services["postgres"].Command; !slices.Equal(got[len(got)-len(args):], args) {
		t.Fatalf("postgres command %v", got)
	}
}

// Declaring the reference configuration and changing any setting it fixes
// is refused before anything is created; so is an unknown name.
func TestReferenceProfileRefusesADifferentSetting(t *testing.T) {
	for name, change := range map[string]func(map[string]any){
		"slots":                       func(m map[string]any) { m["group_retention"].(map[string]any)["slots"] = 1024 },
		"incident_protection_seconds": func(m map[string]any) { m["incident_protection_seconds"] = 7200 },
		"resource_profile": func(m map[string]any) {
			m["catalog"].(map[string]any)["postgresql"].(map[string]any)["resource_profile"] = pgprofile.CapacityV1
		},
		"segment_max_age_s": func(m map[string]any) { delete(m["archive"].(map[string]any), "segment_max_age_s") },
		"journal": func(m map[string]any) {
			m["metadata"].(map[string]any)["journal"].(map[string]any)["retain_seconds"] = 60
		},
		"unknown name": func(m map[string]any) { m["reference_profile"] = "capacity-4c8g-r0" },
	} {
		p, err := referenceCustomerProfile(t, change)
		if err == nil {
			err = p.Validate()
		}
		if err == nil || !strings.Contains(err.Error(), "reference") {
			t.Fatalf("%s: accepted: %v", name, err)
		}
	}
	// Without the declaration the same settings are the installation's own.
	p, err := referenceCustomerProfile(t, func(m map[string]any) {
		delete(m, "reference_profile")
		m["group_retention"].(map[string]any)["slots"] = 1024
	})
	if err == nil {
		err = p.Validate()
	}
	if err != nil {
		t.Fatal(err)
	}
	if plan, err := BuildPlan(p); err != nil || plan.ReferenceProfile != "" {
		t.Fatalf("undeclared profile planned as %q: %v", plan.ReferenceProfile, err)
	}
}
