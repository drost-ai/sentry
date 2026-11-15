package localctl

import (
	"slices"
	"strings"
	"testing"

	"github.com/drost-ai/sentry/internal/pgprofile"
)

// A compose-managed PostgreSQL runs the declared profile's settings, the
// same ones the capacity qualification ran (internal/pgprofile), and the
// profile is part of the reviewed plan.
func TestComposePostgreSQLRunsTheDeclaredResourceProfile(t *testing.T) {
	profileWith := func(resource string) *Profile {
		t.Helper()
		p, err := LoadProfile(writeCustomerProfile(t, func(m map[string]any) {
			pg := map[string]any{"compose": true, "schema": "sentry", "runtime_role": "sentry_runtime"}
			if resource != "" {
				pg["resource_profile"] = resource
			}
			m["catalog"] = map[string]any{"backend": "postgresql", "postgresql": pg}
		}))
		if err != nil {
			t.Fatal(err)
		}
		return p
	}
	command := func(p *Profile) []string {
		services, _ := p.composePostgresServices(composeService{}, func(host, container, mode string) string { return host + ":" + container })
		return services["postgres"].Command
	}
	plain := profileWith("")
	if got := command(plain); !slices.Equal(got, []string{"postgres", "-c", "listen_addresses="}) {
		t.Fatalf("without a profile: %v", got)
	}
	sized := profileWith(pgprofile.CapacityV2)
	want, _ := pgprofile.Args(pgprofile.CapacityV2)
	if got := command(sized); !slices.Equal(got, append([]string{"postgres", "-c", "listen_addresses="}, want...)) {
		t.Fatalf("with %s: %v", pgprofile.CapacityV2, got)
	}
	a, err := BuildPlan(plain)
	if err != nil {
		t.Fatal(err)
	}
	b, err := BuildPlan(sized)
	if err != nil {
		t.Fatal(err)
	}
	if a.Digest == b.Digest {
		t.Fatal("the resource profile does not change the reviewed plan")
	}
	unknown, err := LoadProfile(writeCustomerProfile(t, func(m map[string]any) {
		m["catalog"] = map[string]any{"backend": "postgresql", "postgresql": map[string]any{"compose": true, "schema": "sentry", "runtime_role": "sentry_runtime", "resource_profile": "capacity-unqualified"}}
	}))
	if err == nil {
		_, err = BuildPlan(unknown)
	}
	if err == nil || !strings.Contains(err.Error(), "resource_profile") {
		t.Fatalf("an unknown profile was accepted: %v", err)
	}
}
