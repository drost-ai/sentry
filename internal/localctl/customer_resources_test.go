package localctl

import (
	"encoding/json"
	"strings"
	"testing"
)

// An installation can run in a systemd slice the operator created: every
// Sentry container of both Compose projects (platform, gateway, the
// installation's PostgreSQL and its migration, front door, restoration)
// is started in it, the reviewed plan says so, and a name that is not a
// slice is refused before anything is created.
func TestCustomerResourcesPutEveryServiceInTheOperatorsSlice(t *testing.T) {
	const slice = "drost-sentry-m4.slice"
	services := func(p *Profile) map[string]composeService {
		t.Helper()
		out := map[string]composeService{}
		for name, render := range map[string]func() ([]byte, error){
			"runtime": func() ([]byte, error) { return renderCustomerRuntime(p) },
			"edge":    func() ([]byte, error) { return renderCustomerEdge(p, true) },
		} {
			data, err := render()
			if err != nil {
				t.Fatalf("%s: %v", name, err)
			}
			var m composeManifest
			if err := json.Unmarshal(data, &m); err != nil {
				t.Fatalf("%s: %v", name, err)
			}
			for svc, s := range m.Services {
				out[name+"/"+svc] = s
			}
		}
		return out
	}

	p, err := referenceCustomerProfile(t, func(m map[string]any) { m["resources"] = map[string]any{"cgroup_parent": slice} })
	if err != nil {
		t.Fatal(err)
	}
	if err := p.Validate(); err != nil {
		t.Fatal(err)
	}
	got := services(p)
	for _, want := range []string{"runtime/platform", "runtime/gateway", "runtime/postgres", "edge/frontdoor", "edge/restoration"} {
		if _, ok := got[want]; !ok {
			t.Fatalf("rendering has no %s: %v", want, got)
		}
	}
	for name, s := range got {
		if s.CgroupParent != slice {
			t.Errorf("%s runs in %q, not the operator's slice", name, s.CgroupParent)
		}
	}
	plan, err := BuildPlan(p)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(strings.Join(plan.Customer.Privileges, "\n"), "systemd slice "+slice) {
		t.Fatalf("the reviewed plan does not name the slice: %v", plan.Customer.Privileges)
	}

	plain, err := referenceCustomerProfile(t, nil)
	if err != nil {
		t.Fatal(err)
	}
	for name, s := range services(plain) {
		if s.CgroupParent != "" {
			t.Errorf("%s has cgroup_parent %q without resources in the profile", name, s.CgroupParent)
		}
	}

	for _, bad := range []string{"", "/sys/fs/cgroup/drost", "drost.scope", "-.slice", "-drost.slice", "drost sentry.slice", `drost\x.slice`, ".slice.service", strings.Repeat("a", 250) + ".slice"} {
		q, err := referenceCustomerProfile(t, func(m map[string]any) { m["resources"] = map[string]any{"cgroup_parent": bad} })
		if err == nil {
			err = q.Validate()
		}
		if err == nil || !strings.Contains(err.Error(), "resources.cgroup_parent") {
			t.Errorf("cgroup_parent %q: %v", bad, err)
		}
	}
}
