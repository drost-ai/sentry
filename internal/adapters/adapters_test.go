package adapters

import (
	"errors"
	"strings"
	"testing"

	"github.com/drost-ai/sentry/internal/preview"
)

func TestCatalogIsValid(t *testing.T) {
	all, err := All()
	if err != nil {
		t.Fatal(err)
	}
	if len(all) < 4 {
		t.Fatalf("catalog has %d adapters", len(all))
	}
	for _, a := range all {
		if len(a.Digest()) != 64 {
			t.Errorf("%s digest", a.ID)
		}
	}
}

// E04-A09: both qualification applications are expressed as adapters
// qualified with exactly the pinned upstream images of the preview
// contract, and need no privileges.
func TestApplicationAdaptersMatchThePreviewContract(t *testing.T) {
	c, err := preview.Load()
	if err != nil {
		t.Fatal(err)
	}
	for _, app := range c.Applications {
		a, err := Lookup(app.ID + "@1")
		if err != nil {
			t.Fatal(err)
		}
		if a.Kind != KindApplication || a.ServicePort != app.ServicePort || len(a.Privileges) != 0 {
			t.Errorf("%s: kind %s port %d privileges %v", app.ID, a.Kind, a.ServicePort, a.Privileges)
		}
		if len(a.Qualified) != 1 || a.Qualified[0].Image != app.ImageRef() {
			t.Errorf("%s qualified with %+v, contract pins %s", app.ID, a.Qualified, app.ImageRef())
		}
	}
}

// CPR-06: an adapter claims qualification only on platforms the release's
// support matrix qualifies (builder or customer), never on one that is
// only built or development-tested.
func TestAdapterQualificationMatchesTheSupportMatrix(t *testing.T) {
	m, err := preview.LoadSupport()
	if err != nil {
		t.Fatal(err)
	}
	for _, ref := range []string{"gitea@1", "ntfy@1", "reference-frontdoor@1"} {
		a, err := Lookup(ref)
		if err != nil {
			t.Fatal(err)
		}
		for _, q := range a.Qualified {
			if q.Evidence == "" {
				t.Errorf("%s: no evidence level", ref)
			}
			for _, pl := range q.Platforms {
				ps, ok := m.Platform(strings.ReplaceAll(pl, "/", "-"))
				if !ok || ps.Qualification == "none" {
					t.Errorf("%s claims %s, which the support matrix does not qualify", ref, pl)
				}
			}
		}
	}
}

func TestLookupRefusesUnknownVersions(t *testing.T) {
	if _, err := Lookup("gitea@2"); !errors.Is(err, ErrUnknown) {
		t.Fatalf("gitea@2: %v", err)
	}
	if _, err := Lookup("wordpress"); !errors.Is(err, ErrUnknown) {
		t.Fatalf("wordpress: %v", err)
	}
	if a, err := Lookup("ntfy"); err != nil || a.Ref() != "ntfy@1" {
		t.Fatalf("ntfy: %v", err)
	}
}

func TestParseRefusesWeakManifests(t *testing.T) {
	good := `{"format":"drost.sentry.adapter.v1","id":"x-app","version":1,"kind":"application","owner":"o","description":"d","qualified":[],"service_port":80,"health_path":"/","privileges":[],"application_settings":[],"target":{"routes":[{"id":"app","match":"prefix","path":"/"}],"protected_routes":[],"limits":{"max_active_controls":1,"max_actions_per_hour":1,"max_total_impact_fraction":0.5,"max_unknown_impact_controls":0,"min_baseline_samples":0,"max_baseline_age_seconds":60,"baseline_window_seconds":60,"max_baseline_samples":10},"samples":[]},"conformance":"c"}`
	if _, err := Parse([]byte(good)); err != nil {
		t.Fatal(err)
	}
	for name, bad := range map[string]string{
		"privileged app": strings.Replace(good, `"privileges":[]`, `"privileges":["docker.sock"]`, 1),
		"unknown field":  strings.Replace(good, `"conformance":"c"`, `"conformance":"c","compose_override":"x"`, 1),
		"no owner":       strings.Replace(good, `"owner":"o"`, `"owner":""`, 1),
		"bad route":      strings.Replace(good, `"path":"/"}]`, `"path":"no-slash"}]`, 1),
		"no target":      strings.Replace(good, `"target":{"routes":[{"id":"app","match":"prefix","path":"/"}],"protected_routes":[],"limits":{"max_active_controls":1,"max_actions_per_hour":1,"max_total_impact_fraction":0.5,"max_unknown_impact_controls":0,"min_baseline_samples":0,"max_baseline_age_seconds":60,"baseline_window_seconds":60,"max_baseline_samples":10},"samples":[]},`, ``, 1),
	} {
		if _, err := Parse([]byte(bad)); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
}
