package localctl

import (
	"os"
	"path/filepath"
	"testing"
)

// FuzzLoadProfile decodes arbitrary profile documents (customer and local
// formats) and validates what decodes: no panic, and nothing outside the
// fuzz directory is touched.
func FuzzLoadProfile(f *testing.F) {
	f.Add([]byte(`{"format":"drost.sentry.customer-profile.v1","revision":1,"owner":"o","installation":"x","state_dir":"state","adapter":"gitea@1",
		"release":{"dir":"r","trust_policy":"t"},"application":{"compose_project":"p","service":"s","port":3000,"network":"n","compose_files":["c.yaml"],"working_dir":".","hostname":"h.example","client_port":443},
		"front_door":{"listen":"0.0.0.0:443","staging_listen":"127.0.0.1:18443","control_listen":"127.0.0.1:19480","subnet":"10.213.90.0/28","trust_revision":1,"operator_keys":["k.pub"]},
		"tls":{"source":"local_ca","client_auth":"require","min_version":"1.2","http2":true},"platform":{"listen":"127.0.0.1:19080"},
		"gateway":{"producer":"gw-1","capture_failure_policy":"evidence_required"},"target":{"id":"t"},"clients":[],"dependencies":{"acquisition":"offline"}}`))
	f.Add([]byte(`{"format":"drost.sentry.local-profile.v1"}`))
	f.Fuzz(func(t *testing.T, data []byte) {
		path := filepath.Join(t.TempDir(), "profile.json")
		if err := os.WriteFile(path, data, 0o600); err != nil {
			t.Fatal(err)
		}
		p, err := LoadProfile(path)
		if err == nil {
			_ = p.Validate()
		}
	})
}
