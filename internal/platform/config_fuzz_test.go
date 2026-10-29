package platform

import (
	"os"
	"path/filepath"
	"testing"
)

// FuzzLoadConfig decodes and validates arbitrary platform configurations,
// including the E04 frontdoors and probe client certificate fields.
func FuzzLoadConfig(f *testing.F) {
	f.Add([]byte(`{"format":"drost.sentry.platform-config.v1","installation":"x","state_dir":"s","key_file":"k","listen":"127.0.0.1:18080","admin_token_sha256_file":"a",
		"frontdoors":[{"target":"web","installation":"x","receipt_key_file":"fd.json"}],"probe_client_cert_file":"c.crt","probe_client_key_file":"c.key"}`))
	f.Fuzz(func(t *testing.T, data []byte) {
		path := filepath.Join(t.TempDir(), "platform.json")
		if err := os.WriteFile(path, data, 0o600); err != nil {
			t.Fatal(err)
		}
		if cfg, err := LoadConfig(path); err == nil && (cfg.ProbeClientCertFile == "") != (cfg.ProbeClientKeyFile == "") {
			t.Fatal("accepted half a probe client certificate")
		}
	})
}
