package restorepath

import (
	"os"
	"path/filepath"
	"testing"
)

// FuzzLoadConfig: arbitrary configuration bytes either fail to load or
// yield a configuration that passes its own validation.
func FuzzLoadConfig(f *testing.F) {
	f.Add([]byte(`{"format":"drost.sentry.restoration-config.v1","installation":"acme","target":"web","listen":":9443","health_listen":"127.0.0.1:9481","allowed_peers":["10.213.90.10/32"],"tls":{"cert_file":"a","key_file":"b"},"upstream":"http://gitea:3000"}`))
	f.Add([]byte(`{}`))
	dir := f.TempDir()
	f.Fuzz(func(t *testing.T, data []byte) {
		path := filepath.Join(dir, "c.json")
		os.WriteFile(path, data, 0o600)
		c, err := LoadConfig(path)
		if err == nil && (c.Validate() != nil || len(c.AllowedPeers) == 0) {
			t.Fatalf("loaded an invalid configuration: %+v", c)
		}
	})
}
