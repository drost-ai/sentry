package frontdoor

import (
	"os"
	"path/filepath"
	"testing"
)

// FuzzLoadConfig: arbitrary configuration bytes either fail to load or
// yield a configuration that passes its own validation.
func FuzzLoadConfig(f *testing.F) {
	f.Add([]byte(`{"format":"drost.sentry.frontdoor-config.v1","installation":"acme","target":"web","listeners":[{"id":"public","listen":"0.0.0.0:8443"}],"gateways":[{"name":"gw-1","addr":"10.213.90.11:8443","weight":100}],"destination":{"id":"restoration","addr":"10.213.90.12:9443","client_auth":"none"},"operator_key_files":["operator.pub"],"receipt_key_file":"frontdoor.key","state_dir":"state","control_listen":"0.0.0.0:9480"}`))
	f.Add([]byte(`{"format":"x"}`))
	dir := f.TempDir()
	f.Fuzz(func(t *testing.T, data []byte) {
		path := filepath.Join(dir, "c.json")
		os.WriteFile(path, data, 0o600)
		c, err := LoadConfig(path)
		if err == nil {
			if c.Validate() != nil || len(c.Gateways) == 0 || c.Destination.ID == "" {
				t.Fatalf("loaded an invalid configuration: %+v", c)
			}
		}
	})
}
