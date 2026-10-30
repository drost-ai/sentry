package agent

import (
	"os"
	"path/filepath"
	"testing"
)

// TestLoadConfigExpandsDownwardAPI fills the node name and the collector
// metrics host from the downward API, and refuses a metrics URL that names
// the host IP when none is provided.
func TestLoadConfigExpandsDownwardAPI(t *testing.T) {
	path := filepath.Join(t.TempDir(), "agent.json")
	os.WriteFile(path, []byte(`{"format":"drost.sentry.sensor-agent-config.v1","revision":1,"installation":"e05-qual","platform_url":"https://10.89.0.1:28443",
		"state_dir":"/var/lib/drost-sentry/sensor","spool_key_file":"/etc/drost-sentry/sensor/spool.key",
		"targets":[{"target":"e05-shop","producer":"sns-{node}","token_file":"/t/{node}","namespaces":["e05-app-a"],"planes":["process"]}],
		"tetragon":{"export_file":"/var/run/cilium/tetragon/tetragon.log","metrics_url":"http://{host_ip}:2112/metrics","version":"v1.7.1"}}`), 0o600)
	t.Setenv("NODE_NAME", "e05-conv-worker")
	for ip, want := range map[string]string{"10.89.0.2": "http://10.89.0.2:2112/metrics", "fd00::2": "http://[fd00::2]:2112/metrics"} {
		t.Setenv("HOST_IP", ip)
		c, err := LoadConfig(path)
		if err != nil {
			t.Fatal(err)
		}
		if c.NodeName != "e05-conv-worker" || c.Tetragon.MetricsURL != want {
			t.Fatalf("node %q metrics %q, want %q", c.NodeName, c.Tetragon.MetricsURL, want)
		}
	}
	t.Setenv("HOST_IP", "")
	if _, err := LoadConfig(path); err == nil {
		t.Fatal("a {host_ip} metrics URL loaded without HOST_IP")
	}
}
