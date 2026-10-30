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

// The agent's configuration is rendered by drostctl but read from a
// mounted file: decoding never panics, and an accepted cluster-scoped
// configuration names exactly one audit source.
func FuzzLoadConfig(f *testing.F) {
	f.Add([]byte(`{"format":"drost.sentry.sensor-agent-config.v1","scope":"cluster","revision":1,"installation":"e05-qual","platform_url":"https://10.89.0.1:28490",
"state_dir":"/s","spool_key_file":"/k","spool_max_bytes":268435456,"targets":[{"target":"e05-app","producer":"sa-{cluster}","token_file":"/t","namespaces":["e05-app-a"],"planes":["audit"]}],
"audit":{"apiserver_version":"v1.36.4","cloudwatch":{"region":"us-west-2","log_group":"/aws/eks/c/cluster","credentials":"web_identity"}}}`))
	f.Add([]byte(`{"format":"drost.sentry.sensor-agent-config.v1","revision":1,"installation":"e05-qual","platform_url":"https://p","node_name":"n","state_dir":"/s","spool_key_file":"/k",
"targets":[{"target":"e05-app","producer":"sn-{node}","token_file":"/t","namespaces":["e05-app-a"],"planes":["process","log"]}],
"tetragon":{"export_file":"/var/run/cilium/tetragon/tetragon.log","version":"v1.7.1","metrics_url":"http://{host_ip}:2112/metrics","policy_planes":{"e05-net-observe":"flow"}},"cri":{"pod_log_root":"/var/log/pods"}}`))
	f.Fuzz(func(t *testing.T, data []byte) {
		t.Setenv("HOST_IP", "10.89.0.2")
		path := filepath.Join(t.TempDir(), "agent.json")
		if err := os.WriteFile(path, data, 0o600); err != nil {
			t.Fatal(err)
		}
		c, err := LoadConfig(path)
		if err != nil || c.Scope != ScopeCluster {
			return
		}
		if c.Audit == nil || (c.Audit.LogFile == "") == (c.Audit.CloudWatch == nil) {
			t.Fatalf("accepted a cluster agent without exactly one audit source: %+v", c.Audit)
		}
	})
}
