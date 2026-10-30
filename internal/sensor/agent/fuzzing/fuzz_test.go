package fuzzing

import (
	"testing"

	"github.com/drost-ai/sentry/internal/sensor/agent"
)

// The agent's configuration is rendered by drostctl but read from a
// mounted file: decoding never panics, and an accepted cluster-scoped
// configuration names exactly one audit source.
func FuzzParseConfig(f *testing.F) {
	f.Add([]byte(`{"format":"drost.sentry.sensor-agent-config.v1","scope":"cluster","revision":1,"installation":"e05-qual","platform_url":"https://10.89.0.1:28490",
"state_dir":"/s","spool_key_file":"/k","spool_max_bytes":268435456,"targets":[{"target":"e05-app","producer":"sa-{cluster}","token_file":"/t","namespaces":["e05-app-a"],"planes":["audit"]}],
"audit":{"apiserver_version":"v1.36.4","cloudwatch":{"region":"us-west-2","log_group":"/aws/eks/c/cluster","credentials":"web_identity"}}}`))
	f.Add([]byte(`{"format":"drost.sentry.sensor-agent-config.v1","revision":1,"installation":"e05-qual","platform_url":"https://p","node_name":"n","state_dir":"/s","spool_key_file":"/k",
"targets":[{"target":"e05-app","producer":"sn-{node}","token_file":"/t","namespaces":["e05-app-a"],"planes":["process","log"]}],
"tetragon":{"export_file":"/var/run/cilium/tetragon/tetragon.log","version":"v1.7.1","metrics_url":"http://{host_ip}:2112/metrics","policy_planes":{"e05-net-observe":"flow"}},"cri":{"pod_log_root":"/var/log/pods"}}`))
	f.Fuzz(func(t *testing.T, data []byte) {
		t.Setenv("HOST_IP", "10.89.0.2")
		c, err := agent.ParseConfig(data)
		if err != nil || c.Scope != agent.ScopeCluster {
			return
		}
		if c.Audit == nil || (c.Audit.LogFile == "") == (c.Audit.CloudWatch == nil) {
			t.Fatalf("accepted a cluster agent without exactly one audit source: %+v", c.Audit)
		}
	})
}
