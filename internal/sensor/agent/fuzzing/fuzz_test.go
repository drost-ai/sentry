package fuzzing

import (
	"encoding/json"
	"math"
	"testing"
	"time"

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

// The collector cursor is read back from the node's spool by the next
// agent: any cursor and any sampled start time give no restart or a
// restart whose span is ordered and ends by now, and the collector a
// cursor names is never a restart of itself.
func FuzzCollectorRestart(f *testing.F) {
	f.Add([]byte(`{"start_time":1761752500.25,"seen_at":"2026-10-30T21:36:30Z"}`), 1761860220.5, int64(1761860250))
	f.Add([]byte(`{"start_time":1761752500.25,"seen_at":"2026-10-30T21:36:30Z"}`), 1761752500.25, int64(1761860250))
	f.Add([]byte(`{"seen_at":"9999-12-31T23:59:59Z"}`), 0.0, int64(0))
	f.Add([]byte(`null`), math.MaxFloat64, int64(-1))
	f.Fuzz(func(t *testing.T, cursor []byte, start float64, nowUnix int64) {
		now := time.Unix(nowUnix, 0)
		first, last, ok := agent.CollectorRestart(cursor, start, now)
		var named struct {
			StartTime float64 `json:"start_time"`
		}
		if ok && json.Unmarshal(cursor, &named) == nil && named.StartTime == start {
			t.Fatalf("the collector the cursor names (%v) read as restarted", start)
		}
		if !ok {
			return
		}
		if first.After(last) || last.After(now) {
			t.Fatalf("span %v..%v, now %v", first, last, now)
		}
	})
}
