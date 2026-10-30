package fuzzing

import (
	"regexp"
	"testing"

	"github.com/drost-ai/sentry/internal/sensorctl"
)

var digestRef = regexp.MustCompile(`@sha256:[0-9a-f]{64}$`)

// The sensor profile, the operator's kubeconfig and the state file are
// read from disk and decoded by these parsers: decoding never panics, and
// an accepted profile names its image by digest. (The targets fuzz the
// parsers on bytes: writing a file per execution slowed the fuzzer to a
// few executions a second.)
func FuzzParseProfile(f *testing.F) {
	f.Add([]byte(`{"format":"drost.sentry.sensor-profile.v1","installation":"e05-dctl","kubernetes":{"kubeconfig":"k.json","context":"kind"},
"platform":{"url":"https://10.89.0.1:28490","admin_token_file":"a","verify_token_file":"v"},"namespace":"e05-sentry-sensor",
"image":{"reference":"r/s@sha256:1111111111111111111111111111111111111111111111111111111111111111","pull_policy":"Never"},
"tetragon":{"version":"v1.7.1","export_dir":"/var/run/cilium/tetragon","metrics_port":2112,"policies":{"e05-net-observe":"flow"}},
"audit":{"apiserver_version":"v1.33.5-eks","cloudwatch":{"region":"us-west-2","log_group":"/aws/eks/c/cluster","credentials":"web_identity","role_arn":"arn:aws:iam::111122223333:role/r","state_claim":"s"}},
"targets":[{"target":"e05-app","namespaces":["e05-app-a"],"planes":["process","audit"]}],"state_file":"s.json"}`))
	f.Fuzz(func(t *testing.T, data []byte) {
		p, err := sensorctl.ParseProfile(data, "/nonexistent")
		if err != nil {
			return
		}
		if !digestRef.MatchString(p.Image.Reference) {
			t.Fatalf("accepted an image without a digest: %q", p.Image.Reference)
		}
	})
}

func FuzzParseKubeconfig(f *testing.F) {
	f.Add([]byte(`{"current-context":"kind","contexts":[{"name":"kind","context":{"cluster":"c","user":"u"}}],"clusters":[{"name":"c","cluster":{"server":"https://127.0.0.1:6443","certificate-authority-data":"AAAA"}}],"users":[{"name":"u","user":{"token":"t"}}]}`))
	f.Fuzz(func(t *testing.T, data []byte) {
		sensorctl.ParseKubeconfig(data, "")
	})
}

// The state file (v1 or v2) decodes without panicking, and an accepted
// state is the profile's installation's.
func FuzzParseState(f *testing.F) {
	f.Add([]byte(`{"format":"drost.sentry.sensor-state.v2","installation":"e05-dctl","cluster":"kc_0123","objects":[{"kind":"Namespace","name":"n","path":"/api/v1/namespaces/n","uid":"u","outcome_unknown":true}],"producers":[{"target":"t","producer":"sn-0-1","kinds":["sensor_gap"],"secret":"s","principal_id":"pr_x"}],"operation":{"kind":"apply","started_at":"2026-10-30T00:00:00Z","status":"failed","step":"apply ConfigMap c"},"removed":true}`))
	f.Add([]byte(`{"format":"drost.sentry.sensor-state.v1","installation":"e05-dctl","objects":[],"producers":[]}`))
	f.Fuzz(func(t *testing.T, data []byte) {
		st, err := sensorctl.ParseState(data, "e05-dctl")
		if err != nil {
			return
		}
		if st.Installation != "e05-dctl" || st.Format != sensorctl.StateFormat {
			t.Fatalf("accepted state %q of %q", st.Format, st.Installation)
		}
	})
}
