package sensorctl

import (
	"os"
	"path/filepath"
	"testing"
)

// The sensor profile, the operator's kubeconfig and the state file are
// read from disk: decoding never panics, and an accepted profile names its
// image by digest and an observation-only collector setup.
func FuzzLoadProfile(f *testing.F) {
	f.Add([]byte(`{"format":"drost.sentry.sensor-profile.v1","installation":"e05-dctl","kubernetes":{"kubeconfig":"k.json","context":"kind"},
"platform":{"url":"https://10.89.0.1:28490","admin_token_file":"a","verify_token_file":"v"},"namespace":"e05-sentry-sensor",
"image":{"reference":"r/s@sha256:1111111111111111111111111111111111111111111111111111111111111111","pull_policy":"Never"},
"tetragon":{"version":"v1.7.1","export_dir":"/var/run/cilium/tetragon","metrics_port":2112,"policies":{"e05-net-observe":"flow"}},
"audit":{"apiserver_version":"v1.33.5-eks","cloudwatch":{"region":"us-west-2","log_group":"/aws/eks/c/cluster","credentials":"web_identity","role_arn":"arn:aws:iam::111122223333:role/r","state_claim":"s"}},
"targets":[{"target":"e05-app","namespaces":["e05-app-a"],"planes":["process","audit"]}],"state_file":"s.json"}`))
	f.Fuzz(func(t *testing.T, data []byte) {
		dir := t.TempDir()
		path := filepath.Join(dir, "profile.json")
		if err := os.WriteFile(path, data, 0o600); err != nil {
			t.Fatal(err)
		}
		p, err := LoadProfile(path)
		if err != nil {
			return
		}
		if !digestRef.MatchString(p.Image.Reference) {
			t.Fatalf("accepted an image without a digest: %q", p.Image.Reference)
		}
		LoadState(p)
	})
}

func FuzzLoadKubeconfig(f *testing.F) {
	f.Add([]byte(`{"current-context":"kind","contexts":[{"name":"kind","context":{"cluster":"c","user":"u"}}],"clusters":[{"name":"c","cluster":{"server":"https://127.0.0.1:6443","certificate-authority-data":"AAAA"}}],"users":[{"name":"u","user":{"token":"t"}}]}`))
	f.Fuzz(func(t *testing.T, data []byte) {
		path := filepath.Join(t.TempDir(), "kubeconfig.json")
		if err := os.WriteFile(path, data, 0o600); err != nil {
			t.Fatal(err)
		}
		LoadKubeconfig(path, "")
	})
}
