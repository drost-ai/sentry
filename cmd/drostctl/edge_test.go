package main

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// writeEdgeProfile copies a tracked edge profile (deploy/edge/<name>) into
// dir with free ports and the test binaries.
func writeEdgeProfile(t *testing.T, dir, binDir, name string, mutate func(map[string]any)) string {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("..", "..", "deploy", "edge", name, "profile.json"))
	if err != nil {
		t.Fatal(err)
	}
	var p map[string]any
	if err := json.Unmarshal(data, &p); err != nil {
		t.Fatal(err)
	}
	p["bin_dir"] = binDir
	p["platform"] = map[string]any{"listen": fmt.Sprintf("127.0.0.1:%d", freePort(t))}
	p["fixture"] = map[string]any{"listen": fmt.Sprintf("127.0.0.1:%d", freePort(t)), "introspection_listen": fmt.Sprintf("127.0.0.1:%d", freePort(t))}
	p["gateway"].(map[string]any)["listen"] = fmt.Sprintf("127.0.0.1:%d", freePort(t))
	edge := p["edge"].(map[string]any)
	if _, ok := edge["proxy"]; ok {
		edge["proxy"] = map[string]any{"listen": fmt.Sprintf("127.0.0.1:%d", freePort(t))}
	}
	if extra, ok := edge["extra_gateways"].([]any); ok {
		for _, g := range extra {
			g.(map[string]any)["listen"] = fmt.Sprintf("127.0.0.1:%d", freePort(t))
		}
	}
	if mutate != nil {
		mutate(p)
	}
	out, _ := json.MarshalIndent(p, "", "  ")
	path := filepath.Join(dir, "profile.json")
	if err := os.WriteFile(path, out, 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

type verifyReport struct {
	Passed  bool              `json:"passed"`
	Checks  map[string]bool   `json:"checks"`
	Details map[string]string `json:"details"`
}

func verifyEdge(t *testing.T, bin, profile string) verifyReport {
	t.Helper()
	out, err := drostctl(t, bin, "verify", "-profile", profile)
	var rep verifyReport
	if jerr := json.Unmarshal([]byte(out[strings.Index(out, "{"):]), &rep); jerr != nil || err != nil || !rep.Passed {
		t.Fatalf("verify: %v\n%s", err, out)
	}
	return rep
}

// EC-12: each supported native edge profile goes from the tracked profile
// to a verified running installation with drostctl alone: plan (showing the
// TLS, trust, protocol and inspection posture), apply, start, verify the
// actual properties, apply a reviewed trust-rule change, roll it back, and
// stop. Unsupported combinations fail before anything is created, and a
// changed TLS certificate is drift that start refuses.
func TestEdgeProfilesWithRealProcesses(t *testing.T) {
	if testing.Short() {
		t.Skip("real processes")
	}
	work := t.TempDir()
	bin := filepath.Join(work, "bin")
	buildBinaries(t, bin)

	// Unsupported combinations: refused with the supported alternative,
	// before any state exists.
	bad := filepath.Join(work, "bad")
	os.Mkdir(bad, 0o700)
	for name, mutate := range map[string]func(map[string]any){
		"http3":  func(p map[string]any) { p["edge"].(map[string]any)["protocols"].(map[string]any)["http3"] = true },
		"h2c":    func(p map[string]any) { p["edge"].(map[string]any)["protocols"].(map[string]any)["h2c"] = true },
		"ipv6":   func(p map[string]any) { p["gateway"].(map[string]any)["listen"] = "[::1]:19999" },
		"no tls": func(p map[string]any) { delete(p["edge"].(map[string]any), "tls") },
		"no senders": func(p map[string]any) {
			p["edge"].(map[string]any)["profile"] = "proxy-v2"
			p["edge"].(map[string]any)["proxy"] = map[string]any{"listen": "127.0.0.1:19998"}
		},
		"two-source native": func(p map[string]any) {
			p["edge"].(map[string]any)["two_source"] = map[string]any{"subnet": "10.213.77.0/24", "client_a": "10.213.77.11", "client_b": "10.213.77.12"}
		},
	} {
		profile := writeEdgeProfile(t, bad, bin, "direct-tls", mutate)
		out, err := drostctl(t, bin, "plan", "-profile", profile)
		if err == nil {
			t.Errorf("%s: plan accepted\n%s", name, out)
		}
		if _, err := os.Stat(filepath.Join(bad, ".state")); err == nil {
			t.Fatalf("%s: state created before validation", name)
		}
	}

	for _, name := range []string{"direct-tls", "proxy-v2", "l7-append", "two-gateway"} {
		t.Run(name, func(t *testing.T) {
			dir := filepath.Join(work, name)
			os.Mkdir(dir, 0o700)
			profile := writeEdgeProfile(t, dir, bin, name, nil)
			start := time.Now()
			planOut, err := drostctl(t, bin, "plan", "-profile", profile, "-out", filepath.Join(dir, "plan.json"))
			if err != nil {
				t.Fatalf("plan: %v\n%s", err, planOut)
			}
			kind := map[string]string{"two-gateway": "direct-tls"}[name]
			if kind == "" {
				kind = name
			}
			for _, want := range []string{"edge profile " + kind, "http3", "upstream_alt_svc", "trust:", "body inspection:", "recovery:"} {
				if !strings.Contains(planOut, want) {
					t.Errorf("plan does not show %q:\n%s", want, planOut)
				}
			}
			if out, err := drostctl(t, bin, "apply", "-profile", profile, "-plan", filepath.Join(dir, "plan.json")); err != nil {
				t.Fatalf("apply: %v\n%s", err, out)
			}
			t.Cleanup(func() { drostctl(t, bin, "stop", "-profile", profile) })
			if out, err := drostctl(t, bin, "start", "-profile", profile); err != nil {
				t.Fatalf("start: %v\n%s", err, out)
			}
			rep := verifyEdge(t, bin, profile)
			t.Logf("%s: plan to verified in %v; %v; %v", name, time.Since(start).Round(time.Millisecond), rep.Details["client_identity"], rep.Details["edge_protocol"])
			if !rep.Checks["client_identity_recorded"] || !rep.Checks["no_alt_svc_advertised"] || !strings.Contains(rep.Details["client_identity"], "edge-"+name) {
				t.Fatalf("edge checks %+v %+v", rep.Checks, rep.Details)
			}
			if (name == "direct-tls" || name == "two-gateway") && (!rep.Checks["tls_terminated_by_gateway"] || !rep.Checks["http2_negotiated"]) {
				t.Fatalf("TLS checks %+v %+v", rep.Checks, rep.Details)
			}
			if name == "two-gateway" && !rep.Checks["gateway_gw-2_forwarded"] {
				t.Fatalf("second gateway: %+v", rep.Checks)
			}
			if refused, ok := rep.Checks["direct_origin_refused"]; ok != (name == "proxy-v2" || name == "l7-append") || (ok && !refused) {
				t.Fatalf("origin path around the proxy: %+v %+v", rep.Checks, rep.Details)
			}

			// A reviewed change (trust rule revision 2), then its rollback.
			for _, rev := range []int{2, 1} {
				profile = writeEdgeProfile(t, dir, bin, name, func(p map[string]any) {
					var old map[string]any
					data, _ := os.ReadFile(profile)
					json.Unmarshal(data, &old)
					for _, k := range []string{"platform", "fixture", "gateway"} {
						p[k] = old[k]
					}
					for _, k := range []string{"proxy", "extra_gateways"} {
						if v, ok := old["edge"].(map[string]any)[k]; ok {
							p["edge"].(map[string]any)[k] = v
						}
					}
					p["edge"].(map[string]any)["trust"].(map[string]any)["revision"] = rev
				})
				planOut, err := drostctl(t, bin, "plan", "-profile", profile, "-out", filepath.Join(dir, "plan.json"))
				if err != nil || !strings.Contains(planOut, "update config") || !strings.Contains(planOut, fmt.Sprintf(`"revision":%d`, rev)) {
					t.Fatalf("plan for revision %d: %v\n%s", rev, err, planOut)
				}
				if out, err := drostctl(t, bin, "apply", "-profile", profile, "-plan", filepath.Join(dir, "plan.json")); err != nil {
					t.Fatalf("apply revision %d: %v\n%s", rev, err, out)
				}
				if out, err := drostctl(t, bin, "restart", "-profile", profile); err != nil {
					t.Fatalf("restart revision %d: %v\n%s", rev, err, out)
				}
				rep := verifyEdge(t, bin, profile)
				if !rep.Checks["client_identity_recorded"] {
					t.Fatalf("revision %d not in force: %+v", rev, rep.Details)
				}
			}

			if name == "direct-tls" {
				// A certificate replaced outside a reviewed plan is drift.
				drostctl(t, bin, "stop", "-profile", profile)
				cert := filepath.Join(dir, ".state", "secrets", "gateway", "tls", "server.crt")
				data, err := os.ReadFile(cert)
				if err != nil {
					t.Fatal(err)
				}
				os.WriteFile(cert, append(data, '\n'), 0o600)
				if out, err := drostctl(t, bin, "start", "-profile", profile); err == nil || !strings.Contains(out, "tls_certificate") {
					t.Fatalf("start with a changed certificate: %v\n%s", err, out)
				}
			}
		})
	}
}
