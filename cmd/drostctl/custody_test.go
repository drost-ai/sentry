package main

import (
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// custodyProfile adds an E03 custody section: a local archive with local
// archive and preservation key rings, and a custodian client.
func custodyProfile(p map[string]any) {
	p["archive"] = map[string]any{"adapter": "local", "keys": map[string]any{"provider": "local"}, "preservation_keys": map[string]any{"provider": "local"}, "segment_max_age_s": 1}
	clients := p["clients"].([]any)
	constraints := clients[0].(map[string]any)["grant"].(map[string]any)["constraints"]
	p["clients"] = append(clients, map[string]any{"name": "custodian", "role": "custodian", "grant": map[string]any{
		"capabilities": []string{"retention.administer", "evidence.hold"}, "constraints": constraints,
	}})
}

// E03-A34/A35 (SC-13): a custody profile (archive, separate preservation
// keys, custodian client, and under SENTRY_TEST_CATALOG=postgresql a real
// PostgreSQL catalog) plans, applies, starts, verifies, archives, backs up
// and restarts with the real binaries; missing credentials are refused
// before anything is changed, and an edited configuration is drift.
func TestCustodyProfileWithRealProcesses(t *testing.T) {
	if testing.Short() {
		t.Skip("real processes")
	}
	work := t.TempDir()
	bin := filepath.Join(work, "bin")
	buildBinaries(t, bin)

	// An S3 archive whose credential files do not exist is refused at
	// apply, before any state is created.
	bad := filepath.Join(work, "bad-s3")
	os.Mkdir(bad, 0o700)
	badProfile := writeProfile(t, bad, bin, func(p map[string]any) {
		custodyProfile(p)
		p["archive"].(map[string]any)["adapter"] = "s3"
		p["archive"].(map[string]any)["s3"] = map[string]any{"bucket": "example-bucket", "prefix": "sentry/", "region": "us-west-2",
			"writer": map[string]any{"credentials_file": "missing-writer.json"}, "reader": map[string]any{"credentials_file": "missing-reader.json"}, "deleter": map[string]any{"credentials_file": "missing-deleter.json"}}
	})
	if out, err := drostctl(t, bin, "apply", "-profile", badProfile, "-auto-approve"); err == nil || !strings.Contains(out, "credentials_file") {
		t.Fatalf("missing archive credentials accepted: %s", out)
	}
	if _, err := os.Stat(filepath.Join(bad, ".state")); !os.IsNotExist(err) {
		t.Fatal("state created by a refused profile")
	}
	// Shared credentials between roles are refused by validation.
	if out, err := drostctl(t, bin, "plan", "-profile", writeProfile(t, bad, bin, func(p map[string]any) {
		custodyProfile(p)
		p["archive"].(map[string]any)["adapter"] = "s3"
		same := map[string]any{"credentials_file": "same.json"}
		p["archive"].(map[string]any)["s3"] = map[string]any{"bucket": "example-bucket", "prefix": "sentry/", "region": "us-west-2", "writer": same, "reader": same, "deleter": same}
	})); err == nil || !strings.Contains(out, "separate credentials") {
		t.Fatalf("shared role credentials accepted: %s", out)
	}

	dir := filepath.Join(work, "custody")
	os.Mkdir(dir, 0o700)
	profile := writeProfile(t, dir, bin, custodyProfile)
	planFile := filepath.Join(work, "plan.json")
	out, err := drostctl(t, bin, "plan", "-profile", profile, "-out", planFile)
	if err != nil || !strings.Contains(out, "archive") {
		t.Fatalf("plan: %v %s", err, out)
	}
	var plan struct {
		Archive struct {
			Adapter          string `json:"adapter"`
			Keys             string `json:"keys"`
			PreservationKeys string `json:"preservation_keys"`
		} `json:"archive"`
	}
	data, _ := os.ReadFile(planFile)
	json.Unmarshal(data, &plan)
	if plan.Archive.Adapter != "local" || !strings.Contains(plan.Archive.Keys, "archive-ring") || !strings.Contains(plan.Archive.PreservationKeys, "preservation-ring") {
		t.Fatalf("plan archive %+v", plan.Archive)
	}
	if out, err := drostctl(t, bin, "apply", "-profile", profile, "-plan", planFile); err != nil || !strings.Contains(out, "preflight") {
		t.Fatalf("apply: %v %s", err, out)
	}
	for _, ring := range []string{"archive-ring", "preservation-ring"} {
		entries, err := os.ReadDir(filepath.Join(dir, ".state", "secrets", "platform", ring))
		if err != nil || len(entries) == 0 {
			t.Fatalf("%s: %v", ring, err)
		}
	}
	t.Cleanup(func() { drostctl(t, bin, "stop", "-profile", profile) })
	if out, err := drostctl(t, bin, "start", "-profile", profile); err != nil {
		t.Fatalf("start: %v %s", err, out)
	}
	out, err = drostctl(t, bin, "verify", "-profile", profile)
	if err != nil || !strings.Contains(out, `"passed":true`) {
		t.Fatalf("verify: %v %s", err, out)
	}
	var verify struct {
		EvidenceID string `json:"evidence_id"`
	}
	json.Unmarshal([]byte(out[strings.Index(out, "{"):]), &verify)
	// The verified record is archived: custody reports remote_committed.
	var p struct {
		Platform struct {
			Listen string `json:"listen"`
		} `json:"platform"`
	}
	pdata, _ := os.ReadFile(profile)
	json.Unmarshal(pdata, &p)
	token, _ := os.ReadFile(filepath.Join(dir, ".state", "secrets", "clients", "reader.token"))
	deadline := time.Now().Add(30 * time.Second)
	for verify.EvidenceID != "" {
		req, _ := http.NewRequest("GET", "http://"+p.Platform.Listen+"/v1/evidence/"+verify.EvidenceID+"/custody", nil)
		req.Header.Set("Authorization", "Bearer "+strings.TrimSpace(string(token)))
		resp, err := http.DefaultClient.Do(req)
		if err == nil {
			var st struct {
				Archive struct {
					State string `json:"state"`
				} `json:"archive"`
			}
			json.NewDecoder(resp.Body).Decode(&st)
			resp.Body.Close()
			if st.Archive.State == "remote_committed" {
				break
			}
		}
		if time.Now().After(deadline) {
			t.Fatal("the verified record was not archived")
		}
		time.Sleep(300 * time.Millisecond)
	}
	if out, err := drostctl(t, bin, "backup", "-profile", profile, "-reason", "custody profile test"); err != nil || !strings.Contains(out, "bk_") {
		t.Fatalf("backup: %v %s", err, out)
	}
	if out, err := drostctl(t, bin, "restart", "-profile", profile); err != nil {
		t.Fatalf("restart: %v %s", err, out)
	}
	if out, err := drostctl(t, bin, "stop", "-profile", profile); err != nil {
		t.Fatalf("stop: %v %s", err, out)
	}
	// An edited generated configuration is drift: start refuses it.
	cfg := filepath.Join(dir, ".state", "config", "platform.json")
	data, _ = os.ReadFile(cfg)
	var m map[string]any
	json.Unmarshal(data, &m)
	m["archive"].(map[string]any)["segment_max_age_s"] = 2
	edited, _ := json.MarshalIndent(m, "", "  ")
	os.WriteFile(cfg, edited, 0o600)
	if out, err := drostctl(t, bin, "start", "-profile", profile); err == nil {
		t.Fatalf("start over an edited configuration: %s", out)
	}
	// Evidence and keys survived.
	for _, f := range []string{"secrets/platform/archive-ring", "secrets/platform/preservation-ring", "platform-archive"} {
		if _, err := os.Stat(filepath.Join(dir, ".state", f)); err != nil {
			t.Fatalf("%s: %v", f, err)
		}
	}
}
