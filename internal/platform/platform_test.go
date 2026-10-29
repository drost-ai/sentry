package platform

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/drost-ai/sentry/internal/auth"
	"github.com/drost-ai/sentry/internal/contract"
	"github.com/drost-ai/sentry/internal/emergency"
	"github.com/drost-ai/sentry/internal/seal"
)

func writeConfig(t *testing.T, dir string, mutate func(map[string]any)) string {
	t.Helper()
	cfg := map[string]any{
		"format": ConfigFormat, "installation": "local-test", "state_dir": "state", "key_file": "secrets/platform.key",
		"listen": "127.0.0.1:18999", "admin_token_sha256_file": "secrets/admin.token.sha256",
	}
	if mutate != nil {
		mutate(cfg)
	}
	data, _ := json.Marshal(cfg)
	path := filepath.Join(dir, "platform.json")
	os.WriteFile(path, data, 0o600)
	return path
}

func TestConfigValidationFailsBeforeMutation(t *testing.T) {
	dir := t.TempDir()
	cases := map[string]func(map[string]any){
		"non-loopback listen": func(m map[string]any) { m["listen"] = "0.0.0.0:18080" },
		"privileged port":     func(m map[string]any) { m["listen"] = "127.0.0.1:80" },
		"unknown field":       func(m map[string]any) { m["trusted_proxies"] = []string{"10.0.0.0/8"} },
		"bad installation":    func(m map[string]any) { m["installation"] = "../x" },
		"missing key":         func(m map[string]any) { delete(m, "key_file") },
		"wrong format":        func(m map[string]any) { m["format"] = "drost.sentry.platform-config.v0" },
	}
	for name, mutate := range cases {
		if _, err := LoadConfig(writeConfig(t, dir, mutate)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if _, err := os.Stat(filepath.Join(dir, "state")); !os.IsNotExist(err) {
		t.Fatal("invalid configuration created state")
	}
	if _, err := LoadConfig(writeConfig(t, dir, func(m map[string]any) { m["listen"] = "0.0.0.0:18080"; m["allow_non_loopback_listen"] = true })); err != nil {
		t.Fatalf("explicit container listen rejected: %v", err)
	}
}

// TestPlatformProcessBootstrapAndRestart serves the real HTTP listener,
// authenticates the bootstrapped admin, creates a principal, restarts and
// checks the credential state persisted.
func TestPlatformProcessBootstrapAndRestart(t *testing.T) {
	dir := t.TempDir()
	os.MkdirAll(filepath.Join(dir, "secrets"), 0o700)
	os.MkdirAll(filepath.Join(dir, "state"), 0o700)
	if _, err := seal.GenerateKeyFile(filepath.Join(dir, "secrets", "platform.key"), "platform-evidence"); err != nil {
		t.Fatal(err)
	}
	adminToken, digest := auth.NewToken(contract.RoleAdmin)
	os.WriteFile(filepath.Join(dir, "secrets", "admin.token.sha256"), []byte(digest+"\n"), 0o600)
	cfg, err := LoadConfig(writeConfig(t, dir, nil))
	if err != nil {
		t.Fatal(err)
	}
	run := func(fn func(base string)) {
		p, err := Open(cfg, nil)
		if err != nil {
			t.Fatal(err)
		}
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan error, 1)
		go func() { done <- p.Serve(ctx, ln) }()
		fn("http://" + ln.Addr().String())
		cancel()
		if err := <-done; err != nil {
			t.Fatal(err)
		}
		p.Close()
	}
	call := func(method, url, token, body string) (int, []byte) {
		req, _ := http.NewRequest(method, url, strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+token)
		if body != "" {
			req.Header.Set("Content-Type", "application/json")
		}
		client := http.Client{Timeout: 5 * time.Second}
		resp, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		var buf [65536]byte
		n, _ := resp.Body.Read(buf[:])
		return resp.StatusCode, buf[:n]
	}
	var readerToken string
	run(func(base string) {
		if code, body := call("GET", base+"/v1/whoami", adminToken, ""); code != 200 {
			t.Fatalf("admin whoami: %d %s", code, body)
		}
		code, body := call("POST", base+"/v1/admin/principals", adminToken, `{"name":"reader","role":"reader"}`)
		if code != 201 {
			t.Fatalf("create: %d %s", code, body)
		}
		var issued contract.IssuedCredential
		json.Unmarshal(body, &issued)
		readerToken = issued.Token
	})
	run(func(base string) {
		if code, _ := call("GET", base+"/v1/whoami", readerToken, ""); code != 200 {
			t.Fatal("reader token lost across restart")
		}
		if code, _ := call("GET", base+"/v1/admin/principals", readerToken, ""); code != 403 {
			t.Fatal("reader reached admin route")
		}
	})
	// Local admin recovery with the platform stopped.
	newToken, newDigest := auth.NewToken(contract.RoleAdmin)
	recovery := filepath.Join(dir, "secrets", "admin.recovery.sha256")
	os.WriteFile(recovery, []byte(newDigest), 0o600)
	if err := RecoverAdmin(cfg, recovery); err != nil {
		t.Fatal(err)
	}
	os.WriteFile(filepath.Join(dir, "secrets", "admin.token.sha256"), []byte(newDigest), 0o600)
	run(func(base string) {
		if code, _ := call("GET", base+"/v1/whoami", adminToken, ""); code != 401 {
			t.Fatal("old admin token survived recovery")
		}
		if code, _ := call("GET", base+"/v1/whoami", newToken, ""); code != 200 {
			t.Fatal("recovered admin token rejected")
		}
	})
}

// pendingRoutes are published routes whose handlers land in later tickets
// (PF-08 actions, PF-09 executor and recovery). The set must shrink to empty;
// a route in it must not be served, and every other route must be.
var pendingRoutes = map[string]bool{}

func TestRouteTableParity(t *testing.T) {
	dir := t.TempDir()
	os.MkdirAll(filepath.Join(dir, "secrets"), 0o700)
	os.MkdirAll(filepath.Join(dir, "state"), 0o700)
	seal.GenerateKeyFile(filepath.Join(dir, "secrets", "platform.key"), "test")
	_, digest := auth.NewToken(contract.RoleAdmin)
	os.WriteFile(filepath.Join(dir, "secrets", "admin.token.sha256"), []byte(digest), 0o600)
	cfg, err := LoadConfig(writeConfig(t, dir, nil))
	if err != nil {
		t.Fatal(err)
	}
	p, err := Open(cfg, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	for _, r := range contract.Routes {
		served := p.API.Registered(r.ID) || r.Unavailable
		if pendingRoutes[r.ID] && served && !r.Unavailable {
			t.Errorf("%s is served; remove it from pendingRoutes", r.ID)
		}
		if !pendingRoutes[r.ID] && !served {
			t.Errorf("published route %s has no handler and is not marked unavailable", r.ID)
		}
	}
}

// TestFrontDoorReceiptKeyConfiguration loads the front door receipt key
// the installation recorded; a key of another role, a missing file or a
// target named twice stops the platform before it serves.
func TestFrontDoorReceiptKeyConfiguration(t *testing.T) {
	dir := t.TempDir()
	os.MkdirAll(filepath.Join(dir, "secrets"), 0o700)
	os.MkdirAll(filepath.Join(dir, "state"), 0o700)
	seal.GenerateKeyFile(filepath.Join(dir, "secrets", "platform.key"), "test")
	_, digest := auth.NewToken(contract.RoleAdmin)
	os.WriteFile(filepath.Join(dir, "secrets", "admin.token.sha256"), []byte(digest), 0o600)
	writePub := func(role, name string) string {
		s, err := emergency.GenerateKey(role, filepath.Join(dir, name+".key"))
		if err != nil {
			t.Fatal(err)
		}
		data, _ := json.Marshal(s.Public())
		os.WriteFile(filepath.Join(dir, "secrets", name+".json"), data, 0o644)
		return "secrets/" + name + ".json"
	}
	fdKey := writePub(emergency.RoleFrontDoor, "frontdoor-receipt-key")
	opKey := writePub(emergency.RoleOperator, "operator")
	frontDoors := func(entries ...map[string]any) func(map[string]any) {
		return func(m map[string]any) { m["frontdoors"] = entries }
	}
	entry := func(target, key string) map[string]any {
		return map[string]any{"target": target, "installation": "local-test", "receipt_key_file": key}
	}
	if _, err := LoadConfig(writeConfig(t, dir, frontDoors(entry("web", fdKey), entry("web", fdKey)))); err == nil {
		t.Fatal("a target named twice was accepted")
	}
	for name, key := range map[string]string{"operator key": opKey, "missing file": "secrets/none.json"} {
		cfg, err := LoadConfig(writeConfig(t, dir, frontDoors(entry("web", key))))
		if err != nil {
			t.Fatal(err)
		}
		if p, err := Open(cfg, nil); err == nil {
			p.Close()
			t.Fatalf("%s: platform opened", name)
		}
	}
	cfg, err := LoadConfig(writeConfig(t, dir, frontDoors(entry("web", fdKey))))
	if err != nil {
		t.Fatal(err)
	}
	p, err := Open(cfg, nil)
	if err != nil {
		t.Fatal(err)
	}
	p.Close()
}
