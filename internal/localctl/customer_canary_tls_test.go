package localctl

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/drost-ai/sentry/internal/contract"
	"github.com/drost-ai/sentry/internal/gateway"
	"github.com/drost-ai/sentry/internal/seal"
	"github.com/drost-ai/sentry/internal/testenv"
)

func TestDirectUpgradeCanaryServesWithoutChangingBoundProductionConfig(t *testing.T) {
	profile, err := LoadProfile(writeCustomerProfile(t, func(doc map[string]any) {
		doc["gateway"].(map[string]any)["tls_channel_binding"] = true
		doc["tls"].(map[string]any)["min_version"] = "1.3"
	}))
	if err != nil {
		t.Fatal(err)
	}
	profile.Installation, profile.Target.ID = testenv.Installation, testenv.Target
	dir := t.TempDir()
	write := func(file string, data []byte) string {
		t.Helper()
		path := filepath.Join(dir, file)
		if err := os.WriteFile(path, data, 0600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	production := profile.GatewayConfig()
	if production["tls_channel_binding"] != true {
		t.Fatal("fixture is missing the opted-in production binding")
	}
	if _, err := gateway.LoadConfig(write("production.json", renderJSON(production))); err != nil {
		t.Fatalf("the real bound production PROXY-v2 configuration is invalid: %v", err)
	}
	before := sha256Hex(renderJSON(production))

	cfg := profile.gatewayCanaryConfig("test-canary")
	cfg["tls_channel_binding"] = true
	if _, err := gateway.LoadConfig(write("incompatible.json", renderJSON(cfg))); err == nil {
		t.Fatal("a direct TLS canary accepted the PROXY-v2-only channel commitment")
	}

	env := testenv.Start(t, testenv.Options{NoGateway: true})
	var credential contract.IssuedCredential
	if err := env.AdminClient().Do(t.Context(), http.MethodPost, "/v1/admin/principals",
		contract.CreatePrincipalRequest{Name: "upgrade-canary-producer", Role: contract.RoleProducer,
			Target: testenv.Target, Producer: "test-canary"}, &credential); err != nil {
		t.Fatal(err)
	}
	if err := env.AdminClient().Do(t.Context(), http.MethodPost, "/v1/admin/grants",
		contract.GrantSpec{Principal: env.Principals["reader"].PrincipalID, Targets: []string{testenv.Target},
			Constraints: contract.GrantConstraints{MaxDurationSeconds: 1, OnInsufficientBaseline: "deny",
				MinEvidenceDurability: "local_durable", MaxEvidenceAgeSeconds: 10, MaxPredicateConditions: 1}}, nil); err != nil {
		t.Fatal(err)
	}
	key := filepath.Join(dir, "spool.key")
	if _, err := seal.GenerateKeyFile(key, "gateway-spool"); err != nil {
		t.Fatal(err)
	}

	tlsFixture := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	client := tlsFixture.Client()
	client.Timeout = 6 * time.Second
	pair := tlsFixture.TLS.Certificates[0]
	tlsFixture.Close()
	cert := write("cert.pem", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: pair.Certificate[0]}))
	private, err := x509.MarshalPKCS8PrivateKey(pair.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	privateFile := write("key.pem", pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: private}))
	raw, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { raw.Close() })

	cfg = profile.gatewayCanaryConfig("test-canary")
	cfg["platform_url"], cfg["upstream"] = env.PlatformURL(), "http://"+env.FixtureAddr
	cfg["producer_token_file"], cfg["spool_key_file"] = write("producer.token", []byte(credential.Token)), key
	cfg["state_dir"] = filepath.Join(dir, "state")
	delete(cfg, "probe_key_file")
	listener := cfg["listeners"].([]any)[0].(map[string]any)
	listener["listen"] = raw.Addr().String()
	tlsConfig := listener["tls"].(map[string]any)
	tlsConfig["cert_file"], tlsConfig["key_file"] = cert, privateFile
	runtime, err := gateway.LoadConfig(write("canary.json", renderJSON(cfg)))
	if err != nil {
		t.Fatal(err)
	}
	g, err := gateway.Open(runtime, gateway.Options{})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() { done <- g.Serve(ctx, raw) }()
	defer func() {
		cancel()
		if err := <-done; err != nil {
			t.Error(err)
		}
		if err := g.Close(); err != nil {
			t.Error(err)
		}
	}()
	resp, err := client.Get("https://" + raw.Addr().String() + "/")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	id := resp.Header.Get("Sentry-Request-Id")
	if resp.StatusCode >= 500 || resp.TLS == nil || resp.TLS.Version != tls.VersionTLS13 || !contract.ValidID("rq", id) {
		t.Fatalf("direct canary failed real TLS exchange: %d, request %q", resp.StatusCode, id)
	}
	deadline := time.Now().Add(6 * time.Second)
	for {
		var receipt contract.TransactionView
		err = env.Client("reader").Do(t.Context(), http.MethodGet,
			"/v1/transactions/"+id+"?target="+testenv.Target, nil, &receipt)
		if err == nil && receipt.RequestID == id && receipt.State == "final" && contract.ValidEvidenceID(receipt.FinalEvidenceID) {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("direct canary did not commit actual final evidence: %v", err)
		}
		time.Sleep(50 * time.Millisecond)
	}
	if current := profile.GatewayConfig(); current["tls_channel_binding"] != true || sha256Hex(renderJSON(current)) != before {
		t.Fatal("canary changed the bound production listener configuration")
	}
}
