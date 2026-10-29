package platform_test

import (
	"crypto/tls"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"

	"github.com/drost-ai/sentry/internal/platform"
	"github.com/drost-ai/sentry/internal/testenv"
)

// E04: with client_auth require on the client path, the verification
// prober presents the configured client certificate; without one the
// listener refuses it, so no control could be verified.
func TestProbeClientPresentsTheConfiguredCertificate(t *testing.T) {
	dir := t.TempDir()
	pki := testenv.NewPKI(t, filepath.Join(dir, "pki"))
	server, err := tls.LoadX509KeyPair(pki.ServerCert, pki.ServerKey)
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, r.TLS.PeerCertificates[0].Subject.CommonName)
	}))
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{server}, ClientCAs: pki.Pool, ClientAuth: tls.RequireAndVerifyClientCert}
	srv.StartTLS()
	defer srv.Close()
	get := func(cfg *platform.Config) error {
		cfg.SetDir(dir)
		c, err := platform.ProbeHTTPClient(cfg)
		if err != nil {
			return err
		}
		resp, err := c.Get(srv.URL)
		if err == nil {
			resp.Body.Close()
		}
		return err
	}
	if err := get(&platform.Config{ProbeCAFile: pki.CAFile}); err == nil {
		t.Fatal("a probe without a client certificate was accepted by a listener that requires one")
	}
	if err := get(&platform.Config{ProbeCAFile: pki.CAFile, ProbeClientCertFile: pki.ClientCert, ProbeClientKeyFile: pki.ClientKey}); err != nil {
		t.Fatalf("probe with the configured client certificate: %v", err)
	}
	if err := get(&platform.Config{ProbeCAFile: pki.CAFile, ProbeClientCertFile: pki.ClientCert, ProbeClientKeyFile: pki.ServerKey}); err == nil {
		t.Fatal("a mismatched probe client key loaded")
	}
	if c, err := platform.ProbeHTTPClient(&platform.Config{}); c != nil || err != nil {
		t.Fatal("no probe CA or certificate must leave the verifier's default client")
	}
}
