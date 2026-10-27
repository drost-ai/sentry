package gateway_test

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"net/http"
	"testing"
	"time"

	"github.com/drost-ai/sentry/internal/contract"
	"github.com/drost-ai/sentry/internal/gateway"
	"github.com/drost-ai/sentry/internal/testenv"
)

func sha(b []byte) string {
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}

var client = &http.Client{Timeout: 60 * time.Second, Transport: &http.Transport{Proxy: nil, DisableCompression: true}}

func TestRealTrafficProducesVerifiedEncryptedEvidence(t *testing.T) {
	env := testenv.Start(t, testenv.Options{})
	payload := make([]byte, 1<<20+13)
	rand.Read(payload)
	payload[0], payload[1] = 0, 0xff
	req, _ := http.NewRequest("POST", env.GatewayURL()+"/upload", bytes.NewReader(payload))
	req.Header.Set("Content-Type", "application/octet-stream")
	req.Header.Set("X-Fixture-Marker", "upload-1")
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	respBody, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Fatalf("status %d", resp.StatusCode)
	}
	if got := env.Received("upload-1"); len(got) != 1 || got[0].BodyBytes != int64(len(payload)) {
		t.Fatalf("fixture received %+v", got)
	}
	ids := env.WaitObservations(1, 10*time.Second)
	rec, _, err := env.Store().RawRecord(ids[0])
	if err != nil {
		t.Fatal(err)
	}
	h := rec.HTTP
	if rec.Completeness.Status != contract.CompletenessComplete {
		t.Fatalf("completeness %+v", rec.Completeness)
	}
	if h.Request.Body.Received != int64(len(payload)) || h.Request.Body.Forwarded != int64(len(payload)) || h.Request.Body.Retained != int64(len(payload)) || h.Request.Body.SHA256 != sha(payload) {
		t.Fatalf("request accounting %+v", h.Request.Body)
	}
	if h.Response.Status != 200 || h.Response.Origin != contract.OriginUpstream || h.Response.Body.SHA256 != sha(respBody) {
		t.Fatalf("response %+v", h.Response)
	}
	if !bytes.Equal(env.Body(ids[0], contract.PartRequestBody), payload) || !bytes.Equal(env.Body(ids[0], contract.PartResponseBody), respBody) {
		t.Fatal("stored bodies differ from the bytes on the wire")
	}
	if err := env.Store().VerifyRecord(ids[0]); err != nil {
		t.Fatal(err)
	}
	obs, _, _ := env.Store().Observation(ids[0])
	if v := contract.ValidateDocument(obs); len(v) > 0 {
		t.Fatalf("observation schema: %v", v)
	}
	archived := obs.Durability.Archive == contract.ArchivePending || obs.Durability.Archive == contract.ArchiveCommitted
	if obs.Durability.State != contract.DurabilityLocalDurable || (env.PlatformCfg.Archive == nil && obs.Durability.Archive != contract.ArchiveLocalOnly) || (env.PlatformCfg.Archive != nil && !archived) {
		t.Fatalf("durability %+v", obs.Durability)
	}
}

func TestGatewayConfigRejectsUnsupportedProfiles(t *testing.T) {
	base := func() *gateway.Config {
		return &gateway.Config{Format: gateway.ConfigFormat, Installation: "local-test", Target: "demo-web", Producer: "gw-1",
			Listen: "127.0.0.1:18443", Upstream: "http://127.0.0.1:18081", PlatformURL: "http://127.0.0.1:18080", StateDir: "s",
			SpoolKeyFile: "k", ProducerTokenFile: "t", CaptureFailurePolicy: contract.CaptureAvailabilityPreferred}
	}
	if err := base().Validate(); err != nil {
		t.Fatalf("valid config rejected: %v", err)
	}
	for name, mutate := range map[string]func(*gateway.Config){
		"trusted proxies":      func(c *gateway.Config) { c.TrustedProxies = []string{"10.0.0.0/8"} },
		"public listen":        func(c *gateway.Config) { c.Listen = "0.0.0.0:18443" },
		"privileged port":      func(c *gateway.Config) { c.Listen = "127.0.0.1:443" },
		"remote upstream":      func(c *gateway.Config) { c.Upstream = "http://192.0.2.10:80" },
		"upstream with path":   func(c *gateway.Config) { c.Upstream = "http://127.0.0.1:18081/app" },
		"upstream credentials": func(c *gateway.Config) { c.Upstream = "http://user:pw@127.0.0.1:18081" },
		"unknown policy":       func(c *gateway.Config) { c.CaptureFailurePolicy = "best_effort" },
		"bad target":           func(c *gateway.Config) { c.Target = "../x" },
	} {
		c := base()
		mutate(c)
		if err := c.Validate(); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestGatewayForwardsQueryExactly(t *testing.T) {
	env := testenv.Start(t, testenv.Options{})
	for _, raw := range []string{"host=127.0.0.1;id", "a=%zz&b=1", "q=x+y&q=%41"} {
		req, _ := http.NewRequest("GET", env.GatewayURL()+"/api/search?"+raw, nil)
		req.Header.Set("X-Fixture-Marker", "q-"+raw)
		resp, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		got := env.Received("q-" + raw)
		if len(got) != 1 || got[0].RawQuery != raw {
			t.Fatalf("upstream received query %+v, client sent %q", got, raw)
		}
	}
}
