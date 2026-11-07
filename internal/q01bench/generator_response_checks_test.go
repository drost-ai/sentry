package q01bench

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
)

func TestGeneratorTruncatedHTTPResponseIsFailedAfterHeaders(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Sentry-Request-Id", "request-marker-for-read-failure")
		w.Header().Set("Content-Length", "10")
		w.WriteHeader(http.StatusOK)
		w.Write([]byte("abc"))
	}))
	defer server.Close()
	path := filepath.Join(t.TempDir(), "ledger.jsonl")
	ledger, err := openLedger(path)
	if err != nil {
		t.Fatal(err)
	}
	g := &gen{cfg: genConfig{GatewayURL: server.URL, Load: load{HTTPMode: modeExchange}}, led: ledger, client: server.Client()}
	g.request(1, 128)
	if err := ledger.close(); err != nil {
		t.Fatal(err)
	}
	if g.httpErrs.Load() != 1 || g.httpSent.Load() != 0 {
		t.Fatal("headers were mistaken for a completely consumed response", g.httpErrs.Load(), g.httpSent.Load())
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var line ledgerLine
	if err := json.Unmarshal(raw, &line); err != nil {
		t.Fatal(err)
	}
	if line.S != http.StatusOK || line.ID != "request-marker-for-read-failure" || line.E == "" {
		t.Fatal("failed response lost its identity/status/error accounting", line)
	}
}
