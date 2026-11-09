package q01bench

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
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

func TestGeneratorCountsEveryCompleteReferenceResponseBody(t *testing.T) {
	for _, n := range []int{4095, 4096, 4097} {
		t.Run(fmt.Sprint(n), func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				io.Copy(io.Discard, r.Body)
				w.Header().Set("Sentry-Request-Id", "complete-exchange-check")
				w.Write(bytes.Repeat([]byte("x"), n))
			}))
			defer server.Close()
			path := filepath.Join(t.TempDir(), "ledger.jsonl")
			led, err := openLedger(path)
			if err != nil {
				t.Fatal(err)
			}
			g := &gen{cfg: genConfig{GatewayURL: server.URL, Load: load{HTTPMode: modeExchange}}, led: led, client: server.Client()}
			g.request(1, 4096)
			if err := led.close(); err != nil {
				t.Fatal(err)
			}
			raw, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			var line ledgerLine
			if err := json.Unmarshal(raw, &line); err != nil {
				t.Fatal(err)
			}
			if line.RequestBytes != 4096 || line.ResponseBytes != int64(n) {
				t.Fatal("request/response bytes not recorded", line)
			}
			if n == 4096 {
				if line.E != "" || g.httpSent.Load() != 1 {
					t.Fatal("complete exchange refused", line)
				}
			} else if line.E == "" || g.httpErrs.Load() != 1 {
				t.Fatal("wrong-size200 response counted as complete4KiB exchange", line)
			}
		})
	}
}
