package localctl

import (
	"bytes"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/drost-ai/sentry/internal/contract"
	"github.com/drost-ai/sentry/internal/gateway"
	"github.com/drost-ai/sentry/internal/seal"
)

func TestRenderedReferenceGatewaySealsDefaultV2ReplyBeforeWireCompletion(t *testing.T) {
	for _, h2 := range []bool{false, true} {
		name := "HTTP1"
		if h2 {
			name = "HTTP2"
		}
		t.Run(name, func(t *testing.T) {
			p, err := referenceCustomerProfile(t, nil)
			if err != nil {
				t.Fatal(err)
			}
			rendered := p.GatewayConfig()
			if rendered["format"] != gateway.ConfigFormatV2 || rendered["live"] != nil {
				t.Fatal("expected the installed reference gateway's unset v2 live option")
			}
			data, err := json.Marshal(rendered)
			if err != nil {
				t.Fatal(err)
			}
			var cfg gateway.Config
			if err := json.Unmarshal(data, &cfg); err != nil {
				t.Fatal(err)
			}
			body := bytes.Repeat([]byte("b"), 4096)
			upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				io.Copy(io.Discard, r.Body)
				w.Header().Set("Content-Length", "4096")
				w.WriteHeader(http.StatusOK)
				w.Write(body)
			}))
			defer upstream.Close()
			// Keep renderer-selected format, live option and capture
			// policy. Replace only the local endpoint and dependency
			// paths of this disposable single-handler fixture.
			root := t.TempDir()
			cfg.SetDir(root)
			cfg.Upstream, cfg.PlatformURL = upstream.URL, "http://127.0.0.1:1"
			cfg.StateDir, cfg.SpoolKeyFile, cfg.ProducerTokenFile = "spool", "key", "producer-token"
			cfg.ExecutorTokenFile, cfg.ProbeKeyFile = "", ""
			cfg.Listeners = []gateway.ListenerConfig{{ID: "edge", Kind: contract.ListenerDirect, Listen: "127.0.0.1:18000"}}
			if _, err = seal.GenerateKeyFile(cfg.Path(cfg.SpoolKeyFile), "test"); err != nil {
				t.Fatal(err)
			}
			if err = os.WriteFile(filepath.Join(root, "producer-token"), []byte("synthetic-fixture-token\n"), 0600); err != nil {
				t.Fatal(err)
			}
			if err = cfg.Validate(); err != nil {
				t.Fatal(err)
			}
			g, err := gateway.Open(&cfg, gateway.Options{Logger: slog.New(slog.NewTextHandler(io.Discard, nil))})
			if err != nil {
				t.Fatal(err)
			}
			defer g.Close()
			entered, allow := make(chan struct{}), make(chan struct{})
			var release sync.Once
			unblock := func() { release.Do(func() { close(allow) }) }
			validate := g.Spool.SelfCheck
			var stopOnce sync.Once
			g.Spool.SelfCheck = func(rec *contract.ProducerRecord) {
				validate(rec)
				if rec.Kind == contract.KindHTTPTransaction && rec.HTTP.Stage != contract.StageOpen {
					stopOnce.Do(func() { close(entered) })
					<-allow
				}
			}
			server := httptest.NewUnstartedServer(g.Handler())
			server.EnableHTTP2 = h2
			if h2 {
				server.StartTLS()
			} else {
				server.Start()
			}
			defer func() { unblock(); server.Close() }()
			client := server.Client()
			client.Timeout = 5 * time.Second
			reply, err := client.Post(server.URL, "application/octet-stream", bytes.NewReader(body))
			if err != nil {
				t.Fatal(err)
			}
			defer reply.Body.Close()
			if reply.StatusCode != 200 || (reply.ProtoMajor == 2) != h2 {
				t.Fatalf("wrong gateway response %d %s", reply.StatusCode, reply.Proto)
			}
			got := make([]byte, len(body))
			if _, err = io.ReadFull(reply.Body, got); err != nil || !bytes.Equal(got, body) {
				t.Fatalf("wire payload: %v", err)
			}
			select {
			case <-entered:
			case <-time.After(time.Second):
				t.Fatal("not blocked in the real spool before commit")
			}
			finished := make(chan error, 1)
			go func() { _, err := io.Copy(io.Discard, reply.Body); finished <- err }()
			select {
			case err := <-finished:
				t.Fatalf("rendered v2 wire completed before seal: %v", err)
			case <-time.After(100 * time.Millisecond):
			}
			unblock()
			select {
			case err := <-finished:
				if err != nil {
					t.Fatal(err)
				}
			case <-time.After(time.Second):
				t.Fatal("no successful completion after seal")
			}
			result, err := g.Spool.NextPending(0)
			if err != nil || result == nil || result.Record.Completeness.Status != contract.CompletenessComplete ||
				result.Record.HTTP.Response.Body.Forwarded != 4096 {
				t.Fatalf("missing complete committed capture: %v", err)
			}
		})
	}
}
