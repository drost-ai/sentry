package q01bench

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/drost-ai/sentry/internal/contract"
)

// Real API journey: transient storage pressure must keep source identities
// pending; recovery must close their actual prefix without declaring loss.
func TestGeneratorDurableOutboxRecoversTransientAPIRefusal(t *testing.T) {
	cfg, err := loadConfig()
	if err != nil {
		t.Fatal(err)
	}
	b := newBench(t, t.TempDir(), cfg)
	upstream, err := url.Parse(b.env.PlatformURL())
	if err != nil {
		t.Fatal(err)
	}
	var admit atomic.Bool
	var refusals atomic.Uint64
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/v1/sensor-producer/record-batches") && !admit.Load() {
			refusals.Add(1)
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusServiceUnavailable)
			json.NewEncoder(w).Encode(contract.ErrorBody{Error: contract.ErrorDetail{Code: contract.ErrUnavailable, Message: "injected transient group capacity pressure"}})
			return
		}
		request := r.Clone(r.Context())
		request.RequestURI = ""
		request.URL.Scheme = upstream.Scheme
		request.URL.Host = upstream.Host
		response, err := http.DefaultTransport.RoundTrip(request)
		if err != nil {
			http.Error(w, "upstream unavailable", http.StatusBadGateway)
			return
		}
		defer response.Body.Close()
		for k, values := range response.Header {
			for _, v := range values {
				w.Header().Add(k, v)
			}
		}
		w.WriteHeader(response.StatusCode)
		io.Copy(w, response.Body)
	}))
	defer proxy.Close()
	ledger, err := openLedger(t.TempDir() + "/retry-journey.jsonl")
	if err != nil {
		t.Fatal(err)
	}
	defer ledger.close()
	g := &gen{cfg: b.gcfg, led: ledger, client: &http.Client{Timeout: 3 * time.Second}}
	g.cfg.PlatformURL = proxy.URL
	g.cfg.Load = load{SensorPerSecond: 40}
	g.cfg.History = true
	g.cfg.DrainSeconds = 10
	if err := g.openDurableOutboxes(); err != nil {
		t.Fatal(err)
	}
	defer func() {
		for _, sp := range g.outboxes {
			if sp != nil {
				sp.Close()
			}
		}
	}()
	stop := make(chan struct{})
	done := g.run(stop)
	var once sync.Once
	defer func() {
		once.Do(func() { close(stop) })
		select {
		case <-done:
		case <-time.After(15 * time.Second):
			t.Error("generator did not stop")
		}
	}()
	until := time.Now().Add(5 * time.Second)
	for (refusals.Load() < 2 || g.outboxes[0].Stats().Pending[g.cfg.Target] == 0 || g.outboxes[1].Stats().Pending[g.cfg.Target] == 0) && time.Now().Before(until) {
		time.Sleep(10 * time.Millisecond)
	}
	if refusals.Load() < 2 {
		t.Fatal("storage pressure not exercised")
	}
	for p := range producers {
		if g.seq[p].Load() == 0 || g.terminal[p].Load() != 0 {
			t.Fatalf("refused source%d seq%d terminal%d", p, g.seq[p].Load(), g.terminal[p].Load())
		}
		if g.outboxes[p].Stats().Pending[g.cfg.Target] == 0 {
			t.Fatal("refused records discarded")
		}
	}
	admit.Store(true)
	once.Do(func() { close(stop) })
	select {
	case <-done:
	case <-time.After(15 * time.Second):
		t.Fatal("recovery did not drain")
	}
	if err := g.validateHistoryFinal(); err != nil {
		t.Fatal(err)
	}
	for p := range producers {
		if g.outboxes[p].Stats().Pending[g.cfg.Target] != 0 || g.settled[p].Load() != g.seq[p].Load() {
			t.Fatalf("source%d retained a hole seq%d settled%d", p, g.seq[p].Load(), g.settled[p].Load())
		}
	}
	if g.failed.Load() != 0 || g.deliveryRetries.Load() == 0 {
		t.Fatalf("retries classified as lost evidence failed%d retries%d", g.failed.Load(), g.deliveryRetries.Load())
	}
}
