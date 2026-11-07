package q01bench

import (
	"io"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestGeneratorShortDrainBoundsDeliveryHTTPAndFinalHistory(t *testing.T) {
	cfg, err := loadConfig()
	if err != nil {
		t.Fatal(err)
	}
	b := newBench(t, t.TempDir(), cfg)
	var requests atomic.Int64
	release := make(chan struct{})
	var releaseOnce sync.Once
	blocked := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.Copy(io.Discard, r.Body)
		r.Body.Close()
		requests.Add(1)
		select {
		case <-r.Context().Done():
		case <-release:
		}
	}))
	defer func() { releaseOnce.Do(func() { close(release) }); blocked.Close() }()
	ledger, err := openLedger(t.TempDir() + "/drain.jsonl")
	if err != nil {
		t.Fatal(err)
	}
	defer ledger.close()
	g := &gen{cfg: b.gcfg, led: ledger, client: &http.Client{Timeout: 15 * time.Second}}
	g.cfg.PlatformURL, g.cfg.GatewayURL = blocked.URL, blocked.URL
	g.cfg.Load = load{SensorPerSecond: 40, HTTPPerSecond: 10, HTTPBytes: 128, HTTPMode: modeExchange}
	g.cfg.History, g.cfg.DrainSeconds = true, 3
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
		releaseOnce.Do(func() { close(release) })
		blocked.CloseClientConnections()
		select {
		case <-done:
		case <-time.After(20 * time.Second):
			t.Error("failed to stop generator after drain test")
		}
	}()
	until := time.Now().Add(5 * time.Second)
	for time.Now().Before(until) && (requests.Load() < 3 || g.outboxes[0].Stats().Pending[g.cfg.Target] == 0 || g.outboxes[1].Stats().Pending[g.cfg.Target] == 0) {
		time.Sleep(10 * time.Millisecond)
	}
	if requests.Load() < 3 || g.seq[0].Load() == 0 || g.seq[1].Load() == 0 {
		t.Fatal("test did not establish in-flight delivery and HTTP")
	}
	started := time.Now()
	once.Do(func() { close(stop) })
	select {
	case <-done:
	case <-time.After(4 * time.Second):
		t.Fatal("short parent drain left delivery/history/HTTP running")
	}
	if elapsed := time.Since(started); elapsed > 3500*time.Millisecond {
		t.Fatalf("drain exceeded total3s plus scheduling allowance: %s", elapsed)
	}
	if g.httpErrs.Load() == 0 || g.validateHistoryFinal() == nil {
		t.Fatal("cancelled HTTP or unacknowledged evidence reported successful")
	}
	for _, sp := range g.outboxes {
		st := sp.Stats()
		if st.Pending[g.cfg.Target] == 0 || st.Rejected != 0 || st.Quarantined != 0 || st.Notices != 0 {
			t.Fatal("deadline discarded evidence or fabricated loss", st)
		}
	}
}
