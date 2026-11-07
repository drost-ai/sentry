package q01bench

import (
	"net/http"
	"strings"
	"testing"
	"time"
)

func TestGeneratorOutboxOverflowFailsWithoutInventingSequenceLoss(t *testing.T) {
	cfg, err := loadConfig()
	if err != nil {
		t.Fatal(err)
	}
	b := newBench(t, t.TempDir(), cfg)
	ledger, err := openLedger(t.TempDir() + "/overflow.jsonl")
	if err != nil {
		t.Fatal(err)
	}
	defer ledger.close()
	g := &gen{cfg: b.gcfg, led: ledger, client: &http.Client{Timeout: time.Second}}
	g.cfg.Load = load{SensorPerSecond: 40}
	g.cfg.History = false
	g.cfg.DrainSeconds = 3
	for i := range g.cfg.Outboxes {
		g.cfg.Outboxes[i].MaxBytes = 1024
	}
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
	defer close(stop)
	done := g.run(stop)
	select {
	case <-done:
	case <-time.After(8 * time.Second):
		t.Fatal("overflow silently blocked offering instead of failing")
	}
	if message := g.fatalMessage(); message == "" || !strings.Contains(message, "full") {
		t.Fatalf("overflow failure missing: %q", message)
	}
	if err := g.validateHistoryFinal(); err == nil {
		t.Fatal("overflow accepted as a qualified workload")
	}
	if g.failed.Load() == 0 {
		t.Fatal("overflowed offers disappeared from failure count")
	}
	for p, sp := range g.outboxes {
		through, err := generatorThrough(sp)
		if err != nil {
			t.Fatal(err)
		}
		if through != 0 || g.seq[p].Load() != 0 {
			t.Fatalf("failed capture advanced allocation source%d: durable%d generator%d", p, through, g.seq[p].Load())
		}
		stats := sp.Stats()
		if stats.Rejected != 0 || stats.Quarantined != 0 || stats.Notices != 0 {
			t.Fatalf("overflow fabricated a loss declaration: %+v", stats)
		}
	}
}
