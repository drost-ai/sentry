package q01bench

import (
	"context"
	"os"
	"os/exec"
	"testing"
	"time"

	"github.com/drost-ai/sentry/internal/apiclient"
	"github.com/drost-ai/sentry/internal/contract"
)

func receiptFixture() ([]contract.SensorRecord, contract.ProducerBatchReceipt) {
	var records []contract.SensorRecord
	var receipt contract.ProducerBatchReceipt
	for i := uint64(1); i <= 3; i++ {
		r := contract.SensorRecord{Identity: contract.EvidenceIdentity{Installation: "fixture", Target: "target", Producer: "source", Epoch: epoch, Sequence: i}}
		records = append(records, r)
		receipt.Results = append(receipt.Results, contract.BatchResult{Index: int(i - 1), Status: contract.BatchCommitted, Receipt: &contract.RecordReceipt{EvidenceID: r.Identity.EvidenceID(), JournalSeq: i, LocalDurableAt: time.Now().UTC()}})
	}
	return records, receipt
}
func TestAcknowledgedPrefixNeverCrossesAHole(t *testing.T) {
	records, receipt := receiptFixture()
	if got, err := acknowledgedPrefix(0, records, receipt); err != nil || got != 3 {
		t.Fatal(got, err)
	}
	receipt.Results[1].Status = contract.BatchRejected
	receipt.Results[1].Receipt = nil
	if got, err := acknowledgedPrefix(0, records, receipt); err != nil || got != 1 {
		t.Fatalf("rejection was skipped: %d %v", got, err)
	}
	later := []contract.SensorRecord{records[2]}
	rr := contract.ProducerBatchReceipt{Results: []contract.BatchResult{receipt.Results[2]}}
	rr.Results[0].Index = 0
	if got, err := acknowledgedPrefix(1, later, rr); err != nil || got != 1 {
		t.Fatalf("sequence gap was skipped: %d %v", got, err)
	}
}
func TestMalformedReceiptsCannotAuthorizeSettlement(t *testing.T) {
	for _, kind := range []string{"missing", "duplicate-index", "wrong-identity", "not-durable"} {
		t.Run(kind, func(t *testing.T) {
			records, receipt := receiptFixture()
			switch kind {
			case "missing":
				receipt.Results = receipt.Results[:2]
			case "duplicate-index":
				receipt.Results[1].Index = 0
			case "wrong-identity":
				receipt.Results[0].Receipt.EvidenceID = records[1].Identity.EvidenceID()
			case "not-durable":
				receipt.Results[0].Receipt.LocalDurableAt = time.Time{}
			}
			if _, err := acknowledgedPrefix(0, records, receipt); err == nil {
				t.Fatal("invalid receipt advanced the source prefix")
			}
		})
	}
}
func TestFixtureDoesNotDeclareMissingAcknowledgmentsAsLost(t *testing.T) {
	cfg, err := loadConfig()
	if err != nil {
		t.Fatal(err)
	}
	b := newBench(t, t.TempDir(), cfg)
	g := &gen{cfg: b.gcfg}
	g.cfg.History = true
	g.seq[0].Store(1)
	g.terminal[0].Store(1)
	done := make(chan struct{})
	close(done)
	g.maintainHistory(0, done)
	if !g.historyBroken.Load() {
		t.Fatal("a missing record was explained away")
	}
	var state contract.ProducerState
	if err := apiclient.New(g.cfg.PlatformURL, g.cfg.Tokens[0], nil).Do(context.Background(), "GET", "/v1/sensor-producer/state", nil, &state); err != nil {
		t.Fatal(err)
	}
	if len(state.Epochs) != 1 || state.Epochs[0].ReplayFloor != 0 {
		t.Fatalf("fixture declared unverified loss: %+v", state.Epochs)
	}
}
func TestGeneratorExitProbe(t *testing.T) {
	if os.Getenv("SENTRY_Q01_EXIT_PROBE") == "1" {
		os.Exit(7)
	}
	t.Skip("subprocess helper")
}
func TestGeneratorFailureIsReturnedByStopLoad(t *testing.T) {
	cmd := exec.Command(os.Args[0], "-test.run=^TestGeneratorExitProbe$", "-test.count=1")
	cmd.Env = append(os.Environ(), "SENTRY_Q01_EXIT_PROBE=1")
	input, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	b := &bench{t: t, proc: cmd, stdin: input}
	if err := b.stopLoad(5 * time.Second); err == nil {
		t.Fatal("failed generator exit was ignored")
	}
}

func TestGeneratorHistoryClosesItsActualAcknowledgedPrefix(t *testing.T) {
	cfg, err := loadConfig()
	if err != nil {
		t.Fatal(err)
	}
	b := newBench(t, t.TempDir(), cfg)
	ledger, err := openLedger(t.TempDir() + "/generator.jsonl")
	if err != nil {
		t.Fatal(err)
	}
	defer ledger.close()
	g := &gen{cfg: b.gcfg, led: ledger}
	if err := g.openDurableOutboxes(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		for _, sp := range g.outboxes {
			if sp != nil {
				sp.Close()
			}
		}
	})
	g.cfg.History = true
	g.cfg.Load = load{SensorPerSecond: 20}
	stop := make(chan struct{})
	done := g.run(stop)
	time.Sleep(2200 * time.Millisecond)
	close(stop)
	select {
	case <-done:
	case <-time.After(15 * time.Second):
		t.Fatal("history did not finish")
	}
	if err := g.validateHistoryFinal(); err != nil {
		t.Fatal(err)
	}
	if g.sent.Load() == 0 || g.failed.Load() != 0 {
		t.Fatalf("delivery sent=%d failed=%d", g.sent.Load(), g.failed.Load())
	}
	for p := range producers {
		if g.terminal[p].Load() == 0 || g.terminal[p].Load() != g.settled[p].Load() {
			t.Fatal("incomplete terminal prefix")
		}
	}
}

func TestMetadataFixtureIsExplicitAndKeepsAccountingHistory(t *testing.T) {
	t.Setenv("SENTRY_Q01_METADATA", "0")
	cfg, err := loadConfig()
	if err != nil || cfg.Metadata {
		t.Fatal("metadata must be opt-in", err)
	}
	t.Setenv("SENTRY_Q01_METADATA", "1")
	cfg, err = loadConfig()
	if err != nil || !cfg.Metadata {
		t.Fatal("metadata opt-in", err)
	}
	t.Setenv("SENTRY_Q01_POST_READ", "3600")
	if _, err = loadConfig(); err == nil {
		t.Fatal("fixture allowed its observations to age beyond the accounting horizon")
	}
}
