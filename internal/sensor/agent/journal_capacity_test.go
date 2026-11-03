package agent

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/drost-ai/sentry/internal/apiclient"
	"github.com/drost-ai/sentry/internal/contract"
	"github.com/drost-ai/sentry/internal/seal"
	"github.com/drost-ai/sentry/internal/sensor/spool"
)

func TestSensorDeliveryShrinksCapacityRefusedBatchWithoutRejectingRecords(t *testing.T) {
	dir := t.TempDir()
	key := filepath.Join(dir, "spool.key")
	if _, err := seal.GenerateKeyFile(key, "sensor-spool"); err != nil {
		t.Fatal(err)
	}
	sp, err := spool.Open(spool.Options{Dir: filepath.Join(dir, "spool"), KeyFile: key, Installation: "inst", Producers: map[string]string{"demo": "sns-a"}})
	if err != nil {
		t.Fatal(err)
	}
	defer sp.Close()
	tg := &target{cfg: TargetConfig{Target: "demo"}, producer: "sns-a", wake: make(chan struct{}, 1), planes: map[string]bool{contract.PlaneProcess: true}}
	a := &Agent{cfg: &Config{}, sp: sp, clock: time.Now, log: slog.New(slog.NewTextHandler(io.Discard, nil)), cluster: contract.ClusterIncarnation("ca", kubeSystem), nodeUID: nodeUID, counterEpoch: "epoch00000000001", stats: map[string]*planeStats{contract.PlaneProcess: {}}, sourceState: map[string]string{}, sourceWhy: map[string]string{}}
	records := []*contract.SensorRecord{}
	for i := 0; i < 12; i++ {
		records = append(records, a.heartbeat(tg, time.Now()))
	}
	if _, err := sp.Commit(records, nil); err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	seen := map[uint64]bool{}
	refused := 0
	largest := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var batch struct {
			Records []contract.SensorRecord `json:"records"`
		}
		if err := json.NewDecoder(r.Body).Decode(&batch); err != nil {
			t.Error(err)
			w.WriteHeader(400)
			return
		}
		mu.Lock()
		defer mu.Unlock()
		largest = max(largest, len(batch.Records))
		if len(batch.Records) > 2 {
			refused++
			w.WriteHeader(503)
			json.NewEncoder(w).Encode(contract.ErrorBody{Error: contract.ErrorDetail{Code: contract.ErrUnavailable, Message: "retry with a smaller batch", Details: map[string]string{"reason": "journal_capacity"}}})
			return
		}
		receipt := contract.ProducerBatchReceipt{}
		for _, rec := range batch.Records {
			seen[rec.Identity.Sequence] = true
			receipt.Results = append(receipt.Results, contract.BatchResult{Status: contract.BatchCommitted})
		}
		json.NewEncoder(w).Encode(receipt)
	}))
	defer srv.Close()
	tg.client.Store(apiclient.New(srv.URL, "test", nil))
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); a.deliver(ctx, tg) }()
	defer func() { cancel(); <-done }()
	deadline := time.Now().Add(20 * time.Second)
	for time.Now().Before(deadline) {
		pending, err := sp.PendingWindow("demo", 100, 1<<20)
		if err != nil {
			t.Fatal(err)
		}
		if len(pending) == 0 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	cancel()
	<-done
	mu.Lock()
	defer mu.Unlock()
	if len(seen) != 12 || refused < 2 || largest != 12 {
		t.Fatalf("delivery did not shrink and account for every record: seen=%d refused=%d largest=%d", len(seen), refused, largest)
	}
	if len(a.gaps) != 0 {
		t.Fatalf("retryable refusal produced a permanent loss: %+v", a.gaps)
	}
}
