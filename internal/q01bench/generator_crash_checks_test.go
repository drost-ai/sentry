package q01bench

import (
	"bufio"
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/drost-ai/sentry/internal/contract"
)

func TestGeneratorProcessCrashRecoversCapturedOffersAndLostReceipts(t *testing.T) {
	cfg, err := loadConfig()
	if err != nil {
		t.Fatal(err)
	}
	b := newBench(t, t.TempDir(), cfg)
	upstream, err := url.Parse(b.env.PlatformURL())
	if err != nil {
		t.Fatal(err)
	}
	var admit, committed atomic.Bool
	var duplicates atomic.Int64
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		batch := strings.HasSuffix(r.URL.Path, "/v1/sensor-producer/record-batches")
		loseReply := batch && !admit.Load() && committed.CompareAndSwap(false, true)
		if batch && !admit.Load() && !loseReply {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusServiceUnavailable)
			json.NewEncoder(w).Encode(contract.ErrorBody{Error: contract.ErrorDetail{Code: contract.ErrUnavailable}})
			return
		}
		request := r.Clone(r.Context())
		request.RequestURI = ""
		request.URL.Scheme, request.URL.Host = upstream.Scheme, upstream.Host
		response, err := http.DefaultTransport.RoundTrip(request)
		if err != nil {
			http.Error(w, "upstream unavailable", http.StatusBadGateway)
			return
		}
		defer response.Body.Close()
		body, err := io.ReadAll(response.Body)
		if err != nil {
			http.Error(w, "upstream body unavailable", http.StatusBadGateway)
			return
		}
		if batch && response.StatusCode == http.StatusOK {
			var receipt contract.ProducerBatchReceipt
			if json.Unmarshal(body, &receipt) == nil {
				for _, result := range receipt.Results {
					if result.Status == contract.BatchDuplicate {
						duplicates.Add(1)
					}
				}
			}
		}
		if loseReply {
			// The platform committed; the generator never sees its receipt.
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		for k, values := range response.Header {
			for _, value := range values {
				w.Header().Add(k, value)
			}
		}
		w.WriteHeader(response.StatusCode)
		w.Write(body)
	}))
	defer proxy.Close()
	gc := b.gcfg
	gc.PlatformURL, gc.Load, gc.History, gc.DrainSeconds = proxy.URL, load{SensorPerSecond: 40}, true, 15
	gc.Ledger = filepath.Join(t.TempDir(), "killed.jsonl")
	raw, _ := json.Marshal(gc)
	cmd := exec.Command(os.Args[0], "-test.run=^TestQ01Generator$", "-test.count=1")
	cmd.Env = append(os.Environ(), "SENTRY_Q01_GEN="+string(raw), "SENTRY_Q01_BENCH=")
	input, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	defer input.Close()
	output, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { cmd.Process.Kill() }()
	states := make(chan genStats, 32)
	readDone := make(chan struct{})
	go func() {
		defer close(readDone)
		scanner := bufio.NewScanner(output)
		for scanner.Scan() {
			var state genStats
			if json.Unmarshal(scanner.Bytes(), &state) == nil {
				states <- state
			}
		}
	}()
	ready := false
	timer := time.NewTimer(10 * time.Second)
	defer timer.Stop()
	for !ready {
		select {
		case state := <-states:
			ready = len(state.PendingRecords) == producers && state.PendingRecords[0] > 0 && state.PendingRecords[1] > 0 && state.DeliveryRetries > 0
		case <-readDone:
			cmd.Wait()
			t.Fatalf("generator exited before capture: %s", stderr.String())
		case <-timer.C:
			cmd.Process.Kill()
			cmd.Wait()
			<-readDone
			t.Fatalf("generator did not retain refused offers: %s", stderr.String())
		}
	}
	if err := cmd.Process.Kill(); err != nil {
		t.Fatal(err)
	}
	if err := cmd.Wait(); err == nil {
		t.Fatal("test did not crash the process")
	}
	<-readDone

	// Inspect only after process death. Capture and allocation must have
	// survived together; no graceful Close or ledger flush happened.
	var expected uint64
	for p := range producers {
		sp, err := gc.openOutbox(p)
		if err != nil {
			t.Fatal(err)
		}
		through, err := generatorThrough(sp)
		if err != nil {
			sp.Close()
			t.Fatal(err)
		}
		pending, err := sp.PendingWindow(gc.Target, 10000, int(generatorOutboxBytes))
		if err != nil || uint64(len(pending)) != through || through == 0 {
			sp.Close()
			t.Fatalf("capture/allocation split at process crash source%d: cursor%d pending%d %v", p, through, len(pending), err)
		}
		for i, item := range pending {
			var record contract.SensorRecord
			if err := json.Unmarshal(item.Record, &record); err != nil || record.Identity.Sequence != uint64(i+1) || record.Identity.Epoch != gc.sourceEpoch(p) {
				t.Fatalf("crash changed durable identity: %+v %v", record.Identity, err)
			}
		}
		expected += through
		if err := sp.Close(); err != nil {
			t.Fatal(err)
		}
	}
	admit.Store(true)
	gc.Load = load{} // Drain existing work without allocating new evidence.
	gc.Ledger = filepath.Join(t.TempDir(), "recovered.jsonl")
	raw, _ = json.Marshal(gc)
	restarted := exec.Command(os.Args[0], "-test.run=^TestQ01Generator$", "-test.count=1")
	restarted.Env = append(os.Environ(), "SENTRY_Q01_GEN="+string(raw), "SENTRY_Q01_BENCH=")
	var recovered bytes.Buffer
	restarted.Stdout, restarted.Stderr = &recovered, &recovered
	if err := restarted.Run(); err != nil {
		t.Fatalf("restart did not deliver and settle: %v\n%s", err, recovered.String())
	}
	if !committed.Load() || duplicates.Load() == 0 {
		t.Fatal("unknown committed outcome was not retried as an exact duplicate")
	}
	b.ledgers = []string{gc.Ledger}
	offers, _, err := b.readLedgers()
	if err != nil {
		t.Fatal(err)
	}
	var got uint64
	for _, item := range offers {
		if item.Kind == kindSensor {
			got++
			if item.Failed {
				t.Fatal("recovered evidence was classified as lost")
			}
		}
	}
	if got != expected {
		t.Fatalf("crash recovery accounting: got%d expected%d", got, expected)
	}
}
