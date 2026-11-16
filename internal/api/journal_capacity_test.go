package api_test

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/drost-ai/sentry/internal/contract"
	"github.com/drost-ai/sentry/internal/detect"
	"github.com/drost-ai/sentry/internal/platform"
	"github.com/drost-ai/sentry/internal/retention"
	"github.com/drost-ai/sentry/internal/store"
	"github.com/drost-ai/sentry/internal/testenv"
	"github.com/drost-ai/sentry/internal/work"
)

func TestJournalCapacityKeepsGatewayOutboxAndRecovers(t *testing.T) {
	cfg := retention.MetadataConfig{}
	cfg.Journal.RetainBytes = 4096
	cfg.Journal.HardCapBytes = 16384
	var held work.Lease
	env := testenv.Start(t, testenv.Options{Metadata: &cfg, SetupPlatform: func(p *platform.Platform) {
		var err error
		held, err = work.Acquire(p.Store, detect.LeaseName, "journal-test-pause", 2*time.Minute)
		if err != nil {
			t.Fatal(err)
		}
	}})
	released := false
	release := func() {
		if !released {
			if _, err := work.Renew(env.Store(), held, -time.Second); err != nil {
				t.Error(err)
			}
			released = true
		}
	}
	defer release()
	// A fresh platform admits nothing until its journal accounting is ready
	// (a few metadata passes, about 100 ms apart). Wait for it, so that the
	// producer's retries below come from the journal's cap and not from that
	// start-up pause; on a fast host the 40 requests are sent, refused and
	// retried before accounting completes.
	env.WaitFor("journal accounting ready", 15*time.Second, func() bool {
		js, err := env.Store().JournalState()
		return err == nil && js.AccountingComplete
	})
	const n = 40
	for i := 0; i < n; i++ {
		traffic(t, env, fmt.Sprintf("/api/benign/journal-%d", i))
	}
	deadline := time.Now().Add(15 * time.Second)
	for env.Gateway.Producer.Stats.Retries.Load() == 0 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	sp := env.Gateway.Spool.Stats()
	js, err := env.Store().JournalState()
	if err != nil || !js.AccountingComplete || js.Floor != 0 || sp.PendingRecords == 0 || sp.Rejected != 0 || env.Gateway.Producer.Stats.Retries.Load() == 0 {
		t.Fatalf("expected protected journal with retryable queued records: journal=%+v spool=%+v err=%v", js, sp, err)
	}
	release()
	// The journal is intentionally pruned; count durable observations rather
	// than asking a journal-based test helper for discarded events.
	env.WaitFor("all accepted requests durably captured", 45*time.Second, func() bool {
		observations, _, _, err := env.Store().QueryObservations(store.ObservationScan{Target: testenv.Target, Limit: 200, ScanLimit: 400})
		if err != nil {
			t.Fatal(err)
		}
		count := 0
		for _, o := range observations {
			rec, _, err := env.Store().RawRecord(o.EvidenceID)
			if err != nil {
				t.Fatal(err)
			}
			if rec.Kind == contract.KindHTTPTransaction && rec.Stage() == contract.StageFinal {
				count++
			}
		}
		return count == n
	})
	deadline = time.Now().Add(15 * time.Second)
	for env.Gateway.Spool.Stats().PendingRecords != 0 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	sp = env.Gateway.Spool.Stats()
	if sp.PendingRecords != 0 || sp.Rejected != 0 || sp.GapRequests != 0 {
		t.Fatalf("outbox did not recover: %+v", sp)
	}
	js, err = env.Store().JournalState()
	if err != nil || js.Floor == 0 {
		t.Fatalf("protected journal did not advance: %+v %v", js, err)
	}
}

type capacityTransport struct {
	ready   atomic.Bool
	refused atomic.Int64
}

func (c *capacityTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	if r.URL.Path == "/v1/producer/record-batches" {
		raw, err := io.ReadAll(r.Body)
		if err != nil {
			return nil, err
		}
		r.Body.Close()
		r.Body = io.NopCloser(bytes.NewReader(raw))
		var batch struct {
			Records []json.RawMessage `json:"records"`
		}
		if err := json.Unmarshal(raw, &batch); err != nil {
			return nil, err
		}
		reason := ""
		if !c.ready.Load() {
			reason = "journal_accounting_pending"
		} else if len(batch.Records) > 2 {
			reason = "journal_capacity"
			c.refused.Add(1)
		}
		if reason != "" {
			body, _ := json.Marshal(contract.ErrorBody{Error: contract.ErrorDetail{Code: contract.ErrUnavailable, Message: "retryable test journal refusal", Details: map[string]string{"reason": reason}}})
			return &http.Response{StatusCode: 503, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(string(body))), Request: r}, nil
		}
	}
	return http.DefaultTransport.RoundTrip(r)
}
func TestGatewayShrinksBatchLargerThanWholeJournalBudget(t *testing.T) {
	transport := &capacityTransport{}
	env := testenv.Start(t, testenv.Options{PlatformTransport: transport})
	for i := 0; i < 20; i++ {
		traffic(t, env, fmt.Sprintf("/api/batch-capacity-%d", i))
	}
	env.WaitFor("sealed backlog", 10*time.Second, func() bool { return env.Gateway.Spool.Stats().PendingRecords >= 20 })
	transport.ready.Store(true)
	env.WaitTransactions(20, 30*time.Second)
	env.WaitFor("drained outbox", 10*time.Second, func() bool { return env.Gateway.Spool.Stats().PendingRecords == 0 })
	if transport.refused.Load() == 0 || env.Gateway.Spool.Stats().Rejected != 0 {
		t.Fatalf("test did not exercise recoverable oversized batches: refusals=%d stats=%+v", transport.refused.Load(), env.Gateway.Spool.Stats())
	}
}
