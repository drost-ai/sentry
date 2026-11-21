package producer

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/drost-ai/sentry/internal/apiclient"
	"github.com/drost-ai/sentry/internal/contract"
	"github.com/drost-ai/sentry/internal/gateway/spool"
	"github.com/drost-ai/sentry/internal/seal"
)

type countedDeliveryContext struct {
	context.Context
	doneChecks atomic.Int64
}

func (c *countedDeliveryContext) Done() <-chan struct{} {
	c.doneChecks.Add(1)
	return c.Context.Done()
}

type retryTestTransport func(*http.Request) (*http.Response, error)

func (f retryTestTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	return f(req)
}

func TestBatchedProducerWaitsForInFlightRetry(t *testing.T) {
	dir := t.TempDir()
	key := filepath.Join(dir, "spool.key")
	if _, err := seal.GenerateKeyFile(key, "test"); err != nil {
		t.Fatal(err)
	}
	sp, err := spool.Open(spool.Options{Dir: filepath.Join(dir, "spool"), KeyFile: key, Installation: "local-test", Target: "demo-web", Producer: "gw-1"})
	if err != nil {
		t.Fatal(err)
	}
	stop, stopped := make(chan struct{}), make(chan struct{})
	go func() { defer close(stopped); sp.Run(stop) }()
	defer func() { close(stop); <-stopped; sp.Close() }()

	body := bytes.Repeat([]byte("x"), 4096)
	capture := sp.NewCapture()
	if _, err := capture.Writer(contract.PartRequestBody).Write(body); err != nil {
		t.Fatal(err)
	}
	part := capture.Finish()[contract.PartRequestBody]
	now := time.Now().UTC()
	seq, err := sp.Seal(capture, contract.ProducerRecord{
		Format: contract.FormatProducerRecordV2, Kind: contract.KindHTTPTransaction,
		ObservedAt: now, CompletedAt: now, Completeness: contract.Completeness{Status: contract.CompletenessComplete},
		HTTP:  &contract.HTTPTransaction{RequestID: "retry-fixture"},
		Blobs: []contract.BlobRef{{Part: contract.PartRequestBody, SHA256: part.SHA256, Size: part.Size}},
	})
	if err != nil {
		t.Fatal(err)
	}

	requests, replies := make(chan []byte), make(chan contract.BatchResult)
	var registrations atomic.Int64
	transport := retryTestTransport(func(req *http.Request) (*http.Response, error) {
		var out any
		switch req.URL.Path {
		case "/v1/capabilities":
			out = contract.Capabilities{Installation: "local-test", SchemaFormats: []string{contract.FormatProducerRecordV2, contract.FormatProducerBatch}}
		case "/v1/producer/epochs":
			registrations.Add(1)
			out = contract.ProducerEpoch{Epoch: sp.Epoch()}
		case "/v1/producer/record-batches":
			raw, err := io.ReadAll(req.Body)
			if err != nil {
				return nil, err
			}
			select {
			case requests <- raw:
			case <-req.Context().Done():
				return nil, req.Context().Err()
			}
			select {
			case result := <-replies:
				out = contract.ProducerBatchReceipt{Format: contract.FormatProducerBatchReceipt, Results: []contract.BatchResult{result}}
			case <-req.Context().Done():
				return nil, req.Context().Err()
			}
		default:
			return nil, fmt.Errorf("unexpected request %s %s", req.Method, req.URL.Path)
		}
		raw, err := json.Marshal(out)
		if err != nil {
			return nil, err
		}
		return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(bytes.NewReader(raw))}, nil
	})

	runCtx, cancel := context.WithCancel(t.Context())
	ctx := &countedDeliveryContext{Context: runCtx}
	p := New(sp, apiclient.New("http://platform.test", "fixture", transport), slog.New(slog.DiscardHandler))
	traces := make(chan Trace, 1)
	p.OnTrace = func(tr Trace) { traces <- tr }
	done := make(chan struct{})
	go func() { defer close(done); p.Run(ctx) }()
	defer func() { cancel(); <-done }()

	nextRequest := func() []byte {
		t.Helper()
		select {
		case raw := <-requests:
			return raw
		case <-time.After(time.Second):
			t.Fatal("eligible batch did not start before the idle poll")
			return nil
		}
	}
	heldChecks := func() int64 {
		before := ctx.doneChecks.Load()
		time.Sleep(50 * time.Millisecond)
		return ctx.doneChecks.Load() - before
	}
	first := nextRequest()
	var batch contract.ProducerBatch
	if err := json.Unmarshal(first, &batch); err != nil || len(batch.Records) != 1 || batch.Records[0].Identity.Sequence != seq ||
		len(batch.Blobs) != 1 || batch.Blobs[0].Part != contract.PartRequestBody || !bytes.Equal(batch.Blobs[0].Data, body) {
		t.Fatalf("initial request lost record or inline body: %v", err)
	}
	firstChecks := heldChecks()
	rejectedAt := time.Now()
	replies <- contract.BatchResult{Status: contract.BatchRejected, Error: &contract.RecordError{
		Code: contract.ErrConflict, Details: map[string]string{"reason": "epoch_unregistered"},
	}}

	second := nextRequest()
	if !bytes.Equal(first, second) || registrations.Load() != 2 || time.Since(rejectedAt) < retryDelay(0) {
		t.Fatal("retry changed the batch, skipped registration, or bypassed backoff")
	}
	retryChecks := heldChecks()
	if st := sp.Stats(); st.PendingRecords != 1 || st.Delivered != 0 || st.Rejected != 0 {
		t.Fatalf("spool before acknowledgment: %+v", st)
	}
	receipt := contract.RecordReceipt{EvidenceID: batch.Records[0].Identity.EvidenceID(), LocalDurableAt: time.Now().UTC()}
	replies <- contract.BatchResult{Status: contract.BatchCommitted, Receipt: &receipt}
	select {
	case tr := <-traces:
		if tr.Sequence != seq || tr.EvidenceID != receipt.EvidenceID || !tr.LocalDurableAt.Equal(receipt.LocalDurableAt) || tr.Batch != 1 {
			t.Fatalf("incorrect durable trace: %+v", tr)
		}
	case <-time.After(time.Second):
		t.Fatal("producer did not process the durable acknowledgment")
	}
	cancel()
	<-done
	if st := sp.Stats(); st.PendingRecords != 0 || st.Delivered != 1 || st.Rejected != 0 {
		t.Fatalf("spool after acknowledgment and shutdown: %+v", st)
	}
	t.Logf("polls during held ordinary and retry responses: %d / %d", firstChecks, retryChecks)
	// Each wait checks ctx.Done, as do a few transport calls. An in-flight
	// request alone must not keep the batch coordinator runnable.
	if firstChecks > 32 || retryChecks > 32 {
		t.Fatal("batch coordinator kept polling while a response was in flight")
	}
}
