package ingest_test

import (
	"bytes"
	"context"
	"errors"
	"testing"

	"github.com/drost-ai/sentry/internal/apiclient"
	"github.com/drost-ai/sentry/internal/contract"
	"github.com/drost-ai/sentry/internal/testenv"
)

// TestSettlementThroughTheProducerAPI (E03 #1257): a producer settles its
// epoch through the API; a later batch resending a declared-absent
// sequence gets replay_below_floor for that record only; the producer
// reconciles from its state; no other role settles.
func TestSettlementThroughTheProducerAPI(t *testing.T) {
	for _, format := range []string{contract.FormatProducerSettlement, contract.FormatProducerSettlementV2} {
		t.Run(format, func(t *testing.T) { settlementThroughTheProducerAPI(t, format) })
	}
}
func settlementThroughTheProducerAPI(t *testing.T, format string) {
	env := testenv.Start(t, testenv.Options{NoGateway: true})
	ctx := context.Background()
	prod := env.Client("gw-1-producer")
	const epoch = "settleepoch0000aaaa1"
	if _, err := prod.RegisterEpoch(ctx, epoch); err != nil {
		t.Fatal(err)
	}
	commit := func(recs ...contract.ProducerRecord) contract.ProducerBatchReceipt {
		t.Helper()
		var rep contract.ProducerBatchReceipt
		if err := prod.Do(ctx, "POST", "/v1/producer/record-batches", contract.ProducerBatch{Format: contract.FormatProducerBatch, Records: recs}, &rep); err != nil {
			t.Fatal(err)
		}
		return rep
	}
	stage := func(seq uint64, body []byte) {
		if _, err := prod.UploadBlob(ctx, epoch, seq, contract.PartRequestBody, digest(body), int64(len(body)), bytes.NewReader(body)); err != nil {
			t.Fatal(err)
		}
	}
	stage(1, []byte("one"))
	stage(3, []byte("three"))
	if rep := commit(v1Record(epoch, 1, "/a", []byte("one")), v1Record(epoch, 3, "/c", []byte("three"))); rep.Results[0].Status != contract.BatchCommitted || rep.Results[1].Status != contract.BatchCommitted {
		t.Fatalf("commits %+v", rep.Results)
	}
	var st contract.ProducerState
	if err := prod.Do(ctx, "GET", "/v1/producer/state", nil, &st); err != nil {
		t.Fatal(err)
	}
	req := contract.ProducerSettlement{Format: format, Epoch: epoch, SettledThrough: 3, IdempotencyKey: "api-settle-1",
		RestoreIncarnation: st.RestoreIncarnation, Absent: []contract.AbsentInterval{{From: 2, To: 2, Reason: contract.AbsentRejected, Detail: "refused by the platform"}}}
	if format == contract.FormatProducerSettlementV2 {
		req.IdempotencyKey = contract.BoundedSettlementKey(req.SettledThrough)
	}
	var r contract.SettlementReceipt
	if err := prod.Do(ctx, "POST", "/v1/producer/settlements", req, &r); err != nil || r.ReplayFloor != 3 || r.Committed != 2 || r.Absent != 1 || r.Format != contract.FormatSettlementReceipt {
		t.Fatalf("settlement %+v %v", r, err)
	}
	var again contract.SettlementReceipt
	if err := prod.Do(ctx, "POST", "/v1/producer/settlements", req, &again); err != nil || !again.Duplicate || again.Revision != r.Revision {
		t.Fatalf("a retried settlement %+v %v", again, err)
	}

	stage(2, []byte("two"))
	stage(4, []byte("four"))
	rep := commit(v1Record(epoch, 2, "/b", []byte("two")), v1Record(epoch, 4, "/d", []byte("four")))
	if res := rep.Results[0]; res.Status != contract.BatchRejected || res.Error == nil || res.Error.Code != contract.ErrReplayBelowFloor ||
		res.Error.Details["history_format"] != contract.FormatTerminalHistory || res.Receipt != nil {
		t.Fatalf("a declared-absent sequence in a batch: %+v", res)
	}
	if rep.Results[1].Status != contract.BatchCommitted {
		t.Fatalf("the record above the floor: %+v", rep.Results[1])
	}
	if err := prod.Do(ctx, "GET", "/v1/producer/state", nil, &st); err != nil || len(st.Epochs) != 1 || st.Epochs[0].ReplayFloor != 3 {
		t.Fatalf("producer state %+v %v", st, err)
	}

	// Only the producer settles its own epochs.
	err := env.Client("reader").Do(ctx, "POST", "/v1/producer/settlements", req, nil)
	var ae *apiclient.Error
	if !errors.As(err, &ae) || ae.Status != 403 {
		t.Fatalf("a reader settling: %v", err)
	}
}
