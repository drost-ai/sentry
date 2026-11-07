package ingest_test

import (
	"bytes"
	"fmt"
	"testing"

	"github.com/drost-ai/sentry/internal/contract"
	"github.com/drost-ai/sentry/internal/testenv"
)

// On a fresh batch, every newly supplied body must pass its own digest check.
// A preceding sibling may not turn malformed bytes into a duplicate outcome.
// On replay, already committed content is authoritative and unneeded resent
// bytes keep the established duplicate behavior.
func TestInlineCompositionKeepsInitialStagingSnapshot(t *testing.T) {
	for _, enabled := range []bool{false, true} {
		t.Run(fmt.Sprint(enabled), func(t *testing.T) {
			e := testenv.Start(t, testenv.Options{NoGateway: true, InlineCommit: enabled})
			prod := e.Client("gw-1-producer")
			epoch := "snapshotinline00aaaa"
			body := []byte("the original body")
			if _, err := prod.RegisterEpoch(t.Context(), epoch); err != nil {
				t.Fatal(err)
			}
			rec := v1Record(epoch, 1, "/upload", body)
			batch := contract.ProducerBatch{Format: contract.FormatProducerBatch, Records: []contract.ProducerRecord{rec, rec}, Blobs: []contract.InlineBlob{{Record: 0, Part: contract.PartRequestBody, Data: body}, {Record: 1, Part: contract.PartRequestBody, Data: bytes.Repeat([]byte("x"), len(body))}}}
			var first contract.ProducerBatchReceipt
			if err := prod.Do(t.Context(), "POST", "/v1/producer/record-batches", batch, &first); err != nil {
				t.Fatal(err)
			}
			if first.Results[0].Status != contract.BatchCommitted || first.Results[1].Status != contract.BatchRejected || first.Results[1].Error == nil || first.Results[1].Error.Code != contract.ErrInvalidRequest {
				t.Fatalf("sibling staging hid an invalid fresh input: %+v", first)
			}
			var replay contract.ProducerBatchReceipt
			if err := prod.Do(t.Context(), "POST", "/v1/producer/record-batches", batch, &replay); err != nil {
				t.Fatal(err)
			}
			for _, r := range replay.Results {
				if r.Status != contract.BatchDuplicate || r.Receipt.JournalSeq != first.Results[0].Receipt.JournalSeq {
					t.Fatalf("replay changed: %+v", replay)
				}
			}
		})
	}
}
