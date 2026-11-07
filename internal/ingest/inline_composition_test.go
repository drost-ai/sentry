package ingest_test

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"testing"

	"github.com/drost-ai/sentry/internal/contract"
	"github.com/drost-ai/sentry/internal/features"
	"github.com/drost-ai/sentry/internal/store"
	"github.com/drost-ai/sentry/internal/testenv"
)

func TestInlineCompositionPublicBatchParity(t *testing.T) {
	for _, enabled := range []bool{false, true} {
		t.Run(fmt.Sprint(enabled), func(t *testing.T) {
			e := testenv.Start(t, testenv.Options{NoGateway: true, InlineCommit: enabled})
			prod := e.Client("gw-1-producer")
			ctx := t.Context()
			epoch := "composeepoch0000aaaa"
			if _, err := prod.RegisterEpoch(ctx, epoch); err != nil {
				t.Fatal(err)
			}
			body := []byte("q=1 UNION SELECT password FROM users")
			a := v1Record(epoch, 1, "/upload", body)
			conflict := v1Record(epoch, 1, "/different", body)
			bad := v1Record(epoch, 2, "/upload", body)
			foreign := v1Record(epoch, 3, "/upload", body)
			foreign.Identity.Producer = "gw-other"
			good := v1Record(epoch, 4, "/upload", body)
			differentBody := []byte("a different body for the same identity")
			different := v1Record(epoch, 1, "/upload", differentBody)
			batch := contract.ProducerBatch{Format: contract.FormatProducerBatch, Records: []contract.ProducerRecord{a, a, conflict, bad, foreign, good, different}}
			for i := range batch.Records {
				data := body
				if i == 3 {
					data = bytes.Repeat([]byte("x"), len(body))
				}
				if i == 6 {
					data = differentBody
				}
				batch.Blobs = append(batch.Blobs, contract.InlineBlob{Record: i, Part: contract.PartRequestBody, Data: data})
			}
			var first contract.ProducerBatchReceipt
			if err := prod.Do(ctx, "POST", "/v1/producer/record-batches", batch, &first); err != nil {
				t.Fatal(err)
			}
			statuses := []string{contract.BatchCommitted, contract.BatchDuplicate, contract.BatchRejected, contract.BatchRejected, contract.BatchRejected, contract.BatchCommitted, contract.BatchRejected}
			codes := []contract.ErrorCode{"", "", contract.ErrIdentityConflict, contract.ErrInvalidRequest, contract.ErrTargetOutOfScope, "", contract.ErrIdentityConflict}
			if len(first.Results) != len(statuses) {
				t.Fatalf("membership %+v", first)
			}
			for i, r := range first.Results {
				if r.Index != i || r.Status != statuses[i] {
					t.Fatalf("record%d %+v", i, r)
				}
				if codes[i] != "" && (r.Error == nil || r.Error.Code != codes[i]) {
					t.Fatalf("record%d error %+v", i, r.Error)
				}
			}
			var again contract.ProducerBatchReceipt
			if err := prod.Do(ctx, "POST", "/v1/producer/record-batches", batch, &again); err != nil {
				t.Fatal(err)
			}
			for _, i := range []int{0, 1, 5} {
				r := again.Results[i]
				if r.Status != contract.BatchDuplicate || r.Receipt == nil || first.Results[i].Receipt == nil || r.Receipt.JournalSeq != first.Results[i].Receipt.JournalSeq || !r.Receipt.LocalDurableAt.Equal(first.Results[i].Receipt.LocalDurableAt) {
					t.Fatalf("lost-response retry%d %+v", i, r)
				}
			}
			for _, rec := range []contract.ProducerRecord{a, good} {
				if err := e.Store().VerifyRecord(rec.Identity.EvidenceID()); err != nil {
					t.Fatal(err)
				}
				r, err := e.Store().OpenBody(rec.Identity.EvidenceID(), contract.PartRequestBody)
				if err != nil {
					t.Fatal(err)
				}
				actual, err := io.ReadAll(r)
				r.Close()
				if err != nil || !bytes.Equal(actual, body) {
					t.Fatalf("body %v", err)
				}
			}
			if n := len(e.Events(contract.EventObservationRecorded)); n != 2 {
				t.Fatalf("observations %d", n)
			}
			// A larger inline body goes through the existing separate staging path.
			large := bytes.Repeat([]byte("L"), store.CatalogBodyMax+1)
			rec := v1Record(epoch, 5, "/upload", large)
			b := contract.ProducerBatch{Format: contract.FormatProducerBatch, Records: []contract.ProducerRecord{rec}, Blobs: []contract.InlineBlob{{Record: 0, Part: contract.PartRequestBody, Data: large}}}
			var response contract.ProducerBatchReceipt
			if err := prod.Do(ctx, "POST", "/v1/producer/record-batches", b, &response); err != nil || response.Results[0].Status != contract.BatchCommitted {
				raw, _ := json.Marshal(response)
				t.Fatalf("large fallback %s %v", raw, err)
			}
			if err := e.Store().VerifyRecord(rec.Identity.EvidenceID()); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestInlineCompositionRechecksAuthenticatedPreparedPrefix(t *testing.T) {
	e := testenv.Start(t, testenv.Options{NoGateway: true, InlineCommit: true})
	prod := e.Client("gw-1-producer")
	epoch := "prefixcompose0000aaaa"
	body := []byte("q=1 UNION SELECT password FROM users")
	if _, err := prod.RegisterEpoch(t.Context(), epoch); err != nil {
		t.Fatal(err)
	}
	rec := v1Record(epoch, 1, "/upload", body)
	if _, err := prod.UploadBlob(t.Context(), epoch, 1, contract.PartRequestBody, digest(body), int64(len(body)), bytes.NewReader(body)); err != nil {
		t.Fatal(err)
	}
	// Already staged bytes are authoritative. Speculative analysis of the
	// unused resend must never replace analysis of those authenticated bytes.
	batch := contract.ProducerBatch{Format: contract.FormatProducerBatch, Records: []contract.ProducerRecord{rec}, Blobs: []contract.InlineBlob{{Record: 0, Part: contract.PartRequestBody, Data: bytes.Repeat([]byte("x"), len(body))}}}
	var result contract.ProducerBatchReceipt
	if err := prod.Do(t.Context(), "POST", "/v1/producer/record-batches", batch, &result); err != nil || result.Results[0].Status != contract.BatchCommitted {
		t.Fatalf("resend %+v %v", result, err)
	}
	if err := e.Store().View(func(tx *store.Tx) error {
		f, found, err := features.Get(tx, rec.Identity.EvidenceID())
		if err == nil && (!found || !f.Body.SQLMeta || len(f.Body.Fragments) == 0) {
			t.Fatalf("speculative bytes replaced current authenticated prefix: %+v", f.Body)
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if err := e.Store().VerifyRecord(rec.Identity.EvidenceID()); err != nil {
		t.Fatal(err)
	}
}

func TestInlineCompositionSchemaRejectedRecordKeepsItsValidPart(t *testing.T) {
	e := testenv.Start(t, testenv.Options{NoGateway: true, InlineCommit: true})
	prod := e.Client("gw-1-producer")
	epoch := "partialcompose00aaaa"
	body := []byte("valid request part")
	if _, err := prod.RegisterEpoch(t.Context(), epoch); err != nil {
		t.Fatal(err)
	}
	rec := v1Record(epoch, 1, "/upload", body)
	batch := contract.ProducerBatch{Format: contract.FormatProducerBatch, Records: []contract.ProducerRecord{rec}, Blobs: []contract.InlineBlob{{Record: 0, Part: contract.PartRequestBody, Data: body}, {Record: 0, Part: contract.PartResponseBody, Data: []byte("unreferenced")}}}
	var result contract.ProducerBatchReceipt
	if err := prod.Do(t.Context(), "POST", "/v1/producer/record-batches", batch, &result); err != nil || result.Results[0].Status != contract.BatchRejected {
		t.Fatalf("partial %+v %v", result, err)
	}
	// The good request part survives even though its owner was excluded from
	// publication during validation. A corrected record needs no body resend.
	r, err := prod.CommitRecord(t.Context(), &rec)
	if err != nil || r.EvidenceID != rec.Identity.EvidenceID() {
		t.Fatalf("good staged part was lost: %+v %v", r, err)
	}
}
