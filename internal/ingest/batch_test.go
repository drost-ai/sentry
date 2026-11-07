package ingest_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/drost-ai/sentry/internal/catalog"
	"github.com/drost-ai/sentry/internal/catalog/pgcat"
	"github.com/drost-ai/sentry/internal/contract"
	"github.com/drost-ai/sentry/internal/features"
	"github.com/drost-ai/sentry/internal/ingest"
	"github.com/drost-ai/sentry/internal/pgtest"
	"github.com/drost-ai/sentry/internal/retention"
	"github.com/drost-ai/sentry/internal/seal"
	"github.com/drost-ai/sentry/internal/store"
	"github.com/drost-ai/sentry/internal/testenv"
)

func digest(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func v1Record(epoch string, seq uint64, uri string, req []byte) contract.ProducerRecord {
	now := time.Now().UTC()
	body := contract.BodyAccounting{Declared: int64(len(req)), Received: int64(len(req)), Forwarded: int64(len(req)), Retained: int64(len(req)), Complete: true, Termination: contract.TermEOF, SHA256: digest(req), Part: contract.PartRequestBody}
	return contract.ProducerRecord{
		Format:        contract.FormatProducerRecord,
		Identity:      contract.EvidenceIdentity{Installation: testenv.Installation, Target: testenv.Target, Producer: testenv.Producer, Epoch: epoch, Sequence: seq},
		Kind:          contract.KindHTTPTransaction,
		CapturePolicy: contract.CapturePolicyRef{Profile: "semantic_full", FailurePolicy: contract.CaptureAvailabilityPreferred, Digest: strings.Repeat("0", 64)},
		ObservedAt:    now, CompletedAt: now, SealedAt: now,
		Completeness: contract.Completeness{Status: contract.CompletenessComplete},
		HTTP: &contract.HTTPTransaction{
			Connection:     contract.Connection{PeerIP: "192.0.2.20", PeerAddress: "192.0.2.20:5000", ConnectionID: "aaaaaaaaaaaaaaaaaaaaaaaaaa"},
			ClientIdentity: contract.ClientIdentity{Method: contract.MethodDirect, TrustRule: contract.DirectTrustRule, IP: "192.0.2.20"},
			Request:        contract.HTTPRequest{Method: "POST", Scheme: "http", RequestURI: uri, Headers: map[string][]string{}, Body: body},
			Response:       contract.HTTPResponse{Status: 200, Origin: contract.OriginUpstream, Headers: map[string][]string{}, Body: contract.BodyAccounting{Termination: contract.TermNoBody, Complete: true}},
			Decision:       contract.PolicyDecision{Disposition: contract.DispositionForwarded, Canonicalization: contract.CanonicalizationVersion},
		},
		Blobs: []contract.BlobRef{{Part: contract.PartRequestBody, SHA256: digest(req), Size: int64(len(req))}},
	}
}

// E03-A12 (SC-05): one batch mixing a new record, its duplicate, a
// conflicting record for the same identity, a malformed record, a record
// whose blob was never staged, a record outside the producer's binding and
// a second new record returns exactly one outcome per record, commits only
// the valid ones (once), and replays to duplicates.
func TestMixedBatchHasExactPerRecordOutcomes(t *testing.T) {
	env := testenv.Start(t, testenv.Options{NoGateway: true})
	ctx := context.Background()
	prod := env.Client("gw-1-producer")
	const epoch = "batchepoch0000000aaaa"
	if _, err := prod.RegisterEpoch(ctx, epoch); err != nil {
		t.Fatal(err)
	}
	stage := func(seq uint64, body []byte) {
		if _, err := prod.UploadBlob(ctx, epoch, seq, contract.PartRequestBody, digest(body), int64(len(body)), bytes.NewReader(body)); err != nil {
			t.Fatal(err)
		}
	}
	a := v1Record(epoch, 1, "/a", []byte("body a"))
	c := v1Record(epoch, 3, "/c", []byte("body c"))
	unstaged := v1Record(epoch, 2, "/b", []byte("never staged"))
	stage(1, []byte("body a"))
	stage(3, []byte("body c"))
	conflicting := a
	conflictHTTP := *a.HTTP
	conflictHTTP.Request.RequestURI = "/a-different"
	conflicting.HTTP = &conflictHTTP
	foreign := v1Record(epoch, 4, "/d", []byte("body a"))
	foreign.Identity.Producer = "gw-other"
	raw := func(v any) json.RawMessage { b, _ := json.Marshal(v); return b }
	malformed := json.RawMessage(`{"format":"drost.sentry.producer-record.v1","kind":"http_transaction"}`)
	batch := map[string]any{"format": contract.FormatProducerBatch, "records": []json.RawMessage{raw(a), raw(a), raw(conflicting), malformed, raw(unstaged), raw(foreign), raw(c)}}
	body, _ := json.Marshal(batch)
	want := []struct{ status, code string }{
		{contract.BatchCommitted, ""}, {contract.BatchDuplicate, ""}, {contract.BatchRejected, string(contract.ErrIdentityConflict)},
		{contract.BatchRejected, string(contract.ErrSchemaViolation)}, {contract.BatchRejected, string(contract.ErrConflict)},
		{contract.BatchRejected, string(contract.ErrTargetOutOfScope)}, {contract.BatchCommitted, ""},
	}
	check := func(round int, rep contract.ProducerBatchReceipt) {
		t.Helper()
		if rep.Format != contract.FormatProducerBatchReceipt || len(rep.Results) != len(want) {
			t.Fatalf("round %d: receipt %+v", round, rep)
		}
		for i, r := range rep.Results {
			w := want[i]
			if round == 2 && w.status == contract.BatchCommitted {
				w.status = contract.BatchDuplicate
			}
			code := ""
			if r.Error != nil {
				code = string(r.Error.Code)
			}
			if r.Index != i || r.Status != w.status || code != w.code {
				t.Errorf("round %d record %d: %s %s, want %s %s (%+v)", round, i, r.Status, code, w.status, w.code, r.Error)
			}
			if (r.Status == contract.BatchCommitted || r.Status == contract.BatchDuplicate) && (r.Receipt == nil || r.Receipt.EvidenceID != r.EvidenceID || r.Receipt.LocalDurableAt.IsZero() || !strings.HasPrefix(r.Receipt.Domain, "catalog=")) {
				t.Errorf("round %d record %d receipt %+v", round, i, r.Receipt)
			}
		}
		if rep.Results[4].Error != nil && rep.Results[4].Error.Details["reason"] != "blob_not_staged" {
			t.Errorf("unstaged reason %v", rep.Results[4].Error.Details)
		}
	}
	var rep contract.ProducerBatchReceipt
	if err := prod.Do(ctx, "POST", "/v1/producer/record-batches", json.RawMessage(body), &rep); err != nil {
		t.Fatal(err)
	}
	check(1, rep)
	head := env.Store().JournalHead()
	if n := len(env.Events(contract.EventObservationRecorded)); n != 2 {
		t.Fatalf("%d observations committed, want 2", n)
	}
	for _, rec := range []contract.ProducerRecord{unstaged, conflicting} {
		if obs, found, _ := env.Store().Observation(rec.Identity.EvidenceID()); found && rec.HTTP.Request.RequestURI != "/a-different" {
			t.Fatalf("rejected record committed: %+v", obs)
		}
	}
	// The whole batch again (a lost response): duplicates, same rejections,
	// no new journal events.
	var again contract.ProducerBatchReceipt
	if err := prod.Do(ctx, "POST", "/v1/producer/record-batches", json.RawMessage(body), &again); err != nil {
		t.Fatal(err)
	}
	check(2, again)
	if env.Store().JournalHead() != head {
		t.Fatalf("replay appended journal events: %d -> %d", head, env.Store().JournalHead())
	}
	if again.Results[0].Receipt.JournalSeq != rep.Results[0].Receipt.JournalSeq {
		t.Fatal("duplicate receipt differs from the original")
	}
	state, _ := prod.ProducerState(ctx)
	if len(state.Epochs) != 1 || state.Epochs[0].CommittedCount != 2 {
		t.Fatalf("producer state %+v", state)
	}
	// Bounds: an empty batch, an oversize batch and a wrong format are
	// refused whole.
	for _, bad := range []string{
		`{"format":"drost.sentry.producer-batch.v1","records":[]}`,
		`{"format":"drost.sentry.producer-batch.v2","records":[{}]}`,
		`{"format":"drost.sentry.producer-batch.v1","records":[` + strings.Repeat(`{},`, 256) + `{}]}`,
	} {
		if err := prod.Do(ctx, "POST", "/v1/producer/record-batches", json.RawMessage(bad), nil); err == nil {
			t.Errorf("accepted %.60s", bad)
		}
	}
}

// KS-19 Q-01: a producer batch with inline bodies reads what staging and
// committing check, and the bodies features are derived from, together:
// on PostgreSQL each row read singly was a round trip inside the
// catalog's single writer (about 2.9 ms of writer time per HTTP record
// at the sensor envelope).
func TestInlineBatchReadsTogether(t *testing.T) {
	// This measures the batch service's reads, not unrelated detector,
	// heartbeat and policy work whose timing changes under the race detector.
	// HTTP authentication and mixed receipt behavior remain in the test above.
	st, service := isolatedBatchService(t)
	binding := store.ProducerBinding{Target: testenv.Target, Producer: testenv.Producer}
	const epoch = "readsepoch0000000aaaa"
	if _, err := st.RegisterEpoch(binding, epoch); err != nil {
		t.Fatal(err)
	}
	const n = 64
	batch := contract.ProducerBatch{Format: contract.FormatProducerBatch}
	for i := 0; i < n; i++ {
		body := []byte(strings.Repeat("inline body ", 4) + string(rune('a'+i%26)) + string(rune('a'+i/26)))
		batch.Records = append(batch.Records, v1Record(epoch, uint64(i+1), "/inline?i="+string(rune('a'+i%26)), body))
		batch.Blobs = append(batch.Blobs, contract.InlineBlob{Record: i, Part: contract.PartRequestBody, Data: body})
	}
	raw, err := json.Marshal(batch)
	if err != nil {
		t.Fatal(err)
	}
	reads := st.BackendReads()
	out, err := service.CommitBatch(binding, bytes.NewReader(raw))
	reads = st.BackendReads() - reads
	if err != nil {
		t.Fatal(err)
	}
	for i, r := range out.Results {
		if r.Status != contract.BatchCommitted {
			t.Fatalf("record %d: %+v", i, r)
		}
	}
	t.Logf("%d records with inline bodies: %d backend reads (%.2f per record) on %s", n, reads, float64(reads)/n, st.Catalog().Kind)
	if st.Catalog().Kind == "postgresql" && reads > n {
		t.Fatalf("%d records took %d backend reads", n, reads)
	}
}

func isolatedBatchService(t *testing.T) (*store.Store, *ingest.Service) {
	t.Helper()
	root := t.TempDir()
	key := filepath.Join(root, "key")
	if _, err := seal.GenerateKeyFile(key, "test"); err != nil {
		t.Fatal(err)
	}
	opts := store.Options{Dir: filepath.Join(root, "state"), KeyFile: key, Installation: testenv.Installation}
	if os.Getenv("SENTRY_TEST_CATALOG") == "postgresql" {
		db := pgtest.Shared(t).NewDatabase(t)
		if _, err := pgcat.Migrate(context.Background(), pgcat.MigrateOptions{OwnerDSN: db.OwnerDSN, Schema: "batch_budget", RuntimeRole: "sentry_runtime", AllowInsecureLocal: true}); err != nil {
			t.Fatal(err)
		}
		lanes := 0
		if os.Getenv("SENTRY_TEST_WRITER_LANES") == "3" {
			lanes = 3
		}
		opts.CatalogFactory = func() (catalog.Backend, error) {
			return pgcat.Open(context.Background(), pgcat.Options{DSN: db.RuntimeDSN, Schema: "batch_budget", AllowInsecureLocal: true, ExperimentalWriterLanes: lanes})
		}
	}
	st, err := store.Open(opts)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	// Match the platform's feature-owner dependency prefetch. This fixture
	// deliberately excludes unrelated workers, not production batch wiring.
	st.AddPrefetcher(func(tx *store.Tx, ids []string) { features.PrefetchHandleOwners(tx, ids, false) })
	service := ingest.New(st, nil)
	service.AddPreparedExtender(features.Extender, func(st *store.Store, recs []*contract.ProducerRecord) []ingest.Extender {
		prepared := features.PrepareBatch(st, recs)
		out := make([]ingest.Extender, len(prepared))
		for i, fn := range prepared {
			out[i] = fn
		}
		return out
	})
	service.AddExtender(retention.Extend)
	st.AddTargetPrefetcher(retention.Prefetch)
	return st, service
}
