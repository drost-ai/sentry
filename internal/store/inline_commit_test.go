package store

import (
	"bytes"
	"context"
	"errors"
	"io"
	"testing"

	"github.com/drost-ai/sentry/internal/catalog/pgcat"
	"github.com/drost-ai/sentry/internal/contract"
	"github.com/drost-ai/sentry/internal/pgtest"
)

// These fixtures use unique identities per call. Ambiguous duplicate identities
// are exercised separately through explicit per-item owners.
func commitInlineFixture(s *Store, b ProducerBinding, recs []*contract.ProducerRecord, inputs []InlineBlob, project Projector) ([]CommitResult, error) {
	owners := make([]int, len(inputs))
	for i, in := range inputs {
		owners[i] = -1
		for j, r := range recs {
			if r.Identity.Epoch == in.Epoch && r.Identity.Sequence == in.Seq {
				owners[i] = j
				break
			}
		}
	}
	return s.CommitRecordsWithInline(b, recs, inputs, owners, project)
}

func inlineInputs(rec *contract.ProducerRecord, req, resp []byte) []InlineBlob {
	out := []InlineBlob{}
	for part, raw := range map[string][]byte{contract.PartRequestBody: req, contract.PartResponseBody: resp} {
		if len(raw) > 0 {
			out = append(out, InlineBlob{Epoch: rec.Identity.Epoch, Seq: rec.Identity.Sequence, Part: part, SHA256: digest(raw), Data: raw})
		}
	}
	return out
}

func TestInlineCompositionOneCommitBytesAndDuplicate(t *testing.T) {
	e := newEnv(t)
	s := e.open(t, nil)
	defer s.Close()
	epoch := contract.NewEpoch()
	if _, err := s.RegisterEpoch(binding, epoch); err != nil {
		t.Fatal(err)
	}
	request, response := bytes.Repeat([]byte("request-private-body"), 128), bytes.Repeat([]byte("response-private-body"), 128)
	rec := makeRecord(epoch, 1, "/upload", nil, request, response)
	before := s.Commits()
	results, err := commitInlineFixture(s, binding, []*contract.ProducerRecord{rec}, inlineInputs(rec, request, response), project)
	if err != nil || len(results) != 1 || results[0].Err != nil {
		t.Fatalf("commit %+v %v", results, err)
	}
	if got := s.Commits() - before; got != 1 {
		t.Fatalf("composition made %d commits", got)
	}
	id := results[0].Receipt.EvidenceID
	for part, want := range map[string][]byte{contract.PartRequestBody: request, contract.PartResponseBody: response} {
		body, err := s.OpenBody(id, part)
		if err != nil {
			t.Fatal(err)
		}
		got, err := io.ReadAll(body)
		body.Close()
		if err != nil || !bytes.Equal(got, want) || !body.Verified() {
			t.Fatalf("body%s %v", part, err)
		}
	}
	if err := s.VerifyRecord(id); err != nil {
		t.Fatal(err)
	}
	// An already committed, identical envelope relies on its original staged
	// digest, just like StageBlobs: unneeded resent bytes cannot rewrite it.
	ignored := inlineInputs(rec, request, response)
	ignored[0].Data = bytes.Repeat([]byte("x"), len(ignored[0].Data))
	duplicate, err := commitInlineFixture(s, binding, []*contract.ProducerRecord{rec}, ignored, project)
	if err != nil || duplicate[0].Err != nil || !duplicate[0].Receipt.Duplicate {
		t.Fatalf("existing content changed by unused resend %+v %v", duplicate, err)
	}
	again, err := commitInlineFixture(s, binding, []*contract.ProducerRecord{rec}, inlineInputs(rec, request, response), project)
	if err != nil || again[0].Err != nil || !again[0].Receipt.Duplicate || again[0].Receipt.JournalSeq != results[0].Receipt.JournalSeq || !again[0].Receipt.LocalDurableAt.Equal(results[0].Receipt.LocalDurableAt) {
		t.Fatalf("replay %+v %v", again, err)
	}
	if err := s.View(func(tx *Tx) error {
		var problems []Problem
		var err error
		problems, err = tx.ValidateIndexes(20)
		if len(problems) > 0 {
			t.Fatalf("indexes %+v", problems)
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
}

func TestInlineCompositionCurrentEpochAndRealRetry(t *testing.T) {
	e := newEnv(t)
	db := pgtest.Shared(t).NewDatabase(t)
	if _, err := pgcat.Migrate(context.Background(), pgcat.MigrateOptions{OwnerDSN: db.OwnerDSN, Schema: pgSchema, RuntimeRole: "sentry_runtime", AllowInsecureLocal: true}); err != nil {
		t.Fatal(err)
	}
	e.runtimeDSN = db.RuntimeDSN
	s := e.open(t, nil)
	defer s.Close()
	epoch := contract.NewEpoch()
	body := []byte("immutable input across real retry")
	rec := makeRecord(epoch, 1, "/upload", nil, body, nil)
	inputs := inlineInputs(rec, body, nil)
	out, err := commitInlineFixture(s, binding, []*contract.ProducerRecord{rec}, inputs, project)
	if err != nil || out[0].Err == nil {
		t.Fatalf("unregistered epoch accepted %+v %v", out, err)
	}
	if err := s.View(func(tx *Tx) error {
		if tx.GetRaw(bucketStaged, stagedKey(rec.Identity.EvidenceID(), contract.PartRequestBody)) != nil {
			t.Fatal("unregistered producer staged a body")
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.RegisterEpoch(binding, epoch); err != nil {
		t.Fatal(err)
	}
	probe := db.FailCommitOnce(t, pgSchema, bucketRecords, []byte(rec.Identity.EvidenceID()), nil)
	attempts := 0
	out, err = commitInlineFixture(s, binding, []*contract.ProducerRecord{rec}, inputs, func(tx *Tx, r *contract.ProducerRecord, id string) (contract.Observation, error) {
		attempts++
		// The prepared sealed body must remain independent of caller buffers.
		for i := range inputs[0].Data {
			inputs[0].Data[i] = 'x'
		}
		return project(tx, r, id)
	})
	probe.Wait(t)
	if err != nil || out[0].Err != nil || attempts < 2 {
		t.Fatalf("retry %+v %v attempts%d", out, err, attempts)
	}
	if err := s.VerifyRecord(rec.Identity.EvidenceID()); err != nil {
		t.Fatal(err)
	}
	bodyRead, err := s.OpenBody(rec.Identity.EvidenceID(), contract.PartRequestBody)
	if err != nil {
		t.Fatal(err)
	}
	actual, err := io.ReadAll(bodyRead)
	bodyRead.Close()
	if err != nil || string(actual) != "immutable input across real retry" {
		t.Fatalf("caller mutation changed sealed body %q %v", actual, err)
	}
}

func TestInlineCompositionPartialFailurePreservesValidStages(t *testing.T) {
	e := newEnv(t)
	s := e.open(t, nil)
	defer s.Close()
	epoch := contract.NewEpoch()
	if _, err := s.RegisterEpoch(binding, epoch); err != nil {
		t.Fatal(err)
	}
	body := []byte("complete exact request")
	bad, good := makeRecord(epoch, 1, "/upload", nil, body, body), makeRecord(epoch, 2, "/upload", nil, body, nil)
	inputs := inlineInputs(bad, body, body)
	for i := range inputs {
		if inputs[i].Part == contract.PartResponseBody {
			inputs[i].Data = []byte("wrong digest")
		}
	}
	inputs = append(inputs, inlineInputs(good, body, nil)...)
	out, err := commitInlineFixture(s, binding, []*contract.ProducerRecord{bad, good}, inputs, project)
	if err != nil || out[0].Err == nil || out[1].Err != nil {
		t.Fatalf("partial %+v %v", out, err)
	}
	if rec, _, _ := s.RawRecord(bad.Identity.EvidenceID()); rec != nil {
		t.Fatal("rejected record published")
	}
	var kept bool
	if err := s.View(func(tx *Tx) error {
		kept = tx.GetRaw(bucketStaged, stagedKey(bad.Identity.EvidenceID(), contract.PartRequestBody)) != nil
		return nil
	}); err != nil || !kept {
		t.Fatalf("valid part lost %v", err)
	}
	out, err = commitInlineFixture(s, binding, []*contract.ProducerRecord{bad}, inlineInputs(bad, body, body), project)
	if err != nil || out[0].Err != nil {
		t.Fatalf("corrected retry %+v %v", out, err)
	}
}

func TestInlineCompositionFatalRollbackLeavesNoStagedBytes(t *testing.T) {
	e := newEnv(t)
	s := e.open(t, nil)
	defer s.Close()
	epoch := contract.NewEpoch()
	if _, err := s.RegisterEpoch(binding, epoch); err != nil {
		t.Fatal(err)
	}
	body := []byte("not committed on failed transaction")
	rec := makeRecord(epoch, 1, "/upload", nil, body, nil)
	abort := errors.New("abort publication")
	if _, err := commitInlineFixture(s, binding, []*contract.ProducerRecord{rec}, inlineInputs(rec, body, nil), func(*Tx, *contract.ProducerRecord, string) (contract.Observation, error) {
		return contract.Observation{}, abort
	}); !errors.Is(err, abort) {
		t.Fatalf("error %v", err)
	}
	if raw, _, _ := s.RawRecord(rec.Identity.EvidenceID()); raw != nil {
		t.Fatal("failed publication survived")
	}
	if err := s.View(func(tx *Tx) error {
		for _, bucket := range []string{bucketStaged, bucketBlobs, bucketBodies} {
			if err := tx.ForEach(bucket, "", "", func(string, []byte) error { t.Errorf("rollback left %s row", bucket); return nil }); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}

func TestInlineCompositionConflictingBodyRejectsOnlyItsOwner(t *testing.T) {
	e := newEnv(t)
	s := e.open(t, nil)
	defer s.Close()
	epoch := contract.NewEpoch()
	if _, err := s.RegisterEpoch(binding, epoch); err != nil {
		t.Fatal(err)
	}
	a, b := []byte("first valid body"), []byte("different body")
	first, conflict := makeRecord(epoch, 1, "/upload", nil, a, nil), makeRecord(epoch, 1, "/upload", nil, b, nil)
	inputs := append(inlineInputs(first, a, nil), inlineInputs(conflict, b, nil)...)
	out, err := s.CommitRecordsWithInline(binding, []*contract.ProducerRecord{first, conflict}, inputs, []int{0, 1}, project)
	if err != nil || out[0].Err != nil || out[1].Err == nil {
		t.Fatalf("conflict contaminated another owner: %+v %v", out, err)
	}
	if err := s.VerifyRecord(first.Identity.EvidenceID()); err != nil {
		t.Fatal(err)
	}
}
