package retention_test

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/drost-ai/sentry/internal/action"
	"github.com/drost-ai/sentry/internal/assessments"
	"github.com/drost-ai/sentry/internal/contract"
	"github.com/drost-ai/sentry/internal/retention"
	"github.com/drost-ai/sentry/internal/store"
)

func receiptIndexKey(r contract.DeletionReceipt, run contract.SequenceRun) string {
	return strings.Join([]string{r.Target, r.Producer, r.Epoch, r.Phase, r.Outcome}, "\x00") + "\x00" + fmt.Sprintf("%016x", run.From) + "\x00" + r.ReceiptID
}

func TestMetadataLookupRejectsAlteredRangeBounds(t *testing.T) {
	e := newEnv(t)
	for i := 0; i < 3; i++ {
		e.commitInline("/range-bound", []byte("body"))
	}
	e.archiveAll()
	e.apply(e.spec(time.Hour, time.Hour))
	e.advance(2 * time.Hour)
	e.run()
	settleAll(t, e)
	e.advance(time.Minute)
	m := metadataService(t, e, 60)
	metadataSteps(t, m, 8)
	rs := receipts(t, e)
	if len(rs) != 2 {
		t.Fatalf("receipts %d", len(rs))
	}
	r := rs[0]
	run := r.Runs[0]
	if err := e.st.Update(func(tx *store.Tx) error {
		return tx.Put("deletion_receipt_ranges", receiptIndexKey(r, run), map[string]any{"to_sequence": run.To + 1, "receipt_id": r.ReceiptID})
	}); err != nil {
		t.Fatal(err)
	}
	id := contract.EvidenceIdentity{Installation: inst, Target: r.Target, Producer: r.Producer, Epoch: r.Epoch, Sequence: run.From}
	if _, err := m.LookupDone(id, r.Phase); err == nil {
		t.Fatal("altered range bound was accepted because the queried sequence still belonged to the receipt")
	}
}

func TestMetadataRangeCacheDoesNotCoverAnUnindexedReceiptRun(t *testing.T) {
	e := newEnv(t)
	ids := []string{}
	for i := 0; i < 5; i++ {
		ids = append(ids, e.commitInline("/fragment-cache", []byte("body")))
	}
	if err := e.st.Update(func(tx *store.Tx) error {
		return tx.ProtectEvidence("assessment", contract.NewID("as"), "demo-web", ids[2:3])
	}); err != nil {
		t.Fatal(err)
	}
	e.archiveAll()
	e.apply(e.spec(time.Hour, time.Hour))
	e.advance(2 * time.Hour)
	e.run()
	settleAll(t, e)
	e.advance(time.Minute)
	m := metadataService(t, e, 60)
	metadataSteps(t, m, 8)
	var key string
	for _, r := range receipts(t, e) {
		if r.Phase == retention.KindRaw && len(r.Runs) == 2 {
			key = receiptIndexKey(r, r.Runs[1])
		}
	}
	if key == "" {
		t.Fatal("fragmented receipt was not exercised")
	}
	if err := e.st.Update(func(tx *store.Tx) error { return tx.Delete("deletion_receipt_ranges", key) }); err != nil {
		t.Fatal(err)
	}
	cfg := m.Config()
	cfg.Tombstones.LookupSeconds = 60
	m, err := retention.NewMetadata(e.st, cfg, []retention.ReferenceIndexer{{Name: "actions", Bucket: "actions", Index: action.IndexMetadataReferences}, {Name: "assessments", Bucket: assessments.Bucket, Index: assessments.IndexMetadataReferences}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	before, err := m.Stats()
	if err != nil {
		t.Fatal(err)
	}
	if _, err = m.Step(); err == nil {
		t.Fatal("receipt's other run covered a missing membership index")
	}
	after, err := m.Stats()
	if err != nil || after != before {
		t.Fatalf("failed step changed progress: %+v %v", after, err)
	}
	if err := e.st.View(func(tx *store.Tx) error {
		for _, id := range ids {
			r, err := tx.MetadataRecord(id)
			if err != nil {
				return err
			}
			if !r.Found {
				return fmt.Errorf("tombstone %s disappeared after failed step", id)
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}
