package retention_test

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"testing"
	"time"

	"github.com/drost-ai/sentry/internal/contract"
	"github.com/drost-ai/sentry/internal/retention"
	"github.com/drost-ai/sentry/internal/store"
)

func requireMetadataContinuation(t *testing.T, e *env, name string) {
	t.Helper()
	if err := e.st.View(func(tx *store.Tx) error {
		var s struct {
			After string
			Cut   time.Time
		}
		found, err := tx.Get("metadata_lifecycle", name, &s)
		if err != nil {
			return err
		}
		if !found || s.After == "" || s.Cut.IsZero() {
			t.Fatalf("fixture did not persist an unfinished %s scan: %+v", name, s)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}

func TestMetadataOutcomeHorizonExtensionClampsResumedCutoff(t *testing.T) {
	for _, paired := range []bool{false, true} {
		name := "individual"
		cursor := "outcome_scan"
		if paired {
			name = "paired"
			cursor = "pair_scan"
		}
		t.Run(name, func(t *testing.T) {
			e, ids := terminalFixture(t, 12, true)
			if !paired {
				legacyCatalogOutcomes(t, e, ids)
			}
			m := metadataService(t, e, 60)
			metadataSteps(t, m, 6)
			e.advance(61 * time.Second)
			retention.SetMetadataBatchForTest(m, 8)
			before, err := m.Step()
			if err != nil {
				t.Fatal(err)
			}
			if before.CompactedOutcomes == 0 || before.CompactedOutcomes >= 24 {
				t.Fatalf("no partial outcome pass: %+v", before)
			}
			requireMetadataContinuation(t, e, cursor)
			e.reopen()
			m = metadataService(t, e, 3600)
			after, err := m.Step()
			if err != nil {
				t.Fatal(err)
			}
			if after.CompactedOutcomes != before.CompactedOutcomes {
				t.Fatalf("cached cutoff crossed the extended horizon: before%+v after%+v", before, after)
			}
			e.advance(time.Hour)
			after = metadataSteps(t, m, 16)
			if after.CompactedOutcomes != 24 {
				t.Fatalf("extended outcomes did not eventually finish: %+v", after)
			}
		})
	}
}

func TestMetadataTombstoneHorizonExtensionClampsResumedCutoff(t *testing.T) {
	e, _ := terminalFixture(t, 12, true)
	m := metadataService(t, e, 60)
	metadataSteps(t, m, 6)
	e.advance(61 * time.Second)
	metadataSteps(t, m, 12)
	cfg := m.Config()
	cfg.Tombstones.LookupSeconds = 60
	m = terminalService(t, e, cfg)
	retention.SetMetadataBatchForTest(m, 8)
	before, err := m.Step()
	if err != nil {
		t.Fatal(err)
	}
	if before.Tombstones == 0 || before.Tombstones >= 12 {
		t.Fatalf("no partial tombstone pass: %+v", before)
	}
	requireMetadataContinuation(t, e, "tombstone_scan")
	e.reopen()
	cfg.Tombstones.LookupSeconds = 3600
	m = terminalService(t, e, cfg)
	after, err := m.Step()
	if err != nil {
		t.Fatal(err)
	}
	if after.Tombstones != before.Tombstones {
		t.Fatalf("cached cutoff removed history promised by the new horizon: before%+v after%+v", before, after)
	}
	e.advance(time.Hour)
	after = metadataSteps(t, m, 12)
	if after.Tombstones != 12 {
		t.Fatalf("extended tombstones did not eventually finish: %+v", after)
	}
}

func TestMetadataReceiptHorizonExtensionClampsResumedCutoff(t *testing.T) {
	e := newEnv(t)
	e.commitInline("/cancelled-history", []byte("body"))
	// Valid already-compacted cancellation history for repeated attempts on
	// one real record. Cancelled ranges may overlap and do not pin raw bytes.
	if err := e.st.Update(func(tx *store.Tx) error {
		for i := 0; i < 12; i++ {
			gen, err := tx.NextSequence("metadata_receipt_generation")
			if err != nil {
				return err
			}
			r := contract.DeletionReceipt{Format: contract.FormatDeletionReceipt, Installation: inst, Target: e.binding.Target, Producer: e.binding.Producer, Epoch: e.epoch, PolicyRevision: 1, Phase: retention.KindRaw, Outcome: contract.IntentCancelled, FirstOutcomeAt: e.now(), LastOutcomeAt: e.now(), RestoreIncarnation: e.st.Incarnation(), Generation: gen, Members: 1, Runs: []contract.SequenceRun{{From: 1, To: 1}}}
			raw, _ := json.Marshal(r)
			sum := sha256.Sum256(raw)
			r.ReceiptID = "dr1_" + hex.EncodeToString(sum[:])
			if err := tx.Put("deletion_receipts", r.ReceiptID, r); err != nil {
				return err
			}
			if err := tx.Put("deletion_receipt_ranges", receiptIndexKey(r, r.Runs[0]), map[string]any{"to_sequence": uint64(1), "receipt_id": r.ReceiptID}); err != nil {
				return err
			}
			if err := tx.PutRaw("deletion_receipt_expiry", store.TimeKey(r.LastOutcomeAt)+"\x00"+r.ReceiptID, []byte(r.ReceiptID)); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	cfg := retention.MetadataConfig{}
	cfg.Outcomes.ReceiptRetainSeconds = 60
	m := terminalService(t, e, cfg)
	metadataSteps(t, m, 6)
	if err := e.st.View(retention.CheckMetadata); err != nil {
		t.Fatal(err)
	}
	e.advance(61 * time.Second)
	retention.SetMetadataBatchForTest(m, 8)
	before, err := m.Step()
	if err != nil {
		t.Fatal(err)
	}
	if before.ReceiptsExpired == 0 || before.ReceiptsExpired >= 12 {
		t.Fatalf("no partial receipt pass: %+v", before)
	}
	requireMetadataContinuation(t, e, "receipt_scan")
	e.reopen()
	cfg.Outcomes.ReceiptRetainSeconds = 3600
	m = terminalService(t, e, cfg)
	after, err := m.Step()
	if err != nil {
		t.Fatal(err)
	}
	if after.ReceiptsExpired != before.ReceiptsExpired {
		t.Fatalf("cached cutoff expired promised receipts: before%+v after%+v", before, after)
	}
	e.advance(time.Hour)
	after = metadataSteps(t, m, 12)
	if after.ReceiptsExpired != 12 {
		t.Fatalf("extended receipts did not eventually expire: %+v", after)
	}
}
