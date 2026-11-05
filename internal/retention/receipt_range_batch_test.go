package retention_test

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"testing"
	"time"

	"github.com/drost-ai/sentry/internal/contract"
	"github.com/drost-ai/sentry/internal/retention"
	"github.com/drost-ai/sentry/internal/store"
)

func indexedReceipt(t *testing.T, e *env, tx *store.Tx, runs []contract.SequenceRun) contract.DeletionReceipt {
	t.Helper()
	gen, err := tx.NextSequence("metadata_receipt_generation")
	if err != nil {
		t.Fatal(err)
	}
	r := contract.DeletionReceipt{Format: contract.FormatDeletionReceipt, Installation: inst, Target: e.binding.Target, Producer: e.binding.Producer, Epoch: e.epoch, Phase: retention.KindRaw, Outcome: contract.IntentDone, PolicyRevision: 1, FirstOutcomeAt: e.now(), LastOutcomeAt: e.now(), Generation: gen, Runs: runs, RestoreIncarnation: e.st.Incarnation()}
	for _, run := range runs {
		r.Members += run.To - run.From + 1
	}
	raw, _ := json.Marshal(r)
	sum := sha256.Sum256(raw)
	r.ReceiptID = "dr1_" + hex.EncodeToString(sum[:])
	if err := tx.Put("deletion_receipts", r.ReceiptID, r); err != nil {
		t.Fatal(err)
	}
	if err := tx.PutRaw("deletion_receipt_expiry", store.TimeKey(r.LastOutcomeAt)+"\x00"+r.ReceiptID, []byte(r.ReceiptID)); err != nil {
		t.Fatal(err)
	}
	for _, run := range runs {
		if err := tx.Put("deletion_receipt_ranges", receiptIndexKey(r, run), map[string]any{"receipt_id": r.ReceiptID, "to_sequence": run.To}); err != nil {
			t.Fatal(err)
		}
	}
	return r
}
func rangeProposal(e *env, runs []contract.SequenceRun) contract.DeletionReceipt {
	return contract.DeletionReceipt{Installation: inst, Target: e.binding.Target, Producer: e.binding.Producer, Epoch: e.epoch, Phase: retention.KindRaw, Outcome: contract.IntentDone, Runs: runs}
}
func TestReceiptRangeBatchMatchesExactOverlapOracle(t *testing.T) {
	cases := []struct {
		name             string
		old, proposed    []contract.SequenceRun
		budget           int
		overlap, handled bool
	}{
		{"interleaved gaps", []contract.SequenceRun{{From: 1, To: 1}, {From: 3, To: 3}, {From: 5, To: 5}, {From: 7, To: 7}}, []contract.SequenceRun{{From: 2, To: 2}, {From: 4, To: 4}, {From: 6, To: 6}, {From: 8, To: 8}}, 32, false, true},
		{"predecessor overlap", []contract.SequenceRun{{From: 1, To: 3}}, []contract.SequenceRun{{From: 3, To: 3}, {From: 5, To: 5}, {From: 7, To: 7}, {From: 9, To: 9}}, 32, true, false},
		{"interior overlap", []contract.SequenceRun{{From: 4, To: 4}}, []contract.SequenceRun{{From: 2, To: 2}, {From: 4, To: 4}, {From: 6, To: 6}, {From: 8, To: 8}}, 32, true, false},
		{"future only", []contract.SequenceRun{{From: 20, To: 21}}, []contract.SequenceRun{{From: 2, To: 2}, {From: 4, To: 4}, {From: 6, To: 6}, {From: 8, To: 8}}, 32, false, true},
		{"empty", nil, []contract.SequenceRun{{From: 2, To: 2}, {From: 4, To: 4}, {From: 6, To: 6}, {From: 8, To: 8}}, 32, false, true},
		{"bounded fallback catches later overlap", []contract.SequenceRun{{From: 1, To: 1}, {From: 3, To: 3}, {From: 5, To: 5}, {From: 7, To: 9}}, []contract.SequenceRun{{From: 2, To: 2}, {From: 4, To: 4}, {From: 6, To: 6}, {From: 8, To: 8}}, 1, true, false},
		{"bounded fallback succeeds", []contract.SequenceRun{{From: 1, To: 1}, {From: 3, To: 3}, {From: 5, To: 5}, {From: 7, To: 7}}, []contract.SequenceRun{{From: 2, To: 2}, {From: 4, To: 4}, {From: 6, To: 6}, {From: 8, To: 8}}, 1, false, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			e := newEnv(t)
			if err := e.st.Update(func(tx *store.Tx) error {
				if len(c.old) > 0 {
					indexedReceipt(t, e, tx, c.old)
				}
				return nil
			}); err != nil {
				t.Fatal(err)
			}
			err := e.st.Update(func(tx *store.Tx) error {
				handled, left, err := retention.CheckReceiptRangesForTest(tx, rangeProposal(e, c.proposed), c.budget)
				if (err != nil) != c.overlap {
					t.Fatalf("overlap=%v got%v", c.overlap, err)
				}
				if !c.overlap && handled != c.handled {
					t.Fatalf("handled=%v want%v", handled, c.handled)
				}
				if left < 0 || left > c.budget {
					t.Fatalf("budget escaped: %d", left)
				}
				return nil
			})
			if err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestReceiptRangeBatchSeesOwnWritesAndRejectsCorruptIndexes(t *testing.T) {
	for _, mode := range []string{"own_overlap", "altered_bound", "altered_bound_in_gap", "foreign_scope", "missing_receipt"} {
		t.Run(mode, func(t *testing.T) {
			e := newEnv(t)
			if err := e.st.Update(func(tx *store.Tx) error {
				r := indexedReceipt(t, e, tx, []contract.SequenceRun{{From: 1, To: 1}, {From: 3, To: 3}, {From: 5, To: 5}, {From: 7, To: 7}})
				proposed := []contract.SequenceRun{{From: 2, To: 2}, {From: 4, To: 4}, {From: 6, To: 6}, {From: 8, To: 8}}
				switch mode {
				case "own_overlap":
					proposed[1] = contract.SequenceRun{From: 3, To: 3}
				case "altered_bound_in_gap":
					proposed = []contract.SequenceRun{{From: 2, To: 2}, {From: 6, To: 6}, {From: 8, To: 8}, {From: 10, To: 10}}
					if err := tx.Put("deletion_receipt_ranges", receiptIndexKey(r, r.Runs[1]), map[string]any{"receipt_id": r.ReceiptID, "to_sequence": uint64(4)}); err != nil {
						return err
					}
				case "foreign_scope":
					old := r
					r.Target, r.ReceiptID = "other-target", ""
					encoded, _ := json.Marshal(r)
					sum := sha256.Sum256(encoded)
					r.ReceiptID = "dr1_" + hex.EncodeToString(sum[:])
					if err := tx.Put("deletion_receipts", r.ReceiptID, r); err != nil {
						return err
					}
					for _, run := range old.Runs {
						if err := tx.Delete("deletion_receipt_ranges", receiptIndexKey(old, run)); err != nil {
							return err
						}
						indexed := r
						indexed.Target = old.Target
						if err := tx.Put("deletion_receipt_ranges", receiptIndexKey(indexed, run), map[string]any{"receipt_id": r.ReceiptID, "to_sequence": run.To}); err != nil {
							return err
						}
					}
				case "altered_bound":
					if err := tx.Put("deletion_receipt_ranges", receiptIndexKey(r, r.Runs[1]), map[string]any{"receipt_id": r.ReceiptID, "to_sequence": uint64(4)}); err != nil {
						return err
					}
				case "missing_receipt":
					if err := tx.Delete("deletion_receipts", r.ReceiptID); err != nil {
						return err
					}
				}
				if _, _, err := retention.CheckReceiptRangesForTest(tx, rangeProposal(e, proposed), 64); err == nil {
					t.Fatal("inconsistent/overlapping index accepted")
				}
				return nil
			}); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestFragmentedReceiptInsertionUsesBoundedRangeReads(t *testing.T) {
	e := newEnv(t)
	const count = 128
	ids := make([]string, 0, count)
	for i := 0; i < count; i++ {
		ids = append(ids, e.commitInline(fmt.Sprintf("/bounded-range/%d", i), []byte("body")))
	}
	if err := e.st.Update(func(tx *store.Tx) error {
		for i, id := range ids {
			if i%2 == 0 {
				if err := tx.ProtectEvidence("assessment", "range-holes", e.binding.Target, []string{id}); err != nil {
					return err
				}
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	e.archiveAll()
	e.apply(e.spec(time.Hour, time.Hour))
	e.advance(2 * time.Hour)
	e.run()
	settleAll(t, e)
	m := metadataService(t, e, 60)
	metadataSteps(t, m, 6)
	e.advance(61 * time.Second)
	retention.SetMetadataBatchForTest(m, 256)
	before := e.st.BackendReads()
	var st retention.MetadataStats
	var err error
	for i := 0; i < 4; i++ {
		retention.SetMetadataBatchForTest(m, 256)
		st, err = m.Step()
		if err != nil || st.CompactedOutcomes == 128 {
			break
		}
	}
	reads := e.st.BackendReads() - before
	if err != nil || st.CompactedOutcomes != 128 {
		t.Fatalf("incomplete fragmented work %+v %v", st, err)
	}
	if err := e.st.View(retention.CheckMetadata); err != nil {
		t.Fatal(err)
	}
	for _, r := range receipts(t, e) {
		for _, run := range r.Runs {
			if run.From != run.To || run.From%2 != 0 {
				t.Fatal("protected hole was filled")
			}
		}
	}
	t.Logf("128 fragmented outcomes: %d backend reads", reads)
	if e.dsn != "" && reads > 100 {
		t.Fatalf("per-run searches remain: %d", reads)
	}
}
