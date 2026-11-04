package retention

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/drost-ai/sentry/internal/contract"
	"github.com/drost-ai/sentry/internal/seal"
	"github.com/drost-ai/sentry/internal/store"
)

// Boundary checks reject overlaps in the transaction snapshot and its own
// inserts, without confusing distinct source scopes.
func TestReceiptInsertionChecksBoundariesAndScopes(t *testing.T) {
	key := filepath.Join(t.TempDir(), "key")
	if _, err := seal.GenerateKeyFile(key, "test"); err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	s, err := store.Open(store.Options{Dir: dir, KeyFile: key, Installation: "insert-test"})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	receipt := func(target string) contract.DeletionReceipt {
		return contract.DeletionReceipt{Target: target, Producer: "gw-1", Epoch: "0123456789abcdef", Phase: KindRaw, Outcome: contract.IntentDone, ReceiptID: "dr1_" + strings.Repeat("a", 64)}
	}
	if err := s.Update(func(tx *store.Tx) error {
		put := func(r contract.DeletionReceipt, run contract.SequenceRun) error {
			return tx.Put(receiptRangeBucket, receiptPrefix(r)+fmt.Sprintf("%016x", run.From)+"\x00"+r.ReceiptID, receiptRange{To: run.To, Receipt: r.ReceiptID})
		}
		owner := receipt("demo")
		other := receipt("another")
		if err := put(owner, contract.SequenceRun{From: 10, To: 12}); err != nil {
			return err
		}
		if err := put(other, contract.SequenceRun{From: 2, To: 2}); err != nil {
			return err
		}
		insert := func(r contract.DeletionReceipt, from, to uint64) error {
			run := contract.SequenceRun{From: from, To: to}
			if err := checkRangeInsert(tx, r, run); err != nil {
				return err
			}
			return put(r, run)
		}
		for _, seq := range []uint64{1, 3, 5} {
			if err := insert(owner, seq, seq); err != nil {
				return err
			}
		}
		for _, run := range []contract.SequenceRun{{From: 10, To: 10}, {From: 8, To: 11}, {From: 3, To: 3}} {
			if err := checkRangeInsert(tx, owner, run); err == nil || !strings.Contains(err.Error(), "overlapping") {
				t.Fatalf("insertion crossed neighbor or existing member %+v: %v", run, err)
			}
		}
		// An empty scope does not change another source's populated index.
		fresh := receipt("empty")
		if err := insert(fresh, 1, 1); err != nil {
			return err
		}
		if err := checkRangeInsert(tx, other, contract.SequenceRun{From: 2, To: 2}); err == nil {
			t.Fatal("insertion crossed identity scope")
		}
		if err := checkRangeInsert(tx, fresh, contract.SequenceRun{From: 1, To: 1}); err == nil {
			t.Fatal("insertion missed duplicate without successor")
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}
