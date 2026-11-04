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

// The cache owns all inserts during one call; existing neighbors remain in the
// transaction snapshot. These cases check its boundaries independently of the
// full membership/compaction regression on both backends.
func TestReceiptInsertionCacheRechecksItsBoundaries(t *testing.T) {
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
		var c rangeInserter
		insert := func(r contract.DeletionReceipt, from, to uint64) error {
			run := contract.SequenceRun{From: from, To: to}
			if err := c.check(tx, r, run); err != nil {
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
			if err := c.check(tx, owner, run); err == nil || !strings.Contains(err.Error(), "overlapping") {
				t.Fatalf("cache crossed neighbor or inserted member %+v: %v", run, err)
			}
		}
		// No successor in this different scope. A cached infinite empty suffix
		// must not be reused for another source's populated index.
		fresh := receipt("empty")
		c = rangeInserter{}
		if err := insert(fresh, 1, 1); err != nil {
			return err
		}
		if err := c.check(tx, other, contract.SequenceRun{From: 2, To: 2}); err == nil {
			t.Fatal("cache crossed identity scope")
		}
		if err := c.check(tx, fresh, contract.SequenceRun{From: 1, To: 1}); err == nil {
			t.Fatal("cache missed duplicate without successor")
		}
		// Read complexity is checked without wall-clock batch adaptation: sixty-four
		// disjoint insertions in one known-empty scope need only its two boundary reads.
		c = rangeInserter{}
		before := s.BackendReads()
		budget := receipt("budget")
		for i := uint64(1); i <= 127; i += 2 {
			if err := insert(budget, i, i); err != nil {
				return err
			}
		}
		if reads := s.BackendReads() - before; reads != 2 {
			t.Fatalf("empty interval was queried repeatedly: %d reads", reads)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}
