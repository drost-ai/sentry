package retention

import (
	"encoding/json"
	"errors"
	"fmt"

	"github.com/drost-ai/sentry/internal/contract"
	"github.com/drost-ai/sentry/internal/store"
)

// checkRangeBatch proves nonoverlap for all runs in one receipt against a
// bounded ordered window from the same transaction (including its overlay).
// An incomplete window proves nothing: the caller must use the original
// per-run checks. The visit budget is shared across the whole metadata pass.
func checkRangeBatch(tx *store.Tx, r contract.DeletionReceipt, budget *int) (bool, error) {
	if r.Outcome != contract.IntentDone {
		return true, nil
	}
	if len(r.Runs) < 4 || budget == nil || *budget < 1 {
		return false, nil
	}
	maxRows := min(*budget, max(8, 4*len(r.Runs)))
	prefix := receiptPrefix(r)
	lo, hi := r.Runs[0].From, r.Runs[len(r.Runs)-1].To
	type row struct {
		key string
		idx receiptRange
	}
	var rows []row
	add := func(k string, raw []byte) error {
		var idx receiptRange
		if err := json.Unmarshal(raw, &idx); err != nil {
			return err
		}
		rows = append(rows, row{k, idx})
		return nil
	}
	key, raw, found, err := tx.SeekReverse(receiptRangeBucket, prefix, prefix+fmt.Sprintf("%016x", lo)+"\xff")
	if err != nil {
		return false, err
	}
	after := ""
	if found {
		if err := add(key, raw); err != nil {
			return false, err
		}
		after = key
	}
	complete := true
	end := prefix + fmt.Sprintf("%016x", hi) + "\xff"
	if err := tx.ForEach(receiptRangeBucket, prefix, after, func(k string, v []byte) error {
		if k > end {
			return store.ErrStop
		}
		if len(rows) == maxRows {
			complete = false
			return store.ErrStop
		}
		return add(k, v)
	}); err != nil {
		return false, err
	}
	*budget -= len(rows)
	if !complete {
		return false, nil
	}
	ids := make([]string, len(rows))
	for i, row := range rows {
		ids[i] = row.idx.Receipt
	}
	tx.Prefetch(receiptBucket, ids)
	receipts := map[string]*contract.DeletionReceipt{}
	var existing []contract.SequenceRun
	var priorTo uint64
	havePrior := false
	for _, row := range rows {
		old := receipts[row.idx.Receipt]
		if old == nil {
			old, err = readReceipt(tx, row.idx.Receipt)
			if err != nil {
				return false, err
			}
			receipts[row.idx.Receipt] = old
		}
		identity := contract.EvidenceIdentity{Installation: r.Installation, Target: r.Target, Producer: r.Producer, Epoch: r.Epoch}
		if old == nil || !sameReceiptScope(old, identity, r.Phase, contract.IntentDone) {
			return false, errors.New("existing receipt range has inconsistent source")
		}
		var interval contract.SequenceRun
		matched := false
		for _, run := range old.Runs {
			if row.key == prefix+fmt.Sprintf("%016x", run.From)+"\x00"+old.ReceiptID && row.idx.To == run.To {
				interval, matched = run, true
				break
			}
		}
		if !matched {
			return false, errors.New("existing receipt range does not match its proof")
		}
		if havePrior && interval.From <= priorTo {
			return false, errors.New("existing completed memberships overlap")
		}
		priorTo, havePrior = interval.To, true
		existing = append(existing, interval)
	}
	if sortedRangesOverlap(r.Runs, existing) {
		return false, errors.New("overlapping completed deletion membership")
	}
	return true, nil
}

// Both lists are sorted and internally nonoverlapping, as validated above
// and by the receipt constructor. The independent fuzz oracle uses all pairs.
func sortedRangesOverlap(proposed, existing []contract.SequenceRun) bool {
	next := 0
	for _, old := range existing {
		for next < len(proposed) && proposed[next].To < old.From {
			next++
		}
		if next < len(proposed) && proposed[next].From <= old.To {
			return true
		}
	}
	return false
}
