package retention

import (
	"encoding/json"
	"fmt"
	"strings"

	"github.com/drost-ai/sentry/internal/contract"
	"github.com/drost-ai/sentry/internal/store"
)

// ValidateMetadata checks provenance and its indexes without changing them.
// Like the existing catalog validator it is an explicit backup/recovery check,
// not a foreground health scan of the whole catalog.
func ValidateMetadata(tx *store.Tx, limit int) ([]store.Problem, error) {
	var out []store.Problem
	add := func(id, why string) error {
		out = append(out, store.Problem{Check: "metadata_history", Subject: id, Detail: why, Repair: "restore consistent metadata from a verified backup; do not invent membership"})
		if len(out) >= limit {
			return store.ErrStop
		}
		return nil
	}
	err := tx.ForEach(receiptBucket, "", "", func(id string, _ []byte) error {
		r, err := readReceipt(tx, id)
		if err != nil {
			return add(id, err.Error())
		}
		for _, run := range r.Runs {
			var idx receiptRange
			key := receiptPrefix(*r) + fmt.Sprintf("%016x", run.From) + "\x00" + r.ReceiptID
			if found, err := tx.Get(receiptRangeBucket, key, &idx); err != nil {
				return err
			} else if !found || idx.Receipt != r.ReceiptID || idx.To != run.To {
				return add(id, "receipt membership index missing or inconsistent")
			}
		}
		if string(tx.GetRaw(receiptExpiry, store.TimeKey(r.LastOutcomeAt)+"\x00"+id)) != id {
			return add(id, "receipt expiry index missing")
		}
		return nil
	})
	if err != nil || len(out) >= limit {
		return out, err
	}
	lastPrefix := ""
	var lastEnd uint64
	err = tx.ForEach(receiptRangeBucket, "", "", func(k string, raw []byte) error {
		var idx receiptRange
		if err := json.Unmarshal(raw, &idx); err != nil {
			return add(k, "invalid membership index row")
		}
		r, err := readReceipt(tx, idx.Receipt)
		if err != nil || r == nil {
			return add(k, "membership index has no valid receipt")
		}
		prefix := receiptPrefix(*r)
		matched := false
		var from uint64
		for _, run := range r.Runs {
			if k == prefix+fmt.Sprintf("%016x", run.From)+"\x00"+r.ReceiptID && idx.To == run.To {
				matched = true
				from = run.From
				break
			}
		}
		if !matched {
			return add(k, "membership index points outside its receipt")
		}
		if r.Outcome == contract.IntentDone {
			if prefix == lastPrefix && from <= lastEnd {
				return add(k, "completed deletion memberships overlap")
			}
			lastPrefix, lastEnd = prefix, idx.To
		}
		return nil
	})
	if err != nil || len(out) >= limit {
		return out, err
	}
	err = tx.ForEach(receiptExpiry, "", "", func(k string, v []byte) error {
		r, err := readReceipt(tx, string(v))
		if err != nil || r == nil || k != store.TimeKey(r.LastOutcomeAt)+"\x00"+string(v) {
			return add(k, "expiry index has no matching receipt")
		}
		return nil
	})
	if err != nil || len(out) >= limit {
		return out, err
	}
	err = tx.ForEach(tombstoneDue, "", "", func(k string, v []byte) error {
		i := strings.LastIndexByte(k, 0)
		if i < 0 {
			return add(k, "invalid tombstone queue key")
		}
		id := k[i+1:]
		r, err := tx.MetadataRecord(id)
		if err != nil || !r.Found || r.DerivedExpiredAt == nil || r.Target != string(v) || k != store.TimeKey(*r.DerivedExpiredAt)+"\x00"+id {
			return add(id, "tombstone queue does not match its record")
		}
		if tx.GetRaw(outcomeRefs, id) != nil {
			return add(id, "queued tombstone has uncompacted outcomes")
		}
		for _, phase := range []string{KindRaw, KindDerived} {
			receipt, err := doneReceipt(tx, r.Identity, phase)
			if err != nil || receipt == nil {
				return add(id, "queued tombstone lacks exact deletion provenance")
			}
		}
		return nil
	})
	if err != nil || len(out) >= limit {
		return out, err
	}
	err = validateCatalogPairs(tx, add)
	if err != nil || len(out) >= limit {
		return out, err
	}
	err = validateLifecycle(tx, add)
	if err != nil || len(out) >= limit {
		return out, err
	}
	err = validateDoneReferences(tx, add)
	return out, err
}

func CheckMetadata(tx *store.Tx) error {
	if err := tx.ValidateJournalAccounting(); err != nil {
		return err
	}
	problems, err := ValidateMetadata(tx, 64)
	if err != nil {
		return err
	}
	if len(problems) > 0 {
		return fmt.Errorf("metadata history validation failed: %s", problems[0].String())
	}
	return nil
}
