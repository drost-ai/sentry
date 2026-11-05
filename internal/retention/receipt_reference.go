package retention

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/drost-ai/sentry/internal/contract"
	"github.com/drost-ai/sentry/internal/store"
)

// Reuse the individual outcome alias until its record is retired. The value
// points to an actual immutable receipt, never a claim inferred from a gap.
const doneReferencePrefix = "\x02receipt\x00"

func parseDoneReference(raw []byte) (string, bool, error) {
	if !strings.HasPrefix(string(raw), doneReferencePrefix) {
		if len(raw) > 0 && raw[0] == 2 {
			return "", true, errors.New("unknown completed-outcome reference format")
		}
		return "", false, nil
	}
	id := string(raw[len(doneReferencePrefix):])
	if len(id) != 68 || !strings.HasPrefix(id, "dr1_") {
		return "", true, errors.New("invalid completed-outcome reference")
	}
	if b, err := hex.DecodeString(id[4:]); err != nil || len(b) != 32 {
		return "", true, errors.New("invalid completed-outcome reference digest")
	}
	return id, true, nil
}

func referenceMember(tx *store.Tx, rec store.MetadataRecord, phase string, r *contract.DeletionReceipt) (doneMember, error) {
	if !rec.Found || rec.Identity == (contract.EvidenceIdentity{}) || rec.RawExpiredAt == nil || (phase == KindDerived && rec.DerivedExpiredAt == nil) {
		return doneMember{}, errors.New("completed-outcome reference lacks matching expiry")
	}
	if r == nil || !sameReceiptScope(r, rec.Identity, phase, contract.IntentDone) {
		return doneMember{}, errors.New("completed-outcome reference has another source or phase")
	}
	for _, run := range r.Runs {
		if run.From <= rec.Identity.Sequence && rec.Identity.Sequence <= run.To {
			key := receiptPrefix(*r) + fmt.Sprintf("%016x", run.From) + "\x00" + r.ReceiptID
			var idx receiptRange
			found, err := tx.Get(receiptRangeBucket, key, &idx)
			if err != nil {
				return doneMember{}, err
			}
			if !found || idx.Receipt != r.ReceiptID || idx.To != run.To {
				return doneMember{}, errors.New("completed-outcome reference has no exact membership index")
			}
			return doneMember{receipt: r, run: run}, nil
		}
	}
	return doneMember{}, errors.New("completed-outcome reference names a receipt without the record")
}

func lookupDoneReference(tx *store.Tx, id, phase string, raw []byte) (doneMember, error) {
	rid, ref, err := parseDoneReference(raw)
	if err != nil {
		return doneMember{}, err
	}
	if !ref {
		return doneMember{}, errors.New("not a completed-outcome reference")
	}
	rec, err := tx.MetadataRecord(id)
	if err != nil {
		return doneMember{}, err
	}
	r, err := readReceipt(tx, rid)
	if err != nil {
		return doneMember{}, err
	}
	return referenceMember(tx, rec, phase, r)
}

// prefetchDoneReferences is a bounded performance hint. Parsing here only
// selects point keys to fetch; referenceMember/readReceipt remain authoritative
// in the caller's same transaction. Invalid hints never grant membership.
func prefetchDoneReferences(tx *store.Tx, ids []string) {
	aliases := make([]string, 0, 2*len(ids))
	for _, id := range ids {
		for _, phase := range []string{KindRaw, KindDerived} {
			aliases = append(aliases, phase+"\x00"+id)
		}
	}
	tx.Prefetch(bucketIntentOf, aliases)
	tx.Prefetch("records", ids)
	receipts := map[string]bool{}
	for _, key := range aliases {
		if rid, ref, err := parseDoneReference(tx.GetRaw(bucketIntentOf, key)); err == nil && ref {
			receipts[rid] = true
		}
	}
	receiptIDs := make([]string, 0, len(receipts))
	for rid := range receipts {
		receiptIDs = append(receiptIDs, rid)
	}
	tx.Prefetch(receiptBucket, receiptIDs)
	decoded := map[string]*contract.DeletionReceipt{}
	for _, rid := range receiptIDs {
		raw := tx.GetRaw(receiptBucket, rid)
		if len(raw) > maxReceiptBytes {
			continue
		}
		var r contract.DeletionReceipt
		if json.Unmarshal(raw, &r) == nil {
			decoded[rid] = &r
		}
	}
	var keys []string
	for _, id := range ids {
		rec, err := tx.MetadataRecord(id)
		if err != nil || !rec.Found {
			continue
		}
		for _, phase := range []string{KindRaw, KindDerived} {
			rid, ref, err := parseDoneReference(tx.GetRaw(bucketIntentOf, phase+"\x00"+id))
			if err != nil || !ref {
				continue
			}
			r := decoded[rid]
			if r == nil || !sameReceiptScope(r, rec.Identity, phase, contract.IntentDone) {
				continue
			}
			for _, run := range r.Runs {
				if run.From <= rec.Identity.Sequence && rec.Identity.Sequence <= run.To {
					keys = append(keys, receiptPrefix(*r)+fmt.Sprintf("%016x", run.From)+"\x00"+rid)
					break
				}
			}
		}
	}
	tx.Prefetch(receiptRangeBucket, keys)
}

func dropDoneReferences(tx *store.Tx, id string) error {
	for _, phase := range []string{KindRaw, KindDerived} {
		key := phase + "\x00" + id
		raw := tx.GetRaw(bucketIntentOf, key)
		if raw == nil {
			continue
		}
		_, ref, err := parseDoneReference(raw)
		if err != nil {
			return err
		}
		if !ref {
			return errors.New("retired metadata still has an individual outcome alias")
		}
		if err := tx.Delete(bucketIntentOf, key); err != nil {
			return err
		}
	}
	return nil
}

// Validation is explicit snapshot/recovery work, batched to avoid a database
// round trip for every retained pointer. Ordinary aliases keep their reader.
func validateDoneReferences(tx *store.Tx, add func(string, string) error) error {
	type item struct {
		key, id, phase string
		raw            []byte
	}
	var rows []item
	flush := func() error {
		ids := make([]string, len(rows))
		for i, r := range rows {
			ids[i] = r.id
		}
		prefetchDoneReferences(tx, ids)
		batch := rows
		rows = rows[:0]
		for _, r := range batch {
			if _, err := lookupDoneReference(tx, r.id, r.phase, r.raw); err != nil {
				if e := add(r.key, err.Error()); e != nil {
					return e
				}
			}
		}
		rows = rows[:0]
		return nil
	}
	if err := tx.ForEach(bucketIntentOf, "", "", func(k string, v []byte) error {
		_, ref, err := parseDoneReference(v)
		if err != nil {
			return add(k, err.Error())
		}
		if !ref {
			return nil
		}
		phase, id, ok := strings.Cut(k, "\x00")
		if !ok || (phase != KindRaw && phase != KindDerived) || !contract.ValidEvidenceID(id) {
			return add(k, "invalid completed-outcome reference key")
		}
		rows = append(rows, item{k, id, phase, append([]byte(nil), v...)})
		if len(rows) == 256 {
			return flush()
		}
		return nil
	}); err != nil {
		return err
	}
	return flush()
}
