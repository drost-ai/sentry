package retention

import (
	"encoding/json"
	"errors"
	"fmt"
	"github.com/drost-ai/sentry/internal/catalog/writerdiag"
	"strings"

	"github.com/drost-ai/sentry/internal/archive"
	"github.com/drost-ai/sentry/internal/contract"
	"github.com/drost-ai/sentry/internal/store"
)

const receiptExpiry = "deletion_receipt_expiry"

func readReceipt(tx *store.Tx, id string) (*contract.DeletionReceipt, error) {
	raw := tx.GetRaw(receiptBucket, id)
	if raw == nil {
		return nil, nil
	}
	if len(raw) > maxReceiptBytes {
		return nil, errors.New("oversized deletion receipt")
	}
	var r contract.DeletionReceipt
	if err := json.Unmarshal(raw, &r); err != nil {
		return nil, err
	}
	if r.ReceiptID != id || receiptDigest(r) != id || r.Format != contract.FormatDeletionReceipt || r.Installation != tx.Store().Installation() || !contract.ValidName(r.Target) || !contract.ValidName(r.Producer) || !contract.ValidEpoch(r.Epoch) || r.PolicyRevision < 1 || (r.Phase != KindRaw && r.Phase != KindDerived) || !finished(r.Outcome) || r.Generation == 0 || r.FirstOutcomeAt.IsZero() || r.LastOutcomeAt.Before(r.FirstOutcomeAt) || len(r.Runs) == 0 || len(r.Runs) > maxReceiptRuns {
		return nil, fmt.Errorf("invalid deletion receipt %s", id)
	}
	n, prev := uint64(0), uint64(0)
	for _, run := range r.Runs {
		if run.From == 0 || run.To < run.From || run.From <= prev || run.To-run.From >= maxReceiptMembers || n > maxReceiptMembers-(run.To-run.From+1) {
			return nil, fmt.Errorf("invalid deletion receipt membership %s", id)
		}
		n += run.To - run.From + 1
		prev = run.To
	}
	if n != r.Members || r.CatalogOnly > n {
		return nil, fmt.Errorf("inconsistent deletion receipt counts %s", id)
	}
	return &r, nil
}

func containsSequence(r *contract.DeletionReceipt, seq uint64) bool {
	for _, run := range r.Runs {
		if seq >= run.From && seq <= run.To {
			return true
		}
	}
	return false
}
func sameReceiptScope(r *contract.DeletionReceipt, id contract.EvidenceIdentity, phase, outcome string) bool {
	return r.Installation == id.Installation && r.Target == id.Target && r.Producer == id.Producer && r.Epoch == id.Epoch && r.Phase == phase && r.Outcome == outcome
}
func rangePrefix(id contract.EvidenceIdentity, phase, outcome string) string {
	return strings.Join([]string{id.Target, id.Producer, id.Epoch, phase, outcome}, "\x00") + "\x00"
}

// Done membership is nonoverlapping per source and phase. One predecessor
// lookup is enough, and insertion checks this invariant transactionally.
func doneReceipt(tx *store.Tx, id contract.EvidenceIdentity, phase string) (*contract.DeletionReceipt, error) {
	raw := tx.GetRaw(bucketIntentOf, phase+"\x00"+id.EvidenceID())
	if _, ref, err := parseDoneReference(raw); err != nil {
		return nil, err
	} else if ref {
		member, err := lookupDoneReference(tx, id.EvidenceID(), phase, raw)
		return member.receipt, err
	}
	member, err := lookupDoneMember(tx, id, phase)
	return member.receipt, err
}

type doneMember struct {
	receipt *contract.DeletionReceipt
	run     contract.SequenceRun
}

func lookupDoneMember(tx *store.Tx, id contract.EvidenceIdentity, phase string) (out doneMember, err error) {
	prefix := rangePrefix(id, phase, contract.IntentDone)
	key, raw, found, err := tx.SeekReverse(receiptRangeBucket, prefix, prefix+fmt.Sprintf("%016x", id.Sequence)+"\xff")
	if err != nil || !found {
		return out, err
	}
	var idx receiptRange
	if err := json.Unmarshal(raw, &idx); err != nil {
		return out, err
	}
	if idx.To < id.Sequence {
		return out, nil
	}
	r, err := readReceipt(tx, idx.Receipt)
	if err != nil {
		return out, err
	}
	if r == nil || !sameReceiptScope(r, id, phase, contract.IntentDone) || !containsSequence(r, id.Sequence) {
		return out, errors.New("deletion receipt index is inconsistent")
	}
	// Validate exactly the indexed run, not every run named by the receipt.
	// A missing or altered index for a different run must still be detected.
	for _, run := range r.Runs {
		if key == prefix+fmt.Sprintf("%016x", run.From)+"\x00"+r.ReceiptID && idx.To == run.To && run.From <= id.Sequence && id.Sequence <= run.To {
			return doneMember{receipt: r, run: run}, nil
		}
	}
	return out, errors.New("deletion receipt range is inconsistent")
}

// doneMembers belongs to one compactTombstones call and its transaction.
// That call never mutates receipt indexes. A validated nonoverlapping range
// therefore answers later members of that same range without another seek.
// Do not reuse this cache across a transaction or after an index mutation.
// Its size is bounded by the caller's two lookups per bounded batch record.
type doneMembers struct {
	tx       *store.Tx
	ranges   map[string][]doneMember
	receipts map[string]*contract.DeletionReceipt
}

func (c *doneMembers) lookup(id contract.EvidenceIdentity, phase string) (*contract.DeletionReceipt, error) {
	raw := c.tx.GetRaw(bucketIntentOf, phase+"\x00"+id.EvidenceID())
	if rid, ref, err := parseDoneReference(raw); err != nil {
		return nil, err
	} else if ref {
		r := c.receipts[rid]
		if r == nil {
			r, err = readReceipt(c.tx, rid)
			if err != nil {
				return nil, err
			}
			if c.receipts == nil {
				c.receipts = map[string]*contract.DeletionReceipt{}
			}
			c.receipts[rid] = r
		}
		rec, err := c.tx.MetadataRecord(id.EvidenceID())
		if err != nil {
			return nil, err
		}
		member, err := referenceMember(c.tx, rec, phase, r)
		return member.receipt, err
	}
	key := id.Installation + "\x00" + rangePrefix(id, phase, contract.IntentDone)
	for _, member := range c.ranges[key] {
		if member.run.From <= id.Sequence && id.Sequence <= member.run.To {
			return member.receipt, nil
		}
	}
	member, err := lookupDoneMember(c.tx, id, phase)
	if err != nil || member.receipt == nil {
		return nil, err
	}
	if c.ranges == nil {
		c.ranges = map[string][]doneMember{}
	}
	c.ranges[key] = append(c.ranges[key], member)
	return member.receipt, nil
}

func checkRangeInsert(tx *store.Tx, r contract.DeletionReceipt, run contract.SequenceRun) error {
	if r.Outcome != contract.IntentDone {
		return nil
	}
	prefix := receiptPrefix(r)
	_, raw, found, err := tx.SeekReverse(receiptRangeBucket, prefix, prefix+fmt.Sprintf("%016x", run.From)+"\xff")
	if err != nil {
		return err
	}
	if found {
		var prior receiptRange
		if err := json.Unmarshal(raw, &prior); err != nil {
			return err
		}
		if prior.To >= run.From {
			return errors.New("overlapping completed deletion membership")
		}
	}
	key, _, found, err := tx.SeekAfter(receiptRangeBucket, prefix, prefix+fmt.Sprintf("%016x", run.From)+"\x00")
	if err != nil {
		return err
	}
	if found && key <= prefix+fmt.Sprintf("%016x", run.To)+"\xff" {
		return errors.New("overlapping completed deletion membership")
	}
	return nil
}

// compactTombstones follows only rows whose individual outcomes have all
// moved to receipts. The same transaction rechecks every current protection.
func (m *Metadata) compactTombstones(tx *store.Tx, stats *MetadataStats) error {
	defer writerdiag.Begin(writerdiag.ClassMetadata, writerdiag.PhaseMetadataTombstones)()
	var scan scanState
	if _, err := tx.Get(metadataState, "tombstone_scan", &scan); err != nil {
		return err
	}
	scan.clampCut(m.st.Now().Add(-seconds(m.cfg.Tombstones.LookupSeconds)))
	type item struct{ key, id, target string }
	var rows []item
	more := false
	limit := store.TimeKey(scan.Cut) + "\xff"
	if err := tx.ForEach(tombstoneDue, "", scan.After, func(k string, v []byte) error {
		if k > limit {
			return store.ErrStop
		}
		if len(rows) == m.batch {
			more = true
			return store.ErrStop
		}
		i := strings.LastIndexByte(k, 0)
		if i < 0 {
			return errors.New("invalid tombstone due key")
		}
		rows = append(rows, item{k, k[i+1:], string(v)})
		return nil
	}); err != nil {
		return err
	}
	ids := []string{}
	for _, r := range rows {
		ids = append(ids, r.id)
	}
	tx.Prefetch("records", ids)
	prefetchDoneReferences(tx, ids)
	// Each guard still runs in this transaction. Fetch the bounded set of
	// point keys together instead of paying one database trip per record.
	tx.Prefetch("record_envelopes", ids)
	prefetchIntents(tx, KindRaw, ids)
	prefetchIntents(tx, KindDerived, ids)
	tx.PrefetchMetadataReferences(ids)
	tx.Prefetch(outcomeRefs, ids)
	tx.Prefetch(bucketMarks, ids)
	archive.PrefetchCustody(tx, ids)
	held, err := evidenceSet(tx, bucketHeld)
	if err != nil {
		return err
	}
	claimed, err := evidenceSet(tx, bucketClaims)
	if err != nil {
		return err
	}
	p := &protections{held: held, claimed: claimed}
	members := doneMembers{tx: tx}
	for _, row := range rows {
		rec, err := tx.MetadataRecord(row.id)
		if err != nil {
			return err
		}
		if !rec.Found {
			for _, phase := range []string{KindRaw, KindDerived} {
				if tx.GetRaw(bucketIntentOf, phase+"\x00"+row.id) != nil {
					return errors.New("missing tombstone still has outcome references")
				}
			}
			if err := tx.Delete(tombstoneDue, row.key); err != nil {
				return err
			}
			continue
		}
		if rec.Target != row.target || rec.DerivedExpiredAt == nil || store.TimeKey(*rec.DerivedExpiredAt)+"\x00"+row.id != row.key {
			return errors.New("tombstone queue does not match its record")
		}
		if rec.DerivedExpiredAt.After(scan.Cut) {
			continue
		}
		if yes, err := metadataProtected(tx, p, row.id); err != nil {
			return err
		} else if yes {
			stats.Protected++
			continue
		}
		// Custody and unfinished outcomes must retain their referenced record.
		if c, err := archive.GetCustody(tx, row.id); err != nil {
			return err
		} else if c != nil {
			stats.Protected++
			continue
		}
		if tx.GetRaw(outcomeRefs, row.id) != nil {
			continue
		}
		for _, phase := range []string{KindRaw, KindDerived} {
			if _, ref, err := parseDoneReference(tx.GetRaw(bucketIntentOf, phase+"\x00"+row.id)); err != nil {
				return err
			} else if !ref {
				if in, err := intentOf(tx, phase, row.id); err != nil {
					return err
				} else if in != nil {
					return errors.New("tombstone still has an individual deletion intent")
				}
			}
			r, err := members.lookup(rec.Identity, phase)
			if err != nil {
				return err
			}
			if r == nil {
				return errors.New("tombstone has no exact deletion receipt")
			}
		}
		if err := dropDoneReferences(tx, row.id); err != nil {
			return err
		}
		if err := tx.DropMetadataTombstone(row.id); err != nil {
			return err
		}
		if err := tx.Delete(tombstoneDue, row.key); err != nil {
			return err
		}
		stats.Tombstones++
	}
	if more {
		scan.After = rows[len(rows)-1].key
	} else {
		scan = scanState{}
	}
	return tx.Put(metadataState, "tombstone_scan", scan)
}

// Receipts age from their latest recorded outcome. A remaining record pins
// its receipts until metadata removal finishes, so provenance cannot expire
// ahead of the tombstone that still depends on it.
func (m *Metadata) expireReceipts(tx *store.Tx, stats *MetadataStats) error {
	defer writerdiag.Begin(writerdiag.ClassMetadata, writerdiag.PhaseMetadataReceipts)()
	var scan scanState
	if _, err := tx.Get(metadataState, "receipt_scan", &scan); err != nil {
		return err
	}
	scan.clampCut(m.st.Now().Add(-seconds(m.cfg.Outcomes.ReceiptRetainSeconds)))
	type item struct{ key, id string }
	var rows []item
	more := false
	limit := store.TimeKey(scan.Cut) + "\xff"
	if err := tx.ForEach(receiptExpiry, "", scan.After, func(k string, v []byte) error {
		if k > limit {
			return store.ErrStop
		}
		if len(rows) == m.batch {
			more = true
			return store.ErrStop
		}
		rows = append(rows, item{k, string(v)})
		return nil
	}); err != nil {
		return err
	}
	used := uint64(0)
	last := scan.After
	for _, row := range rows {
		r, err := readReceipt(tx, row.id)
		if err != nil {
			return err
		}
		if r == nil {
			return errors.New("receipt expiry index names no receipt")
		}
		if used > 0 && used+r.Members > uint64(m.batch) {
			more = true
			break
		}
		used += r.Members
		last = row.key
		if row.key != store.TimeKey(r.LastOutcomeAt)+"\x00"+r.ReceiptID {
			return errors.New("receipt expiry index is inconsistent")
		}
		var ids []string
		if r.Outcome == contract.IntentDone {
			for _, run := range r.Runs {
				for seq := run.From; ; seq++ {
					ids = append(ids, contract.EvidenceIdentity{Installation: r.Installation, Target: r.Target, Producer: r.Producer, Epoch: r.Epoch, Sequence: seq}.EvidenceID())
					if seq == run.To {
						break
					}
				}
			}
			tx.Prefetch("records", ids)
			pinned := false
			for _, id := range ids {
				rec, err := tx.MetadataRecord(id)
				if err != nil {
					return err
				}
				if rec.Found {
					pinned = true
					break
				}
			}
			if pinned {
				continue
			}
		}
		for _, run := range r.Runs {
			key := receiptPrefix(*r) + fmt.Sprintf("%016x", run.From) + "\x00" + r.ReceiptID
			var idx receiptRange
			if found, err := tx.Get(receiptRangeBucket, key, &idx); err != nil {
				return err
			} else if !found || idx.Receipt != r.ReceiptID || idx.To != run.To {
				return errors.New("receipt membership index is inconsistent")
			}
			if err := tx.Delete(receiptRangeBucket, key); err != nil {
				return err
			}
		}
		if err := tx.Delete(receiptBucket, r.ReceiptID); err != nil {
			return err
		}
		if err := tx.Delete(receiptExpiry, row.key); err != nil {
			return err
		}
		stats.ReceiptsExpired++
	}
	if more {
		scan.After = last
	} else {
		scan = scanState{}
	}
	return tx.Put(metadataState, "receipt_scan", scan)
}

// LookupDone is the exact retained deletion membership used by tests and
// the public history adapter. It returns no fabricated durability receipt.
func (m *Metadata) LookupDone(id contract.EvidenceIdentity, phase string) (out *contract.DeletionReceipt, err error) {
	err = m.st.View(func(tx *store.Tx) error { var err error; out, err = doneReceipt(tx, id, phase); return err })
	return
}
