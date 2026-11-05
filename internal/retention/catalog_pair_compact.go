package retention

import (
	"errors"
	"fmt"
	"github.com/drost-ai/sentry/internal/catalog/writerdiag"
	"sort"
	"strings"

	"github.com/drost-ai/sentry/internal/archive"
	"github.com/drost-ai/sentry/internal/contract"
	"github.com/drost-ai/sentry/internal/store"
)

// compactCatalogPairs has its own rotating cursor: retained/protected pairs
// cannot hide unrelated eligible ones. Its bound is in outcomes, not records.
func (m *Metadata) compactCatalogPairs(tx *store.Tx, stats *MetadataStats, budget int, rangeBudget *int) error {
	defer writerdiag.Begin(writerdiag.ClassMetadata, writerdiag.PhaseMetadataPairs)()
	if budget < 2 {
		return nil
	}
	var scan scanState
	if _, err := tx.Get(metadataState, "pair_scan", &scan); err != nil {
		return err
	}
	scan.clampCut(m.st.Now().Add(-seconds(m.cfg.Outcomes.LookupSeconds)))
	type row struct{ key, id string }
	var rows []row
	more := false
	if err := tx.ForEach(catalogPairDue, "", scan.After, func(k string, v []byte) error {
		if k > store.TimeKey(scan.Cut)+"\xff" {
			return store.ErrStop
		}
		if len(rows) >= budget/2 {
			more = true
			return store.ErrStop
		}
		id := string(v)
		if !contract.ValidEvidenceID(id) || !strings.HasSuffix(k, "\x00"+id) {
			return errors.New("invalid catalog deletion pair index")
		}
		rows = append(rows, row{k, id})
		return nil
	}); err != nil {
		return err
	}
	ids := make([]string, len(rows))
	aliases := make([]string, 0, 2*len(rows))
	for i, r := range rows {
		ids[i] = r.id
		aliases = append(aliases, KindRaw+"\x00"+r.id, KindDerived+"\x00"+r.id)
	}
	tx.Prefetch(catalogPairBucket, ids)
	tx.Prefetch("records", ids)
	tx.Prefetch(bucketIntentOf, aliases)
	tx.Prefetch(outcomeRefs, ids)
	tx.Prefetch(bucketMarks, ids)
	tx.PrefetchMetadataReferences(ids)
	archive.PrefetchCustody(tx, ids)
	if m.terminalRetirementEnabled() {
		tx.Prefetch("record_envelopes", ids)
	}
	held, err := evidenceSet(tx, bucketHeld)
	if err != nil {
		return err
	}
	claimed, err := evidenceSet(tx, bucketClaims)
	if err != nil {
		return err
	}
	protections := &protections{held: held, claimed: claimed}
	groups := map[string][]outcomeMember{}
	for _, r := range rows {
		p, err := readCatalogPair(tx, r.id)
		if err != nil {
			return err
		}
		if p == nil || p.dueKey() != r.key {
			return errors.New("catalog deletion pair index does not match its row")
		}
		rec, err := validatePairRecord(tx, p)
		if err != nil {
			return err
		}
		stats.Scanned += uint64(p.count())
		protected, err := metadataProtected(tx, protections, r.id)
		if err != nil {
			return err
		}
		if protected {
			stats.Protected += uint64(p.count())
			continue
		}
		floor, err := tx.ReplayFloor(rec.Identity)
		if err != nil {
			return err
		}
		if floor < rec.Identity.Sequence {
			stats.Unsettled += uint64(p.count())
			continue
		}
		if done, err := m.retireCatalogPair(tx, p, rec, stats); err != nil {
			return err
		} else if done {
			continue
		}
		for _, phase := range []string{KindRaw, KindDerived} {
			in := p.intent(phase)
			if in == nil || in.UpdatedAt.After(scan.Cut) {
				continue
			}
			group := fmt.Sprintf("%s\x00%s\x00%s\x00%08d\x00%s\x00%s", rec.Target, rec.Identity.Producer, rec.Identity.Epoch, in.Policy, in.Kind, in.State)
			groups[group] = append(groups[group], outcomeMember{key: r.key, in: *in, record: rec, paired: true})
		}
	}
	names := make([]string, 0, len(groups))
	for k := range groups {
		names = append(names, k)
	}
	sort.Strings(names)
	for _, name := range names {
		if err := m.writeReceipts(tx, groups[name], stats, rangeBudget); err != nil {
			return err
		}
	}
	if more {
		scan.After = rows[len(rows)-1].key
	} else {
		scan = scanState{}
	}
	return tx.Put(metadataState, "pair_scan", scan)
}

// This is the same terminal-retirement transition as the individual pair:
// exact done outcomes, all finite horizons elapsed, source replay floor and
// protections checked, no custody, and exactly two references. The caller
// holds that same transaction; no public receipt is fabricated past its horizon.
func (m *Metadata) retireCatalogPair(tx *store.Tx, p *catalogPair, rec store.MetadataRecord, stats *MetadataStats) (bool, error) {
	if !m.terminalRetirementEnabled() || p.count() != 2 {
		return false, nil
	}
	now := m.st.Now()
	cut := now.Add(-seconds(max(m.cfg.Outcomes.LookupSeconds, m.cfg.Outcomes.ReceiptRetainSeconds)))
	if p.Raw.UpdatedAt.After(cut) || p.Derived.UpdatedAt.After(cut) || rec.DerivedExpiredAt.After(now.Add(-seconds(m.cfg.Tombstones.LookupSeconds))) {
		return false, nil
	}
	if c, err := archive.GetCustody(tx, p.Subject); err != nil {
		return false, err
	} else if c != nil {
		return false, nil
	}
	var refs int
	if _, err := tx.Get(outcomeRefs, p.Subject, &refs); err != nil {
		return false, err
	}
	if refs != 2 {
		return false, nil
	}
	if tx.GetRaw(tombstoneDue, store.TimeKey(*rec.DerivedExpiredAt)+"\x00"+p.Subject) != nil {
		return false, errors.New("catalog pair has an inconsistent tombstone queue entry")
	}
	for _, kind := range []string{KindRaw, KindDerived} {
		in := p.intent(kind)
		if err := removeCatalogPhase(tx, *in); err != nil {
			return false, err
		}
		if err := changeOutcomeRefs(tx, in, -1); err != nil {
			return false, err
		}
		if err := countCompactedOutcome(tx, p.Target, contract.IntentDone); err != nil {
			return false, err
		}
	}
	if err := tx.DropMetadataTombstone(p.Subject); err != nil {
		return false, err
	}
	stats.CompactedOutcomes += 2
	stats.Tombstones++
	stats.DirectRetired++
	return true, nil
}

func validateCatalogPairs(tx *store.Tx, add func(string, string) error) error {
	if err := tx.ForEach(catalogPairBucket, "", "", func(id string, _ []byte) error {
		p, err := readCatalogPair(tx, id)
		if err != nil || p == nil {
			return add(id, "invalid catalog deletion pair")
		}
		if _, err := validatePairRecord(tx, p); err != nil {
			return add(id, err.Error())
		}
		if string(tx.GetRaw(catalogPairDue, p.dueKey())) != id {
			return add(id, "catalog deletion pair has no matching due index")
		}
		return nil
	}); err != nil {
		return err
	}
	return tx.ForEach(catalogPairDue, "", "", func(k string, v []byte) error {
		p, err := readCatalogPair(tx, string(v))
		if err != nil || p == nil || p.dueKey() != k {
			return add(k, "catalog deletion due index has no matching pair")
		}
		return nil
	})
}
