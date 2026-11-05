package retention

import (
	"errors"
	"fmt"

	"github.com/drost-ai/sentry/internal/archive"
	"github.com/drost-ai/sentry/internal/contract"
	"github.com/drost-ai/sentry/internal/store"
)

const directRetiredKey = "direct_retired_records"

func (m *Metadata) terminalRetirementEnabled() bool {
	return m.cfg.Outcomes.LookupSeconds > 0 && m.cfg.Outcomes.ReceiptRetainSeconds > 0 && m.cfg.Tombstones.LookupSeconds > 0
}

// retireTerminal fuses transitions whose three lookup horizons have elapsed.
// The caller has checked the current source floor and domain protections in
// this transaction. This still checks custody, the exact current intent pair
// and reference count, and DropMetadataTombstone repeats its storage guards.
// It returns both removed keys so a later row in this page cannot be counted
// twice. Any additional known outcome for the retired record is an error.
func (m *Metadata) retireTerminal(tx *store.Tx, row outcomeMember, stats *MetadataStats) ([]string, error) {
	rec := row.record
	if !m.terminalRetirementEnabled() || row.in.State != contract.IntentDone || rec.RawExpiredAt == nil || rec.DerivedExpiredAt == nil {
		return nil, nil
	}
	now := m.st.Now()
	if rec.DerivedExpiredAt.After(now.Add(-seconds(m.cfg.Tombstones.LookupSeconds))) {
		return nil, nil
	}
	if c, err := archive.GetCustody(tx, rec.EvidenceID); err != nil {
		return nil, err
	} else if c != nil {
		return nil, nil
	}
	var refs int
	if _, err := tx.Get(outcomeRefs, rec.EvidenceID, &refs); err != nil {
		return nil, err
	}
	if refs != 2 {
		return nil, nil
	}
	intents := make([]Intent, 0, 2)
	keys := make([]string, 0, 2)
	cut := now.Add(-seconds(max(m.cfg.Outcomes.LookupSeconds, m.cfg.Outcomes.ReceiptRetainSeconds)))
	for _, phase := range []string{KindRaw, KindDerived} {
		key := string(tx.GetRaw(bucketIntentOf, phase+"\x00"+rec.EvidenceID))
		if key == "" {
			return nil, nil
		}
		if _, ref, err := parseDoneReference([]byte(key)); err != nil {
			return nil, err
		} else if ref {
			return nil, nil
		}
		var in Intent
		found, err := tx.Get(bucketIntents, key, &in)
		if err != nil {
			return nil, err
		}
		if !found || in.Kind != phase || in.Subject != rec.EvidenceID || in.Target != rec.Target || !contract.ValidID("dl", in.ID) || in.Policy < 1 || in.UpdatedAt.IsZero() {
			return nil, errors.New("terminal outcome alias is inconsistent")
		}
		if in.State != contract.IntentDone {
			return nil, nil
		}
		if key != completedKey(&in) {
			return nil, errors.New("terminal outcome key is inconsistent")
		}
		if in.UpdatedAt.After(cut) {
			return nil, nil
		}
		if phase == row.in.Kind && (key != row.key || in.ID != row.in.ID) {
			return nil, nil
		}
		intents = append(intents, in)
		keys = append(keys, key)
	}
	due := store.TimeKey(*rec.DerivedExpiredAt) + "\x00" + rec.EvidenceID
	if tx.GetRaw(tombstoneDue, due) != nil {
		return nil, errors.New("terminal record already has an inconsistent compaction queue entry")
	}
	// No receipt is promised beyond these horizons. Keep any older receipts
	// that already exist: their normal expiry independently owns their removal.
	for i, in := range intents {
		if err := tx.Delete(bucketIntentOf, in.Kind+"\x00"+in.Subject); err != nil {
			return nil, err
		}
		if err := changeOutcomeRefs(tx, &in, -1); err != nil {
			return nil, err
		}
		if err := tx.Delete(bucketIntents, keys[i]); err != nil {
			return nil, err
		}
		if err := countCompactedOutcome(tx, in.Target, in.State); err != nil {
			return nil, err
		}
	}
	if tx.GetRaw(outcomeRefs, rec.EvidenceID) != nil {
		return nil, fmt.Errorf("terminal record %s still has outcome references", rec.EvidenceID)
	}
	if err := tx.DropMetadataTombstone(rec.EvidenceID); err != nil {
		return nil, err
	}
	stats.Scanned++ // the counterpart was inspected outside the fetched page
	stats.CompactedOutcomes += 2
	stats.Tombstones++
	stats.DirectRetired++
	return keys, nil
}

func countCompactedOutcome(tx *store.Tx, target, state string) error {
	key := "compacted/" + target + "\x00" + state
	var count uint64
	if _, err := tx.Get(metadataState, key, &count); err != nil {
		return err
	}
	return tx.Put(metadataState, key, count+1)
}
