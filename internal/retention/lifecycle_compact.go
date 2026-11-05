package retention

import (
	"errors"
	"fmt"
	"sort"
	"time"

	"github.com/drost-ai/sentry/internal/archive"
	"github.com/drost-ai/sentry/internal/contract"
	"github.com/drost-ai/sentry/internal/lifecyclecohort"
	"github.com/drost-ai/sentry/internal/store"
)

// compactLifecycle visits one bounded cohort at a time, including retained
// exceptions. Its rotating cursor prevents a protected group hiding later work.
// Every horizon and guard is checked from the current transaction/config.
func (m *Metadata) compactLifecycle(tx *store.Tx, stats *MetadataStats, rangeBudget *int) (bool, error) {
	if m.cfg.Outcomes.LookupSeconds == 0 && m.cfg.Tombstones.LookupSeconds == 0 {
		return false, nil
	}
	var scan scanState
	if _, err := tx.Get(metadataState, "lifecycle_scan", &scan); err != nil {
		return false, err
	}
	horizon := m.cfg.Outcomes.LookupSeconds
	if horizon == 0 || m.cfg.Tombstones.LookupSeconds > 0 && m.cfg.Tombstones.LookupSeconds < horizon {
		horizon = m.cfg.Tombstones.LookupSeconds
	}
	scan.clampCut(m.st.Now().Add(-seconds(horizon)))
	key, raw, found, err := tx.SeekAfter(lifecycleDue, "", scan.After)
	if err != nil {
		return false, err
	}
	if !found || key > store.TimeKey(scan.Cut)+"\xff" {
		return false, tx.Put(metadataState, "lifecycle_scan", scanState{})
	}
	id := string(raw)
	if string(tx.GetRaw(lifecycleIndex, id)) != key {
		return false, errors.New("lifecycle queue lost its owner")
	}
	image, err := tx.ReadLifecycleCohort(id)
	if err != nil {
		return false, err
	}
	base, err := lifecycleBase(tx, image)
	if err != nil {
		return false, err
	}
	if store.TimeKey(base)+"\x00"+id != key {
		return false, errors.New("lifecycle queue time changed")
	}
	ids := make([]string, len(image.Members))
	for i := range image.Members {
		m := image.Members[i]
		ids[i] = contract.EvidenceIdentity{Installation: image.Source.Installation, Target: image.Source.Target, Producer: image.Source.Producer, Epoch: image.Source.Epoch, Sequence: m.Sequence}.EvidenceID()
	}
	aliases := make([]string, 0, 2*len(ids))
	for _, id := range ids {
		aliases = append(aliases, KindRaw+"\x00"+id, KindDerived+"\x00"+id)
	}
	tx.Prefetch(bucketIntentOf, aliases)
	tx.PrefetchMetadataReferences(ids)
	tx.Prefetch(outcomeRefs, ids)
	tx.Prefetch(bucketMarks, ids)
	tx.Prefetch("record_envelopes", ids)
	archive.PrefetchCustody(tx, ids)
	held, err := evidenceSet(tx, bucketHeld)
	if err != nil {
		return false, err
	}
	claimed, err := evidenceSet(tx, bucketClaims)
	if err != nil {
		return false, err
	}
	p := &protections{held: held, claimed: claimed}
	groups := map[string][]outcomeMember{}
	removedParts := map[string]bool{}
	records := make([]store.MetadataRecord, len(image.Members))
	protected := make([]bool, len(image.Members))
	now := m.st.Now()
	for i, member := range image.Members {
		rec, err := tx.DecodedTerminalFacts(image.Source, member)
		if err != nil {
			return false, err
		}
		records[i] = rec
		yes, err := metadataProtected(tx, p, rec.EvidenceID)
		if err != nil {
			return false, err
		}
		floor, err := tx.ReplayFloor(rec.Identity)
		if err != nil {
			return false, err
		}
		protected[i] = yes || floor < member.Sequence
		if yes {
			stats.Protected++
		}
		if floor < member.Sequence {
			stats.Unsettled++
		}
		if protected[i] {
			continue
		}
		for _, phase := range []string{KindRaw, KindDerived} {
			in, err := lifecycleIntent(image.Source, member, phase)
			if err != nil {
				return false, err
			}
			if in == nil {
				continue
			}
			stats.Scanned++
			actual, err := intentOf(tx, phase, rec.EvidenceID)
			if err != nil {
				return false, err
			}
			if actual == nil || actual.ID != in.ID {
				return false, errors.New("cohort phase alias changed before compaction")
			}
			if m.cfg.Outcomes.LookupSeconds == 0 || in.UpdatedAt.After(now.Add(-seconds(m.cfg.Outcomes.LookupSeconds))) {
				continue
			}
			group := fmt.Sprintf("%s\x00%s\x00%s\x00%08d\x00%s\x00%s", rec.Target, rec.Identity.Producer, rec.Identity.Epoch, in.Policy, in.Kind, in.State)
			groups[group] = append(groups[group], outcomeMember{in: *in, record: rec, cohort: true})
			removedParts[lifecycleKey(phase, member.Sequence)] = true
		}
	}
	names := make([]string, 0, len(groups))
	for name := range groups {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		if err := m.writeReceipts(tx, groups[name], stats, rangeBudget); err != nil {
			return false, err
		}
	}
	kept := make([]lifecyclecohort.Member, 0, len(image.Members))
	changed := len(removedParts) > 0
	for i, member := range image.Members {
		if removedParts[lifecycleKey(KindRaw, member.Sequence)] {
			member.RawID = ""
			member.RawOutcome = nil
		}
		if removedParts[lifecycleKey(KindDerived, member.Sequence)] {
			member.DerivedID = ""
			member.DerivedOutcome = nil
		}
		rec := records[i]
		remove := !protected[i] && member.RawID == "" && member.DerivedID == "" && m.cfg.Tombstones.LookupSeconds > 0 && !rec.DerivedExpiredAt.After(now.Add(-seconds(m.cfg.Tombstones.LookupSeconds)))
		if remove {
			custody, err := archive.GetCustody(tx, rec.EvidenceID)
			if err != nil {
				return false, err
			}
			remove = custody == nil && tx.GetRaw(outcomeRefs, rec.EvidenceID) == nil
		}
		if remove {
			for _, phase := range []string{KindRaw, KindDerived} {
				proof, err := doneReceipt(tx, rec.Identity, phase)
				if err != nil {
					return false, err
				}
				if proof == nil {
					return false, errors.New("cohort tombstone lacks exact completed proof")
				}
			}
			if err := dropDoneReferences(tx, rec.EvidenceID); err != nil {
				return false, err
			}
			// RewriteLifecycleCohort repeats the store replay/reference checks.
			stats.Tombstones++
			changed = true
			continue
		}
		kept = append(kept, member)
	}
	if changed {
		if err := unindexLifecycle(tx, id); err != nil {
			return false, err
		}
		next, err := tx.RewriteLifecycleCohort(id, kept)
		if err != nil {
			return false, err
		}
		if next.ID != "" {
			if err := retargetLifecycle(tx, next); err != nil {
				return false, err
			}
			if err := indexLifecycle(tx, next); err != nil {
				return false, err
			}
		}
	}
	scan.After = key
	if err := tx.Put(metadataState, "lifecycle_scan", scan); err != nil {
		return false, err
	}
	return changed, nil
}

// EarliestLifecycleDue is only an index diagnostic; it grants no eligibility.
func EarliestLifecycleDue(tx *store.Tx) (time.Time, bool, error) {
	_, raw, found, err := tx.SeekAfter(lifecycleDue, "", "")
	if err != nil || !found {
		return time.Time{}, found, err
	}
	image, err := tx.ReadLifecycleCohort(string(raw))
	if err != nil {
		return time.Time{}, false, err
	}
	at, err := lifecycleBase(tx, image)
	return at, true, err
}
