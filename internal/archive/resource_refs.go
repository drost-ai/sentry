package archive

import (
	"encoding/json"
	"errors"

	"github.com/drost-ai/sentry/internal/store"
)

const legacyReferences = "archive_legacy_refs"

func changeLegacyReference(tx *store.Tx, seg string, delta int) error {
	if seg == "" {
		return store.ErrIntegrity
	}
	var count int
	if _, err := tx.Get(legacyReferences, seg, &count); err != nil {
		return err
	}
	if count+delta < 0 {
		return errors.New("negative legacy archive references")
	}
	if count+delta == 0 {
		return tx.Delete(legacyReferences, seg)
	}
	return tx.Put(legacyReferences, seg, count+delta)
}

func updateLegacyReference(tx *store.Tx, prior, current *Custody) error {
	if tx.Store().GroupRetention() == nil {
		return nil
	}
	if prior.SegmentID == current.SegmentID {
		current.LegacyCounted = prior.LegacyCounted
		return nil
	}
	grouped, err := tx.GroupedEvidence(current.EvidenceID)
	if err != nil {
		return err
	}
	want := !grouped && current.SegmentID != ""
	if prior.LegacyCounted && (prior.SegmentID != current.SegmentID || !want) {
		if err := changeLegacyReference(tx, prior.SegmentID, -1); err != nil {
			return err
		}
	}
	if want && (!prior.LegacyCounted || prior.SegmentID != current.SegmentID) {
		if err := changeLegacyReference(tx, current.SegmentID, 1); err != nil {
			return err
		}
	}
	current.LegacyCounted = want
	return nil
}

func countExtractedCustody(tx *store.Tx, id string) error {
	c, err := GetCustody(tx, id)
	if err != nil || c == nil {
		return err
	}
	if !c.LegacyCounted && c.SegmentID != "" {
		if err := changeLegacyReference(tx, c.SegmentID, 1); err != nil {
			return err
		}
		c.LegacyCounted = true
		return tx.Put(bucketCustody, id, c)
	}
	return nil
}

type referenceTracking struct {
	After    string `json:"after,omitempty"`
	Complete bool   `json:"complete"`
}

// Backfill visits only legacy custody, never ordinary native group members.
// New assignment, extraction and deletion maintain counts transactionally.
func BackfillLegacyReferences(tx *store.Tx, limit int) (bool, error) {
	var state referenceTracking
	if _, err := tx.Get(bucketMeta, "resource_references", &state); err != nil {
		return false, err
	}
	if state.Complete {
		return true, nil
	}
	var rows []Custody
	err := tx.ForEachLegacy(bucketCustody, "", state.After, func(id string, raw []byte) error {
		var c Custody
		if err := json.Unmarshal(raw, &c); err != nil {
			return err
		}
		if c.EvidenceID != id {
			return store.ErrIntegrity
		}
		rows = append(rows, c)
		state.After = id
		if len(rows) >= limit {
			return store.ErrStop
		}
		return nil
	})
	if err != nil {
		return false, err
	}
	segments := make([]string, 0, len(rows))
	for _, c := range rows {
		if c.SegmentID != "" && !c.LegacyCounted {
			segments = append(segments, c.SegmentID)
		}
	}
	tx.Prefetch(legacyReferences, segments)
	for i := range rows {
		c := &rows[i]
		if c.SegmentID != "" && !c.LegacyCounted {
			if err := changeLegacyReference(tx, c.SegmentID, 1); err != nil {
				return false, err
			}
			c.LegacyCounted = true
			if err := tx.Put(bucketCustody, c.EvidenceID, c); err != nil {
				return false, err
			}
		}
	}
	n := len(rows)

	state.Complete = n < limit
	return state.Complete, tx.Put(bucketMeta, "resource_references", state)
}

func LegacyReferenceTrackingReady(tx *store.Tx) (bool, error) {
	var state referenceTracking
	_, err := tx.Get(bucketMeta, "resource_references", &state)
	return state.Complete, err
}

func LegacyReferences(tx *store.Tx, seg string) (int, error) {
	var count int
	_, err := tx.Get(legacyReferences, seg, &count)
	if count < 0 {
		return 0, store.ErrIntegrity
	}
	return count, err
}
