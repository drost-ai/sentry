package store

import (
	"context"
	"time"
)

// HasEvidenceGroupsToSeal is only a scheduling hint. The later writer repeats
// closure/age checks against its own current state. A false result delays a
// concurrent admission until the next scan; it never grants a membership join.
func (s *Store) HasEvidenceGroupsToSeal(ctx context.Context) (found bool, err error) {
	if s.groupRetention == nil {
		return false, nil
	}
	err = s.custodyView(ctx, func(tx *Tx) error {
		// A read is run again on a fresh snapshot if a group slot it had
		// not read yet was retired under it (Store.View): start over.
		found = false
		if err := tx.ForEach(evidenceGroupSealing, "", "", func(string, []byte) error { found = true; return ErrStop }); err != nil {
			return err
		}
		if found {
			return nil
		}
		return tx.ForEach(evidenceGroupOpen, "", "", func(_ string, id []byte) error {
			g, err := tx.EvidenceGroup(string(id))
			if err != nil {
				return err
			}
			if g == nil || g.Closed || g.SealedAt != nil {
				return ErrIntegrity
			}
			if !s.clock().Before(g.OpenedAt.Add(time.Duration(s.groupRetention.BucketSeconds) * time.Second)) {
				found = true
				return ErrStop
			}
			return nil
		})
	})
	return found, err
}
