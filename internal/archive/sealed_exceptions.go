package archive

import (
	"encoding/json"

	"github.com/drost-ai/sentry/internal/contract"
	"github.com/drost-ai/sentry/internal/store"
	"github.com/drost-ai/sentry/internal/work"
)

// materializeNativeCustody converts only exceptional native work. Ordinary
// admissions/claims/publications never enter this per-record legacy path.
func materializeNativeCustody(tx *store.Tx, id string) (bool, error) {
	if !tx.Store().UsesSealedCustody() {
		return false, nil
	}
	return tx.MaterializeNativeCustody(id, func(tx *store.Tx, prior store.NativeCustody) error {
		c := Custody{EvidenceID: prior.EvidenceID, Target: prior.Target, Class: prior.Class, State: prior.State, SegmentID: prior.SegmentID, VersionID: prior.VersionID, QueuedAt: prior.QueuedAt, CommittedAt: prior.CommittedAt, Bytes: prior.Bytes, History: prior.History, Dispatch: dispatchRetry}
		// Full ordinary reference accounting is installed before the native credit
		// is removed. Subsequent updates use exactly the existing legacy helpers.
		if c.SegmentID != "" {
			if err := changeLegacyReference(tx, c.SegmentID, 1); err != nil {
				return err
			}
			c.LegacyCounted = true
		}
		if awaiting(c.State) {
			c.PendingKey = pendingKey(&c)
			if err := tx.PutLegacyRaw(bucketPending, c.PendingKey, pendingFlags(&c)); err != nil {
				return err
			}
		}
		raw, err := json.Marshal(c)
		if err != nil {
			return err
		}
		return tx.PutLegacyRaw(bucketCustody, id, raw)
	})
}

func reloadMaterializedCustody(tx *store.Tx, c *Custody) error {
	detached, err := materializeNativeCustody(tx, c.EvidenceID)
	if err != nil {
		return err
	}
	if !detached {
		return nil
	}
	current, err := GetCustody(tx, c.EvidenceID)
	if err != nil {
		return err
	}
	if current == nil {
		return store.ErrIntegrity
	}
	*c = *current
	return nil
}

func (a *Archiver) conflictNativeSegment(tx *store.Tx, lease work.Lease, cur *Segment, why string) error {
	if err := ValidateMemberIndex(tx, cur); err != nil {
		return err
	}
	for _, ref := range cur.NativeClaims {
		if err := tx.CancelCustodyClaim(ref, lease.Check); err != nil {
			return err
		}
	}
	// Already detached ordinary exceptions retain their own current owner. Only
	// those still assigned to this segment are placed back on their retry path.
	for _, id := range cur.Entries {
		grouped, err := tx.GroupedEvidence(id)
		if err != nil {
			return err
		}
		if grouped {
			continue
		}
		var c Custody
		found, err := tx.Get(bucketCustody, id, &c)
		if err != nil {
			return err
		}
		if !found || c.SegmentID != cur.ID || c.State == contract.ArchiveCommitted {
			continue
		}
		native, handled, err := tx.ResolveNativeCustody(id)
		if err != nil {
			return err
		}
		if !handled || native == nil || !native.Ordinary {
			continue
		}
		c.SegmentID = ""
		c.Dispatch = dispatchRetry
		if err := putCustody(tx, &c); err != nil {
			return err
		}
		if err := work.Enqueue(tx, QueueRecords, work.LaneBulk, id, a.st.Now(), recordItem{Target: c.Target, Class: c.Class, Bytes: c.Bytes}); err != nil {
			return err
		}
	}
	cur.State, cur.Conflict = StateConflict, why
	if err := tx.Delete(bucketActive, cur.ID); err != nil {
		return err
	}
	if err := tx.Put(bucketSegments, cur.ID, cur); err != nil {
		return err
	}
	if it, err := work.Get(tx, QueueSegments, cur.ID); err != nil {
		return err
	} else if it != nil {
		if err := work.Complete(tx, *it); err != nil {
			return err
		}
	}
	return nil
}

// FenceRestoredNativeSegments terminalizes only grants explicitly cancelled by
// stopped restore recovery. Uploaded orphan versions are never adopted.
func FenceRestoredNativeSegments(tx *store.Tx, ids []string) error {
	for _, id := range ids {
		seg, err := GetSegment(tx, id)
		if err != nil {
			return err
		}
		if seg == nil || seg.State == StateCommitted {
			return store.ErrIntegrity
		}
		seg.State = StateConflict
		seg.Conflict = "pending native claim cancelled by explicit restore recovery"
		if err := tx.Put(bucketSegments, id, seg); err != nil {
			return err
		}
		if err := tx.Delete(bucketActive, id); err != nil {
			return err
		}
		if item, err := work.Get(tx, QueueSegments, id); err != nil {
			return err
		} else if item != nil {
			if err := work.Complete(tx, *item); err != nil {
				return err
			}
		}
	}
	return nil
}
