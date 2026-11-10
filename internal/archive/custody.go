package archive

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"sort"
	"strings"
	"time"

	"github.com/drost-ai/sentry/internal/archive/objstore"
	"github.com/drost-ai/sentry/internal/contract"
	"github.com/drost-ai/sentry/internal/store"
	"github.com/drost-ai/sentry/internal/work"
)

// Custody reconciliation (docs/e03-custody-contract.md section 8.4) runs
// in the control lane under its own lease, apart from bulk archival, so an
// archive backlog never delays it. Every queued record has a custody item
// due when its pending bound elapses; the archive's own observations (a
// record whose local bytes failed while its segment was built, an archived
// version not found on read) queue an item due now. The reconciler decides
// from the catalog, the local copy and the exact object version:
//
//   - pending past archive.overdue_after_s becomes overdue; a timeout is
//     never a loss;
//   - a record becomes confirmed_lost only when no committed copy exists
//     and its local copy is missing or fails verification, or when the
//     store reports its exact archived version not found and no verified
//     local copy remains. An unreachable store or key proves nothing and
//     is retried;
//   - a lost record is re-checked every archive.lost_recheck_s: a restored
//     local copy that verifies appends recovered and is archived again.
//
// Local eviction (archive.evict_local_after_s, optional) removes the local
// bytes of records whose commitment is durable; their reads go to the
// archive.

// Queues and leases of reconciliation and eviction.
const (
	QueueCustody    = "custody" // evidence ID items (control lane)
	ReconcilerLease = "custody-reconciler"
	QueueEvict      = "archive-evict" // evidence ID items (bulk lane)
	EvictorLease    = "archive-evictor"
)

// custodyCheck says what prompted a custody item besides its due time.
type custodyCheck struct {
	Local  bool `json:"local,omitempty"`  // local bytes failed while archiving
	Remote bool `json:"remote,omitempty"` // the archived version was not found on read
}

// Reconcile handles one custody item (a work.Handler).
func (a *Archiver) Reconcile(ctx context.Context, lease work.Lease, it work.Item) error {
	var chk custodyCheck
	if len(it.Payload) > 0 {
		json.Unmarshal(it.Payload, &chk)
	}
	var c *Custody
	if err := a.st.View(func(tx *store.Tx) error {
		var err error
		c, err = GetCustody(tx, it.Key)
		return err
	}); err != nil {
		return err
	}
	// Facts outside the catalog are established first; the transaction
	// below records a consequence only if the custody row still is in the
	// state they were established for.
	var localFault, remoteFault string
	localChecked := false
	if c != nil {
		var err error
		switch {
		case c.State == contract.ArchiveCommitted && chk.Remote:
			if remoteFault, err = a.remoteFault(ctx, c); err != nil {
				return err
			}
			if remoteFault != "" {
				if localFault, err = a.localFault(it.Key); err != nil {
					return err
				}
				localChecked = true
			}
		case (c.State == contract.ArchivePending || c.State == contract.ArchiveOverdue) && chk.Local, c.State == contract.ArchiveLost:
			if localFault, err = a.localFault(it.Key); err != nil {
				return err
			}
			localChecked = true
		}
	}
	return a.st.Update(func(tx *store.Tx) error {
		if err := lease.Check(tx); err != nil {
			return err
		}
		cur, err := work.Get(tx, QueueCustody, it.Key)
		if err != nil || cur == nil {
			return err
		}
		if err := work.CheckItem(cur, it); err != nil {
			return err
		}
		now := a.st.Now()
		c, err := GetCustody(tx, it.Key)
		if err != nil {
			return err
		}
		if tomb, err := tx.RecordTombstone(it.Key); err != nil {
			return err
		} else if c == nil || tomb != nil {
			// Expired by retention: nothing is lost.
			return work.Complete(tx, *cur)
		}
		switch c.State {
		case contract.ArchiveCommitted:
			if remoteFault == "" || !localChecked {
				return work.Complete(tx, *cur)
			}
			if localFault == "" {
				// The local copy still verifies: archive it again.
				if err := a.requeue(tx, c, contract.CustodyQueued, "archived version not found ("+remoteFault+"); archiving the verified local copy again"); err != nil {
					return err
				}
				return work.Defer(tx, *cur, now.Add(a.cfg.OverdueAfter), nil)
			}
			if err := a.lost(tx, c, "archived version not found ("+remoteFault+") and the local copy "+localFault); err != nil {
				return err
			}
			return work.Defer(tx, *cur, now.Add(a.cfg.LostRecheck), nil)
		case contract.ArchivePending, contract.ArchiveOverdue:
			if localChecked && localFault != "" && c.VersionID == "" {
				if err := a.lost(tx, c, "no committed copy exists and the local copy "+localFault); err != nil {
					return err
				}
				return work.Defer(tx, *cur, now.Add(a.cfg.LostRecheck), nil)
			}
			if c.State == contract.ArchivePending {
				due := c.QueuedAt.Add(a.cfg.OverdueAfter)
				if now.Before(due) {
					return work.Defer(tx, *cur, due, nil)
				}
				reason := fmt.Sprintf("pending for %s, beyond the %s bound (not a loss claim)", now.Sub(c.QueuedAt).Round(time.Second), a.cfg.OverdueAfter)
				if err := AppendRevision(tx, c, contract.ArchiveOverdue, contract.CustodyOverdue, c.SegmentID, reason); err != nil {
					return err
				}
			}
			return work.Complete(tx, *cur)
		case contract.ArchiveLost:
			if !localChecked || localFault != "" {
				return work.Defer(tx, *cur, now.Add(a.cfg.LostRecheck), nil)
			}
			if err := a.requeue(tx, c, contract.CustodyRecovered, "a restored local copy verifies; archiving it again"); err != nil {
				return err
			}
			return work.Defer(tx, *cur, now.Add(a.cfg.OverdueAfter), nil)
		}
		return work.Complete(tx, *cur)
	})
}

// requeue makes a record pending again and queues it for archival.
func (a *Archiver) requeue(tx *store.Tx, c *Custody, transition, reason string) error {
	if err := reloadMaterializedCustody(tx, c); err != nil {
		return err
	}
	now := a.st.Now()
	c.SegmentID, c.VersionID, c.CommittedAt, c.QueuedAt = "", "", nil, now
	if c.Dispatch != "" {
		c.Dispatch = dispatchIndexed
	}
	if err := AppendRevision(tx, c, contract.ArchivePending, transition, "", reason); err != nil {
		return err
	}
	tx.OnCommit(a.Wake)
	if c.Dispatch == dispatchIndexed {
		return a.enqueueInitial(tx, c)
	}
	return work.Enqueue(tx, QueueRecords, work.LaneBulk, c.EvidenceID, now, recordItem{Target: c.Target, Class: c.Class, Bytes: c.Bytes})
}

// lost records a confirmed loss and stops archiving the record.
func (a *Archiver) lost(tx *store.Tx, c *Custody, reason string) error {
	if err := reloadMaterializedCustody(tx, c); err != nil {
		return err
	}
	if err := AppendRevision(tx, c, contract.ArchiveLost, contract.CustodyLost, c.SegmentID, reason); err != nil {
		return err
	}
	if it, err := work.Get(tx, QueueRecords, c.EvidenceID); err != nil {
		return err
	} else if it != nil {
		return work.Complete(tx, *it)
	}
	return nil
}

// localFault verifies a record's local copy. It returns "" when the copy
// verifies, a description when it is absent or fails verification, and an
// error when the check itself could not run (which proves nothing).
func (a *Archiver) localFault(evidenceID string) (string, error) {
	var present bool
	if err := a.st.View(func(tx *store.Tx) error {
		var err error
		present, _, err = tx.LocalCopy(evidenceID)
		return err
	}); err != nil {
		return "", err
	}
	if !present {
		return "was evicted", nil
	}
	err := a.st.VerifyRecord(evidenceID)
	switch {
	case err == nil:
		return "", nil
	case errors.Is(err, os.ErrNotExist), errors.Is(err, store.ErrCopyMissing):
		return "is missing", nil
	case errors.Is(err, store.ErrIntegrity):
		return "failed verification", nil
	}
	return "", err
}

// remoteFault checks a committed record's exact archived version. It
// returns "" when the version is present as committed, a description when
// the store reports it not found or different, and an error when the store
// could not answer (which proves nothing).
func (a *Archiver) remoteFault(ctx context.Context, c *Custody) (string, error) {
	var seg *Segment
	if err := a.st.View(func(tx *store.Tx) error {
		var err error
		seg, err = GetSegment(tx, c.SegmentID)
		return err
	}); err != nil {
		return "", err
	}
	if seg == nil {
		return "the committed segment row is missing", nil
	}
	v, err := a.reader.Head(ctx, seg.ObjectKey, seg.VersionID)
	if errors.Is(err, objstore.ErrNotFound) {
		return "version " + seg.VersionID + " of " + seg.ObjectKey + " is not found", nil
	}
	if err != nil {
		return "", err
	}
	if v.Size != seg.Size || v.Checksum != seg.Checksum {
		return "version " + seg.VersionID + " of " + seg.ObjectKey + " no longer matches the committed segment", nil
	}
	return "", nil
}

var errNotEvictable = errors.New("record is not evictable")

// Evict handles one eviction item (a work.Handler): it removes a
// committed record's local bytes; the record keeps its catalog row and
// its reads go to the archive.
func (a *Archiver) Evict(ctx context.Context, lease work.Lease, it work.Item) error {
	if isNativeEviction(it) {
		return a.evictNativeGroup(ctx, lease, it)
	}
	err := a.st.EvictLocal(it.Key, func(tx *store.Tx) error {
		if err := lease.Check(tx); err != nil {
			return err
		}
		c, err := GetCustody(tx, it.Key)
		if err != nil {
			return err
		}
		if c == nil || c.State != contract.ArchiveCommitted || c.VersionID == "" {
			return errNotEvictable
		}
		if _, err := materializeNativeCustody(tx, it.Key); err != nil {
			return err
		}
		return work.Complete(tx, it)
	})
	if errors.Is(err, errNotEvictable) || errors.Is(err, os.ErrNotExist) {
		// Not (or no longer) committed: the item is dropped; a later
		// commitment queues it again.
		return a.st.Update(func(tx *store.Tx) error {
			if err := lease.Check(tx); err != nil {
				return err
			}
			return work.Complete(tx, it)
		})
	}
	return err
}

// Runners returns the reconciler and (when eviction is configured) the
// evictor as work runners.
func (a *Archiver) Runners() []*work.Runner {
	out := []*work.Runner{{Store: a.st, Name: ReconcilerLease, Owner: "reconciler/" + contract.NewID("wk"), Queue: QueueCustody, Handle: a.Reconcile, Log: a.log}}
	if a.indexedActive.Load() {
		out = append(out, &work.Runner{Store: a.st, Name: IndexedCustodyLease, Owner: "indexed-custody/" + contract.NewID("wk"), Queue: QueueIndexedCustody, Handle: a.reconcileIndexed, Log: a.log})
	}
	if a.cfg.EvictLocalAfter > 0 {
		out = append(out, &work.Runner{Store: a.st, Name: EvictorLease, Owner: "evictor/" + contract.NewID("wk"), Queue: QueueEvict, Handle: a.Evict, Log: a.log})
	}
	return out
}

// DeleteCustody removes a record's custody row and exception index entry
// with its derived history (retention).
func DeleteCustody(tx *store.Tx, evidenceID string) error {
	c, err := GetCustody(tx, evidenceID)
	if err != nil || c == nil {
		return err
	}
	if c.LegacyCounted {
		if err := changeLegacyReference(tx, c.SegmentID, -1); err != nil {
			return err
		}
	}
	if exceptional(c.State) {
		if err := tx.Delete(bucketExceptions, exceptionKey(c.Target, c.State, c.EvidenceID)); err != nil {
			return err
		}
	}
	return tx.Delete(bucketCustody, evidenceID)
}

// CustodyView reads custody rows for the public custody routes (it needs
// no archiver: rows written under an earlier configuration stay readable).
type CustodyView struct{}

// Custody returns a record's archive assurance and appended history.
func (CustodyView) Custody(tx *store.Tx, evidenceID string) (contract.CustodyArchive, []contract.CustodyRevision, bool, error) {
	c, err := GetCustody(tx, evidenceID)
	if err != nil || c == nil {
		return contract.CustodyArchive{}, nil, false, err
	}
	queued := c.QueuedAt
	out := contract.CustodyArchive{State: c.State, Class: c.Class, QueuedAt: &queued, CommittedAt: c.CommittedAt, SegmentID: c.SegmentID, VersionID: c.VersionID}
	if c.State == contract.ArchivePending || c.State == contract.ArchiveOverdue {
		out.PendingSeconds = max(0, int64(tx.Store().Now().Sub(c.QueuedAt)/time.Second))
	}
	return out, c.History, true, nil
}

// Exceptions lists the records of target in state (overdue or
// confirmed_lost), in evidence ID order after the page token.
func (CustodyView) Exceptions(tx *store.Tx, target, state, after string, limit int) ([]string, string, error) {
	prefix := exceptionKey(target, state, "")
	start := ""
	if after != "" {
		if !contract.ValidEvidenceID(after) {
			return nil, "", store.ErrBadPageToken
		}
		start = prefix + after
	}
	if tx.Store().UsesSealedCustody() {
		if limit < 1 || limit > 1000 {
			return nil, "", store.ErrBadPageToken
		}
		candidates := map[string]bool{}
		add := func(id string) {
			if id <= after {
				return
			}
			candidates[id] = true
			if len(candidates) > limit+1 {
				largest := ""
				for k := range candidates {
					if k > largest {
						largest = k
					}
				}
				delete(candidates, largest)
			}
		}
		if err := tx.ForEach(bucketExceptions, prefix, start, func(k string, _ []byte) error { add(k[len(prefix):]); return nil }); err != nil {
			return nil, "", err
		}
		if err := tx.ForEachNativeCustody(func(id string, c *store.NativeCustody) error {
			if c.Target == target && c.State == state {
				add(id)
			}
			return nil
		}); err != nil {
			return nil, "", err
		}
		ids := make([]string, 0, len(candidates))
		for id := range candidates {
			ids = append(ids, id)
		}
		sort.Strings(ids)
		next := ""
		if len(ids) > limit {
			ids = ids[:limit]
			next = ids[len(ids)-1]
		}
		return ids, next, nil
	}
	var ids []string
	next := ""
	err := tx.ForEach(bucketExceptions, prefix, start, func(k string, _ []byte) error {
		if len(ids) == limit {
			next = ids[len(ids)-1]
			return store.ErrStop
		}
		ids = append(ids, k[len(prefix):])
		return nil
	})
	return ids, next, err
}

// ValidateIndexes checks custody rows against their segments and the
// exception index (migration and restore validation).
func ValidateIndexes(tx *store.Tx, limit int) ([]store.Problem, error) {
	var out []store.Problem
	add := func(p store.Problem) error {
		out = append(out, p)
		if len(out) >= limit {
			return store.ErrStop
		}
		return nil
	}
	err := tx.ForEach(bucketCustody, "", "", func(id string, raw []byte) error {
		var c Custody
		if err := json.Unmarshal(raw, &c); err != nil {
			return add(store.Problem{Check: "custody", Subject: id, Detail: "undecodable custody row", Repair: "restore it from the source catalog"})
		}
		if c.Dispatch != "" && c.Dispatch != dispatchIndexed && c.Dispatch != dispatchRetry {
			return add(store.Problem{Check: "custody_dispatch", Subject: id, Detail: "unknown dispatch representation", Repair: "restore the custody row"})
		}
		if awaiting(c.State) && c.Dispatch != "" {
			if !bytes.Equal(tx.GetRaw(bucketPending, c.PendingKey), pendingFlags(&c)) {
				return add(store.Problem{Check: "custody_dispatch", Subject: id, Detail: "pending dispatch flags disagree with custody", Repair: "rebuild the pending entry from custody"})
			}
			if string(tx.GetRaw(bucketMeta, indexedWorkMarker)) != "1" {
				return add(store.Problem{Check: "custody_dispatch", Subject: id, Detail: "indexed work without its feature marker", Repair: "restore the indexed-work marker"})
			}
		}
		if c.State == contract.ArchiveCommitted {
			seg, err := GetSegment(tx, c.SegmentID)
			if err != nil {
				return err
			}
			if seg == nil || seg.State != StateCommitted || seg.VersionID != c.VersionID {
				return add(store.Problem{Check: "archive_reference", Subject: id, Detail: "committed custody names a segment version the catalog does not hold", Repair: "restore the segment row from the source; the archived object is authoritative for its bytes"})
			}
		}
		if exceptional(c.State) && tx.GetRaw(bucketExceptions, exceptionKey(c.Target, c.State, id)) == nil {
			return add(store.Problem{Check: "custody_exceptions", Subject: id, Detail: "exceptional custody state missing from its index", Repair: "re-add the index entry from the custody row"})
		}
		if awaiting(c.State) && (c.PendingKey != pendingKey(&c) || tx.GetRaw(bucketPending, c.PendingKey) == nil) && tx.GetRaw(bucketMeta, "pending_index") != nil {
			return add(store.Problem{Check: "custody_pending", Subject: id, Detail: "pending custody missing from the pending index", Repair: "re-add the index entry from the custody row"})
		}
		return nil
	})
	if err == store.ErrStop {
		return out, nil
	}
	if err != nil {
		return out, err
	}
	// Every index entry names a record that is still awaiting commitment.
	err = tx.ForEach(bucketPending, "", "", func(key string, _ []byte) error {
		id := key[strings.IndexByte(key, 0)+1:]
		c, err := GetCustody(tx, id)
		if err != nil {
			return err
		}
		if c == nil || !awaiting(c.State) || c.PendingKey != key {
			return add(store.Problem{Check: "custody_pending", Subject: id, Detail: "pending index entry for a record that is not awaiting commitment", Repair: "remove the index entry"})
		}
		return nil
	})
	if err == store.ErrStop {
		return out, nil
	}
	if err != nil {
		return out, err
	}
	// Unpublished deletion authority is format data too. Backup/restore and
	// integrity checks must not silently carry a corrupted signed disposition
	// merely because no live record refers to this cancelled segment.
	err = tx.ForEach(bucketSegments, "", "", func(id string, raw []byte) error {
		var seg Segment
		if err := json.Unmarshal(raw, &seg); err != nil {
			return add(store.Problem{Check: "archive_segment", Subject: id, Detail: "undecodable segment metadata", Repair: "restore the segment row"})
		}
		if seg.NativeOrphan != nil {
			if seg.ID != id || ValidateNativeOrphan(tx, &seg) != nil {
				return add(store.Problem{Check: "archive_unpublished_disposition", Subject: id, Detail: "invalid authenticated unpublished native disposition", Repair: "restore its authenticated terminal segment metadata"})
			}
		}
		return nil
	})
	if err == store.ErrStop {
		err = nil
	}
	return out, err
}

// BackupFacts lists, in a backup's snapshot transaction, the records whose
// bytes had no archived copy yet and the committed segment versions the
// catalog references.
func BackupFacts(tx *store.Tx) (pending, segments []string, err error) {
	pending, segments = []string{}, []string{}
	err = tx.ForEach(bucketCustody, "", "", func(id string, raw []byte) error {
		var c Custody
		if err := json.Unmarshal(raw, &c); err != nil {
			return err
		}
		if c.State == contract.ArchivePending || c.State == contract.ArchiveOverdue {
			pending = append(pending, id)
		}
		return nil
	})
	if err == nil && tx.Store().UsesSealedCustody() {
		err = tx.ForEachNativeCustody(func(id string, c *store.NativeCustody) error {
			if awaiting(c.State) {
				pending = append(pending, id)
			}
			return nil
		})
	}
	if err != nil {
		return nil, nil, err
	}
	err = tx.ForEach(bucketSegments, "", "", func(_ string, raw []byte) error {
		var s Segment
		if err := json.Unmarshal(raw, &s); err != nil {
			return err
		}
		if s.State == StateCommitted {
			segments = append(segments, s.ObjectKey+"@"+s.VersionID)
		}
		return nil
	})
	return pending, segments, err
}
