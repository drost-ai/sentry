package archive

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/drost-ai/sentry/internal/catalog/writerdiag"
	"github.com/drost-ai/sentry/internal/contract"
	"github.com/drost-ai/sentry/internal/store"
	"github.com/drost-ai/sentry/internal/work"
)

const (
	dispatchIndexed          = "indexed"
	dispatchRetry            = "retry"
	indexedWorkMarker        = "indexed_work"
	QueueIndexedCustody      = "custody-indexed"
	IndexedCustodyLease      = "custody-indexed-reconciler"
	sweepKey                 = "pending"
	flagIndexed         byte = 1
	flagUnassigned      byte = 2
	flagPending         byte = 4
	indexedScanLimit         = 1024
)

// Typed values are accelerators only. Empty values remain legacy entries.
func pendingFlags(c *Custody) []byte {
	f := flagIndexed
	if c.Dispatch == dispatchIndexed && c.SegmentID == "" {
		f |= flagUnassigned
	}
	if c.State == contract.ArchivePending {
		f |= flagPending
	}
	return []byte{1, f}
}
func indexedFlags(raw []byte) (byte, error) {
	if len(raw) == 0 {
		return 0, nil
	}
	if len(raw) != 2 || raw[0] != 1 || raw[1] & ^byte(7) != 0 || raw[1]&flagIndexed == 0 {
		return 0, store.ErrIntegrity
	}
	return raw[1], nil
}

func (a *Archiver) enqueueInitial(tx *store.Tx, c *Custody) error {
	if c.Dispatch != dispatchIndexed {
		if err := work.Enqueue(tx, QueueCustody, work.LaneControl, c.EvidenceID, c.QueuedAt.Add(a.cfg.OverdueAfter), nil); err != nil {
			return err
		}
		return work.Enqueue(tx, QueueRecords, work.LaneBulk, c.EvidenceID, c.QueuedAt, recordItem{Target: c.Target, Class: c.Class, Bytes: c.Bytes})
	}
	if string(tx.GetRaw("meta", "schema_version")) != fmt.Sprint(store.SchemaVersion) {
		return store.ErrIntegrity
	}
	if string(tx.GetRaw(bucketMeta, indexedWorkMarker)) != "1" {
		if err := tx.PutRaw(bucketMeta, indexedWorkMarker, []byte("1")); err != nil {
			return err
		}
	}
	tx.OnCommit(func() { a.indexedActive.Store(true) })
	var cursor indexedCursor
	if _, err := tx.Get(bucketMeta, indexedCursorKey, &cursor); err != nil {
		return err
	}
	before := cursor.After
	if cursor.After != "" && c.PendingKey <= cursor.After {
		cursor.After = ""
	}
	// New work can fill a previously young group before its age deadline.
	// Revisit the earliest deferred group, without undoing an earlier rewind.
	if cursor.Deferred != "" {
		if _, err := pendingTime(cursor.Deferred); err != nil {
			return err
		}
		anchor := cursor.Deferred[:17]
		if cursor.After != "" && cursor.After > anchor {
			cursor.After = anchor
		}
	}
	if cursor.After != before {
		if err := tx.Put(bucketMeta, indexedCursorKey, cursor); err != nil {
			return err
		}
	}
	due := c.QueuedAt.Add(a.cfg.OverdueAfter)
	current, err := work.Get(tx, QueueIndexedCustody, sweepKey)
	if err != nil {
		return err
	}
	var reset any
	if current != nil && due.Before(current.DueAt) && len(current.Payload) > 0 {
		reset = indexedSweep{}
	}
	return work.Enqueue(tx, QueueIndexedCustody, work.LaneControl, sweepKey, due, reset)
}

// SchedulerMode keeps admission and draining visible separately.
func (a *Archiver) SchedulerMode() string {
	if a.cfg.IndexedWork {
		return "experimental_indexed"
	}
	if a.indexedActive.Load() {
		return "draining_indexed_and_legacy"
	}
	return "legacy_jobs"
}

const indexedCursorKey = "indexed_cursor"

type indexedCursor struct {
	After    string `json:"after,omitempty"`
	Deferred string `json:"deferred,omitempty"`
}

func parsePendingTime(key string, prefix bool) (time.Time, error) {
	if len(key) < 17 || key[16] != 0 || strings.IndexByte(key, 0) != 16 {
		return time.Time{}, store.ErrIntegrity
	}
	if !(prefix && len(key) == 17) && !contract.ValidEvidenceID(key[17:]) {
		return time.Time{}, store.ErrIntegrity
	}
	ns, err := strconv.ParseInt(key[:16], 16, 64)
	if err != nil || ns < 0 {
		return time.Time{}, store.ErrIntegrity
	}
	return time.Unix(0, ns), nil
}
func pendingTime(key string) (time.Time, error) { return parsePendingTime(key, false) }
func cursorTime(key string) (time.Time, error)  { return parsePendingTime(key, true) }
func deferIndexed(cursor *indexedCursor, key string) {
	if cursor.Deferred == "" || key < cursor.Deferred {
		cursor.Deferred = key
	}
}

// Discovery, current-state checks, membership and cursor publication share one
// transaction. Producer admission reads/resets this cursor in its transaction:
// an insertion into a scanned range cannot be skipped across a successful
// SERIALIZABLE cursor commit. Wakeups and process-local callbacks are only hints.
func (a *Archiver) sealIndexedDue(ctx context.Context, lease work.Lease, terminal *terminalStagingCollector) error {
	for page := 0; page < 4; page++ {
		var segments []string
		more := false
		err := a.measuredSummaryUpdate(writerdiag.PhaseArchiveClaimCommitted, writerdiag.PhaseArchiveClaimFailed, func(tx *store.Tx) error {
			segments = nil
			more = false
			if err := lease.Check(tx); err != nil {
				return err
			}
			var cursor indexedCursor
			if _, err := tx.Get(bucketMeta, indexedCursorKey, &cursor); err != nil {
				return err
			}
			if cursor.After != "" {
				if _, err := cursorTime(cursor.After); err != nil {
					return err
				}
			}
			now := a.st.Now()
			if cursor.Deferred != "" {
				at, err := pendingTime(cursor.Deferred)
				if err != nil {
					return err
				}
				anchor, err := GetCustody(tx, cursor.Deferred[17:])
				if err != nil {
					return err
				}
				liveAnchor := anchor != nil && anchor.PendingKey == cursor.Deferred && anchor.Dispatch == dispatchIndexed && anchor.SegmentID == "" && awaiting(anchor.State)
				if liveAnchor {
					facts, err := tx.RecordFacts(anchor.EvidenceID)
					if err != nil {
						return err
					}
					liveAnchor = facts.Found && facts.Tombstone == nil
				}
				if !liveAnchor || !now.Before(at.Add(a.cfg.SegmentMaxAge)) {
					before := cursor.Deferred[:17]
					// A deferred revisit may rewind discovery, never advance over a
					// more recent producer rewind for an earlier insertion.
					if cursor.After != "" && cursor.After > before {
						cursor.After = before
					}
					cursor.Deferred = ""
				}
			}
			start, last := cursor.After, cursor.After
			n := 0
			var keys, ids []string
			err := func() error {
				defer writerdiag.Begin(writerdiag.ClassArchive, writerdiag.PhaseArchiveClaimScan)()
				return tx.ForEach(bucketPending, "", start, func(k string, v []byte) error {
					if n == max(indexedScanLimit, 4*a.cfg.SegmentMaxRecords) {
						more = true
						return store.ErrStop
					}
					n++
					last = k
					flags, err := indexedFlags(v)
					if err != nil {
						return err
					}
					if flags&flagUnassigned != 0 {
						if _, err := pendingTime(k); err != nil {
							return err
						}
						keys = append(keys, k)
						ids = append(ids, k[17:])
					}
					return nil
				})
			}()
			if err != nil {
				return err
			}
			defer writerdiag.Begin(writerdiag.ClassArchive, writerdiag.PhaseArchiveClaimMembers)()
			if a.Faults != nil && a.Faults.AfterIndexedScan != nil {
				if err := a.Faults.AfterIndexedScan(); err != nil {
					return err
				}
			}
			tx.PrefetchArchivePendingFacts(keys)
			tx.Prefetch(bucketCustody, ids)
			groups := map[string][]*Custody{}
			for i, id := range ids {
				c, err := GetCustody(tx, id)
				if err != nil {
					return err
				}
				if c == nil || c.PendingKey != keys[i] || c.Dispatch != dispatchIndexed || c.SegmentID != "" || !awaiting(c.State) {
					return store.ErrIntegrity
				}
				facts, err := tx.RecordFacts(id)
				if err != nil {
					return err
				}
				if !facts.Found || facts.Target != c.Target {
					return store.ErrIntegrity
				}
				if facts.Tombstone != nil {
					continue
				}
				key := c.Target + "\x00" + c.Class
				groups[key] = append(groups[key], c)
			}
			order := make([]string, 0, len(groups))
			for k := range groups {
				order = append(order, k)
			}
			sort.Strings(order)
			for _, k := range order {
				items := groups[k]
				for len(items) > 0 {
					count := 0
					var size int64
					for count < len(items) {
						c := items[count]
						if count > 0 && (c.Isolated || items[0].Isolated) {
							break
						}
						if count > 0 && (count >= a.cfg.SegmentMaxRecords || size+c.Bytes > a.cfg.SegmentMaxBytes) {
							break
						}
						count++
						size += c.Bytes
						if c.Isolated {
							break
						}
					}
					full := count >= a.cfg.SegmentMaxRecords || size >= a.cfg.SegmentMaxBytes || count < len(items)
					if !full && now.Before(items[0].QueuedAt.Add(a.cfg.SegmentMaxAge)) {
						deferIndexed(&cursor, items[0].PendingKey)
						break
					}
					id := contract.NewID("sg")
					seg := Segment{ID: id, Target: items[0].Target, Class: items[0].Class, State: StateBuilding, ObjectKey: "seg/" + id + ".dsa", ManifestKey: "manifests/" + id + ".json", CreatedAt: now}
					for _, c := range items[:count] {
						c.SegmentID = id
						if err := putCustody(tx, c); err != nil {
							return err
						}
						seg.Entries = append(seg.Entries, c.EvidenceID)
					}
					if err := a.indexSegmentMembers(tx, &seg); err != nil {
						return err
					}
					if err := tx.Put(bucketSegments, id, seg); err != nil {
						return err
					}
					if err := tx.PutRaw(bucketActive, id, nil); err != nil {
						return err
					}
					if err := work.Enqueue(tx, QueueSegments, work.LaneBulk, id, now, nil); err != nil {
						return err
					}
					segments = append(segments, id)
					items = items[count:]
				}
			}
			cursor.After = last
			return tx.Put(bucketMeta, indexedCursorKey, cursor)
		})
		if err != nil {
			return err
		}
		for _, id := range segments {
			if err := terminal.flushFull(); err != nil {
				return err
			}
			if err := a.advanceSegment(ctx, lease, id, false, terminal); err != nil {
				if errors.Is(err, work.ErrLeaseLost) || ctx.Err() != nil {
					return err
				}
				a.log.Warn("indexed archive segment failed; retrying", "segment", id, "error", err.Error())
				a.retrySegment(lease, id, err)
			}
		}
		if !more {
			return nil
		}
	}
	return nil
}

type indexedSweep struct {
	After string `json:"after,omitempty"`
}

// The independent control role retains one marker and bounded cursor. Partial
// passes keep their original due time so unfinished debt stays visible.
func (a *Archiver) reconcileIndexed(ctx context.Context, lease work.Lease, it work.Item) error {
	if it.Key != sweepKey {
		return store.ErrIntegrity
	}
	var scan indexedSweep
	if len(it.Payload) > 0 && json.Unmarshal(it.Payload, &scan) != nil {
		return store.ErrIntegrity
	}
	if err := a.maintainNativeCustody(ctx, lease, it); err != nil {
		return err
	}
	return a.summaryUpdate(func(tx *store.Tx) error {
		if err := lease.Check(tx); err != nil {
			return err
		}
		cur, err := work.Get(tx, QueueIndexedCustody, sweepKey)
		if err != nil || cur == nil {
			return err
		}
		if err := work.CheckItem(cur, it); err != nil {
			return err
		}
		now := a.st.Now()
		cut := now.Add(-a.cfg.OverdueAfter)
		last := scan.After
		more := false
		next := now.Add(a.cfg.OverdueAfter)
		type entry struct{ key, id string }
		var selected []entry
		n := 0
		err = tx.ForEach(bucketPending, "", scan.After, func(k string, v []byte) error {
			if n == 256 {
				more = true
				return store.ErrStop
			}
			n++
			last = k
			flags, err := indexedFlags(v)
			if err != nil {
				return err
			}
			if flags&flagPending == 0 {
				return nil
			}
			queued, err := pendingTime(k)
			if err != nil {
				return err
			}
			i := 16
			if queued.After(cut) {
				next = queued.Add(a.cfg.OverdueAfter)
				return store.ErrStop
			}
			selected = append(selected, entry{k, k[i+1:]})
			return nil
		})
		if err != nil {
			return err
		}
		ids := make([]string, len(selected))
		keys := make([]string, len(selected))
		for i, e := range selected {
			ids[i] = e.id
			keys[i] = e.key
		}
		tx.PrefetchArchivePendingFacts(keys)
		tx.Prefetch(bucketCustody, ids)
		for _, e := range selected {
			c, err := GetCustody(tx, e.id)
			if err != nil {
				return err
			}
			if c == nil || c.PendingKey != e.key || c.Dispatch == "" || c.State != contract.ArchivePending {
				return store.ErrIntegrity
			}
			f, err := tx.RecordFacts(e.id)
			if err != nil {
				return err
			}
			if !f.Found || f.Tombstone != nil {
				continue
			}
			if now.Before(c.QueuedAt.Add(a.cfg.OverdueAfter)) {
				return work.ErrItemChanged
			}
			reason := fmt.Sprintf("pending for %s, beyond the %s bound (not a loss claim)", now.Sub(c.QueuedAt).Round(time.Second), a.cfg.OverdueAfter)
			if err := AppendRevision(tx, c, contract.ArchiveOverdue, contract.CustodyOverdue, c.SegmentID, reason); err != nil {
				return err
			}
		}
		if more {
			return work.Defer(tx, *cur, it.DueAt, indexedSweep{After: last})
		}
		if a.st.UsesSealedCustody() {
			// Native queues may be repaired or become due while provider IO
			// stalls. The independent control worker revisits them boundedly.
			if deadline := now.Add(30 * time.Second); deadline.Before(next) {
				next = deadline
			}
			var repair nativeRepairCursor
			if _, err := tx.Get(bucketMeta, nativeRepairKey, &repair); err != nil {
				return err
			}
			if repair.After != "" {
				next = now // continue the bounded catalog page cycle promptly
			}
		}
		return work.Defer(tx, *cur, next, nil)
	})
}
