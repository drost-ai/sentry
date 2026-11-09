package archive

import (
	"context"
	"errors"
	"time"

	"github.com/drost-ai/sentry/internal/store"
	"github.com/drost-ai/sentry/internal/work"
)

const nativeRepairKey = "native_custody_repair_cursor"

type nativeRepairCursor struct {
	After string    `json:"after,omitempty"`
	Next  time.Time `json:"next,omitempty"`
}

// The control worker repairs a bounded catalog page independently of uploads.
// Its persisted cursor survives restarts; queue rows remain accelerators only.
func (a *Archiver) maintainNativeCustody(ctx context.Context, lease work.Lease, item work.Item) error {
	if !a.st.UsesSealedCustody() {
		return nil
	}
	if err := a.summaryUpdate(func(tx *store.Tx) error {
		if err := lease.Check(tx); err != nil {
			return err
		}
		current, err := work.Get(tx, QueueIndexedCustody, item.Key)
		if err != nil {
			return err
		}
		if current == nil {
			return work.ErrItemChanged
		}
		if err := work.CheckItem(current, item); err != nil {
			return err
		}
		var cursor nativeRepairCursor
		if _, err := tx.Get(bucketMeta, nativeRepairKey, &cursor); err != nil {
			return err
		}
		if _, err := tx.SealEvidenceGroups(32); err != nil {
			return err
		}
		if a.st.Now().Before(cursor.Next) {
			return nil
		}
		next, err := tx.RepairNativeCustodyQueues(cursor.After, 32, lease.Check)
		if err != nil {
			return err
		}
		cursor.After = next
		cursor.Next = a.st.Now()
		if next == "" {
			cursor.Next = cursor.Next.Add(30 * time.Second)
		}
		return tx.Put(bucketMeta, nativeRepairKey, cursor)
	}); err != nil {
		return err
	}
	groups, err := a.st.NativeCustodyQueueGroups(ctx, true, 8)
	if err != nil {
		return err
	}
	var failures error
	if len(groups) > 0 {
		var ids []string
		for _, group := range groups {
			ids = append(ids, group.ID)
		}
		if err := a.st.SealGroupsCustody(ctx, ids); err != nil {
			if ctx.Err() != nil {
				return err
			}
			for _, id := range ids {
				if err := a.st.SealGroupCustody(ctx, id); err != nil {
					if ctx.Err() != nil || errors.Is(err, work.ErrLeaseLost) {
						return err
					}
					failures = errors.Join(failures, err)
				}
			}
		}
	}
	return errors.Join(failures, a.sweepNativeOverdue(ctx, lease))
}
