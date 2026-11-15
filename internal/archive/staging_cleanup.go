package archive

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/drost-ai/sentry/internal/contract"
	"github.com/drost-ai/sentry/internal/durable"
	"github.com/drost-ai/sentry/internal/store"
	"github.com/drost-ai/sentry/internal/work"
)

const terminalStagingBatch = 16

// This collector exists only for one Step. It captures work together with a
// successful terminal observation, never discovers or advances pending work.
// A full batch is flushed before another sealing advance can append to it.
type terminalStagingCollector struct {
	a     *Archiver
	ctx   context.Context
	lease work.Lease
	items []work.Item
}

func (c *terminalStagingCollector) add(item work.Item) error {
	if len(c.items) >= terminalStagingBatch {
		return store.ErrIntegrity
	}
	item.Payload = bytes.Clone(item.Payload)
	c.items = append(c.items, item)
	return nil
}

func (c *terminalStagingCollector) flushFull() error {
	if len(c.items) < terminalStagingBatch {
		return nil
	}
	return c.flush()
}

func (c *terminalStagingCollector) flush() (result error) {
	items := c.items
	c.items = nil // Errors retain durable work, not a second attempt in defer.
	for len(items) != 0 {
		err := c.a.cleanupTerminalStaging(c.ctx, c.lease, items)
		if err == nil {
			return result
		}
		result = errors.Join(result, err)
		if errors.Is(err, work.ErrLeaseLost) || c.ctx.Err() != nil {
			return errors.Join(result, c.ctx.Err())
		}
		retry := items
		var failure *terminalStagingFailure
		if errors.As(err, &failure) {
			retry = failure.retry
		}
		failed := map[string]bool{}
		for _, item := range retry {
			if rerr := c.a.retrySegmentWork(c.lease, item, err); rerr != nil {
				return errors.Join(result, rerr)
			}
			failed[item.Key] = true
		}
		var healthy []work.Item
		for _, item := range items {
			if !failed[item.Key] {
				healthy = append(healthy, item)
			}
		}
		if len(healthy) >= len(items) {
			return errors.Join(result, store.ErrIntegrity)
		}
		items = healthy
	}
	return result
}

// Retry only positively identified failing items after a partial unlink failure.
// Every captured item remains durable until a complete batch succeeds. Healthy
// items can form the next batch while the failing item observes its backoff.
type terminalStagingFailure struct {
	cause error
	retry []work.Item
}

func (e *terminalStagingFailure) Error() string { return e.cause.Error() }
func (e *terminalStagingFailure) Unwrap() error { return e.cause }

func checkTerminalStaging(tx *store.Tx, items []work.Item) error {
	ids := make([]string, len(items))
	for i, item := range items {
		ids[i] = item.Key
	}
	tx.Prefetch(bucketSegments, ids)
	work.Prefetch(tx, QueueSegments, ids)
	for _, captured := range items {
		cur, err := GetSegment(tx, captured.Key)
		if err == nil && (cur == nil || cur.ID != captured.Key || cur.State != StateCommitted && cur.State != StateConflict) {
			err = store.ErrIntegrity
		}
		if err == nil {
			var item *work.Item
			item, err = work.Get(tx, QueueSegments, captured.Key)
			if err == nil && item == nil {
				err = work.ErrItemChanged
			}
			if err == nil {
				err = work.CheckItem(item, captured)
			}
		}
		if err != nil {
			return &terminalStagingFailure{err, []work.Item{captured}}
		}
	}
	return nil
}

// Guard ALL current inputs before any unlink; sync once after all attempts;
// then recheck ALL inputs before atomically completing any item. Publication
// remains terminal throughout, and no missing item authorizes a file effect.
func (a *Archiver) cleanupTerminalStaging(ctx context.Context, lease work.Lease, items []work.Item) error {
	if len(items) == 0 {
		return nil
	}
	if len(items) > terminalStagingBatch {
		return store.ErrIntegrity
	}
	items = append([]work.Item(nil), items...)
	seen := map[string]bool{}
	for i := range items {
		item := &items[i]
		if item.Queue != QueueSegments || !contract.ValidID("sg", item.Key) || seen[item.Key] {
			return store.ErrIntegrity
		}
		seen[item.Key] = true
		item.Payload = bytes.Clone(item.Payload)
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := a.summaryUpdate(func(tx *store.Tx) error {
		if err := lease.Check(tx); err != nil {
			return err
		}
		return checkTerminalStaging(tx, items)
	}); err != nil {
		return err
	}
	if a.cfg.StagingDir != "" { // In-memory test archivers have no file scope.
		var failures []error
		var retry []work.Item
		for _, item := range items {
			if err := ctx.Err(); err != nil {
				failures = append(failures, err)
				retry = items
				break
			}
			if err := os.Remove(a.stagingPath(item.Key)); err != nil && !errors.Is(err, os.ErrNotExist) {
				failures = append(failures, err)
				retry = append(retry, item)
			}
		}
		// A partial failure still owes a barrier for every successful unlink.
		// Already absent files also require this same directory barrier.
		err := fault(a.faults().BeforeStagingDirectorySync)
		if err == nil {
			err = durable.SyncDirs([]string{a.cfg.StagingDir})
		}
		if err != nil {
			failures = append(failures, fmt.Errorf("staging directory sync: %w", err))
			retry = items
		}
		if len(failures) != 0 {
			return &terminalStagingFailure{errors.Join(failures...), retry}
		}
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	return a.summaryUpdate(func(tx *store.Tx) error {
		if err := lease.Check(tx); err != nil {
			return err
		}
		if err := checkTerminalStaging(tx, items); err != nil {
			return err
		}
		for _, item := range items {
			if err := tx.Delete(bucketActive, item.Key); err != nil {
				return err
			}
			if err := work.Complete(tx, item); err != nil {
				return err
			}
		}
		return nil
	})
}

func (a *Archiver) retrySegmentWork(lease work.Lease, item work.Item, cause error) error {
	a.log.Warn("archive segment step failed; retrying", "segment", item.Key, "error", cause.Error())
	return a.summaryUpdate(func(tx *store.Tx) error {
		if err := lease.Check(tx); err != nil {
			return err
		}
		return work.Retry(tx, item, a.st.Now().Add(work.Backoff(item.Attempts)), cause.Error())
	})
}

// Recoverable terminal cleanup errors are returned separately so Step can
// continue independent sealing and still report every failed cleanup. Backend,
// lease, cancellation and stale-retry failures stop the current pass.
func (a *Archiver) drainSegmentWork(ctx context.Context, lease work.Lease) (cleanupErrors, fatal error) {
	for {
		if err := ctx.Err(); err != nil {
			return cleanupErrors, err
		}
		var items, terminal, pending []work.Item
		if err := a.st.View(func(tx *store.Tx) error {
			// A read is run again on a fresh snapshot if a group slot it had
			// not read yet was retired under it (Store.View): start over.
			terminal, pending = terminal[:0], pending[:0]
			var err error
			items, err = work.Due(tx, QueueSegments, a.st.Now(), terminalStagingBatch)
			if err != nil {
				return err
			}
			ids := make([]string, len(items))
			for i, item := range items {
				ids[i] = item.Key
			}
			tx.Prefetch(bucketSegments, ids)
			for _, item := range items {
				seg, err := GetSegment(tx, item.Key)
				if err == nil && seg != nil && (seg.State == StateCommitted || seg.State == StateConflict) {
					terminal = append(terminal, item)
				} else {
					// An undecodable/missing row uses the existing per-item error
					// and retry path; it cannot prevent healthy terminal cleanup.
					pending = append(pending, item)
				}
			}
			return nil
		}); err != nil {
			return cleanupErrors, err
		}
		if len(items) == 0 {
			return cleanupErrors, nil
		}
		progressed := false
		for _, item := range pending {
			err := a.advanceSegment(ctx, lease, item.Key, false, nil)
			if errors.Is(err, work.ErrLeaseLost) || ctx.Err() != nil {
				return cleanupErrors, errors.Join(err, ctx.Err())
			}
			if err != nil {
				if err := a.retrySegmentWork(lease, item, err); err != nil {
					return cleanupErrors, err
				}
				continue
			}
			terminal = append(terminal, item)
			progressed = true
		}
		if len(terminal) != 0 {
			err := a.cleanupTerminalStaging(ctx, lease, terminal)
			if errors.Is(err, work.ErrLeaseLost) || ctx.Err() != nil {
				return cleanupErrors, errors.Join(err, ctx.Err())
			}
			if err != nil {
				cleanupErrors = errors.Join(cleanupErrors, err)
				retry := terminal
				var failure *terminalStagingFailure
				if errors.As(err, &failure) {
					retry = failure.retry
				}
				for _, item := range retry {
					if rerr := a.retrySegmentWork(lease, item, err); rerr != nil {
						return cleanupErrors, rerr
					}
				}
				// Backing off a bad file lets the remaining due items form a
				// fresh successful batch, without falsely completing this one.
				progressed = progressed || len(retry) < len(terminal)
			} else {
				progressed = true
			}
		}
		if !progressed {
			return cleanupErrors, nil
		}
	}
}

// Older executables could leave terminal files after completing their work.
// Reconcile only canonical regular files with an existing terminal catalog
// identity. Directory reads and each repair transaction are bounded to64 entries;
// unknown files and symlinks are retained, never inferred safe from absence.
func (a *Archiver) recoverTerminalStaging() (int, error) {
	if a.cfg.StagingDir == "" {
		return 0, nil
	}
	dir, err := os.Open(a.cfg.StagingDir)
	if err != nil {
		return 0, err
	}
	defer dir.Close()
	n := 0
	for {
		entries, readErr := dir.ReadDir(64)
		if readErr != nil && !errors.Is(readErr, io.EOF) {
			return n, readErr
		}
		var ids []string
		for _, entry := range entries {
			id, ok := strings.CutSuffix(entry.Name(), ".dsa")
			if ok && contract.ValidID("sg", id) && entry.Type().IsRegular() {
				ids = append(ids, id)
			}
		}
		added := 0
		if len(ids) > 0 {
			if err := a.summaryUpdate(func(tx *store.Tx) error {
				added = 0
				for _, id := range ids {
					seg, err := GetSegment(tx, id)
					if err != nil {
						return err
					}
					if seg == nil || seg.ID != id || seg.State != StateCommitted && seg.State != StateConflict {
						continue
					}
					if item, err := work.Get(tx, QueueSegments, id); err != nil {
						return err
					} else if item != nil {
						continue
					}
					if err := tx.PutRaw(bucketActive, id, nil); err != nil {
						return err
					}
					if err := work.Enqueue(tx, QueueSegments, work.LaneBulk, id, a.st.Now(), nil); err != nil {
						return err
					}
					added++
				}
				return nil
			}); err != nil {
				return n, err
			}
			n += added
		}
		if errors.Is(readErr, io.EOF) {
			return n, nil
		}
	}
}
