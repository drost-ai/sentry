package work

import (
	"context"
	"errors"
	"log/slog"
	"time"

	"github.com/drost-ai/sentry/internal/store"
)

// Handler processes one item. It commits the item's consequence and
// Complete(tx, it) in one transaction that also runs lease.Check, so a
// stale owner can never commit. Returning an error schedules a retry.
type Handler func(ctx context.Context, lease Lease, it Item) error

// Runner runs one worker role over one queue: it holds the role's lease,
// processes due items in due order, and finds work by scanning the catalog
// at start, after every wakeup and every ScanEvery, so a lost wakeup only
// adds latency.
type Runner struct {
	Store     *store.Store
	Name      string // lease name (one current owner)
	Owner     string
	Queue     string
	TTL       time.Duration
	ScanEvery time.Duration
	Batch     int
	Handle    Handler
	Log       *slog.Logger

	wake chan struct{}
}

func (r *Runner) init() {
	if r.wake == nil {
		r.wake = make(chan struct{}, 1)
	}
	if r.TTL <= 0 {
		r.TTL = 30 * time.Second
	}
	if r.ScanEvery <= 0 {
		r.ScanEvery = 5 * time.Second
	}
	if r.Batch <= 0 {
		r.Batch = 64
	}
	if r.Log == nil {
		r.Log = slog.Default()
	}
}

// Wake asks the runner to scan now (a hint; never required).
func (r *Runner) Wake() {
	r.init()
	select {
	case r.wake <- struct{}{}:
	default:
	}
}

// Run processes work until ctx ends.
func (r *Runner) Run(ctx context.Context) {
	r.init()
	var lease Lease
	held := false
	tick := time.NewTicker(r.ScanEvery)
	defer tick.Stop()
	for ctx.Err() == nil {
		var err error
		if !held || time.Until(lease.ExpiresAt) < r.TTL/2 {
			if held {
				lease, err = Renew(r.Store, lease, r.TTL)
			} else {
				lease, err = Acquire(r.Store, r.Name, r.Owner, r.TTL)
			}
			held = err == nil
			if err != nil && !errors.Is(err, ErrLeaseHeld) && !errors.Is(err, ErrLeaseLost) {
				r.Log.Warn("work lease", "worker", r.Name, "error", err.Error())
			}
		}
		if held {
			if lost := r.drain(ctx, lease); lost {
				held = false
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-r.wake:
		case <-tick.C:
		}
	}
}

// drain processes due items until none are left; it reports a lost lease.
func (r *Runner) drain(ctx context.Context, lease Lease) bool {
	for ctx.Err() == nil {
		var items []Item
		if err := r.Store.View(func(tx *store.Tx) error {
			var err error
			items, err = Due(tx, r.Queue, r.Store.Now(), r.Batch)
			return err
		}); err != nil {
			r.Log.Warn("work scan", "worker", r.Name, "error", err.Error())
			return false
		}
		if len(items) == 0 {
			return false
		}
		for _, it := range items {
			if time.Until(lease.ExpiresAt) < r.TTL/2 {
				l, err := Renew(r.Store, lease, r.TTL)
				if err != nil {
					return true
				}
				lease = l
			}
			err := r.Handle(ctx, lease, it)
			if err == nil {
				continue
			}
			if errors.Is(err, ErrLeaseLost) {
				r.Log.Warn("work lease lost; not committing", "worker", r.Name, "item", it.Key)
				return true
			}
			if errors.Is(err, ErrItemChanged) {
				continue
			}
			if ctx.Err() != nil {
				return false
			}
			r.Log.Warn("work item failed; retrying", "worker", r.Name, "item", it.Key, "attempts", it.Attempts+1, "error", err.Error())
			if rerr := r.Store.Update(func(tx *store.Tx) error {
				if err := lease.Check(tx); err != nil {
					return err
				}
				return Retry(tx, it, r.Store.Now().Add(Backoff(it.Attempts)), err.Error())
			}); errors.Is(rerr, ErrLeaseLost) {
				return true
			}
		}
	}
	return false
}
