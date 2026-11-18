package kube

import (
	"context"
	"fmt"
	"time"

	"github.com/drost-ai/sentry/internal/contract"
)

// Watcher keeps the inventory current for one node: list, then watch from
// the list's resource version; a disconnected watch resumes from the last
// resource version; an expired one (410) relists, marks pods absent from
// the relist as gone and reports the interval as a watch_relist gap
// (deletions and short-lived pods inside it were not observed).
type Watcher struct {
	Client *Client
	Node   string
	Inv    *Inventory
	// OnRevision receives each pod revision (relist entries included).
	OnRevision func(rev contract.InventoryRevision)
	// OnGap receives inventory gaps (reason, first, last, detail).
	OnGap func(reason string, first, last time.Time, detail string)
	// OnSynced is called after each successful list.
	OnSynced func()
	// SkipSnapshotRevisions updates attribution on relist without
	// presenting retained pods as new workload activity.
	SkipSnapshotRevisions bool
	// OnWatchState distinguishes an established quiet stream from its
	// unavailable intervals. Observation bounds the watch's lifetime.
	OnWatchState func(available bool)
	Clock        func() time.Time
	Backoff      time.Duration
}

func (w *Watcher) now() time.Time {
	if w.Clock != nil {
		return w.Clock()
	}
	return time.Now()
}

// Run keeps watching until ctx ends.
func (w *Watcher) Run(ctx context.Context) {
	selector := "spec.nodeName=" + w.Node
	backoff := w.Backoff
	if backoff <= 0 {
		backoff = time.Second
	}
	var rv string
	var lastGood time.Time
	listed := false
	for ctx.Err() == nil {
		if !listed {
			pods, listRV, err := w.Client.ListPods(ctx, selector)
			if err != nil {
				if w.OnGap != nil && IsForbidden(err) {
					w.OnGap(contract.GapPermissionDenied, w.now(), w.now(), "pods list: "+err.Error())
				}
				sleep(ctx, backoff)
				continue
			}
			at := w.now()
			present := map[string]bool{}
			for _, p := range pods {
				present[p.Metadata.UID] = true
				rev := w.Inv.Apply(PodEvent{Type: "RELIST", Pod: p}, at)
				if w.OnRevision != nil && !w.SkipSnapshotRevisions {
					w.OnRevision(rev)
				}
			}
			for _, uid := range w.Inv.MarkGone(present, at) {
				if pl := w.Inv.Pod(uid); pl != nil && w.OnRevision != nil && !w.SkipSnapshotRevisions {
					t := at
					w.OnRevision(contract.InventoryRevision{Object: contract.InvPod, UID: uid, Name: pl.Name, Namespace: pl.Namespace, ResourceVersion: listRV,
						Change: contract.ChangeDelete, NodeName: pl.NodeName, Owner: pl.Owner, Deleted: &t})
				}
			}
			rv, listed, lastGood = listRV, true, at
			if w.OnSynced != nil {
				w.OnSynced()
			}
		}
		watchCtx := ctx
		var cancel context.CancelFunc
		var opened func()
		if w.OnWatchState != nil {
			watchCtx, cancel = context.WithTimeout(ctx, 310*time.Second)
			opened = func() { w.OnWatchState(true) }
		}
		next, err := w.Client.watchPods(watchCtx, selector, rv, func(ev PodEvent) error {
			rev := w.Inv.Apply(ev, w.now())
			if w.OnRevision != nil {
				w.OnRevision(rev)
			}
			return nil
		}, opened)
		if cancel != nil {
			cancel()
			if ctx.Err() == nil {
				w.OnWatchState(false)
			}
		}
		rv = next
		if ctx.Err() != nil {
			return
		}
		if err == nil {
			lastGood = w.now()
			continue
		}
		if IsGone(err) {
			if w.OnGap != nil {
				w.OnGap(contract.GapWatchRelist, lastGood, w.now(), fmt.Sprintf("watch resource version %s expired; relisted", rv))
			}
			listed = false
			continue
		}
		sleep(ctx, backoff)
	}
}

func sleep(ctx context.Context, d time.Duration) {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
	case <-t.C:
	}
}
