package archive

import (
	"context"
	"encoding/json"
	"strings"
	"time"

	"github.com/drost-ai/sentry/internal/store"
	"github.com/drost-ai/sentry/internal/work"
)

const nativeEvictionPrefix = "group/"

type nativeEviction struct {
	Group       string    `json:"group"`
	CommittedAt time.Time `json:"last_commit_at"`
}

func (a *Archiver) enqueueNativeEviction(tx *store.Tx, group string, at time.Time) error {
	if a.cfg.EvictLocalAfter <= 0 {
		return nil
	}
	return work.Enqueue(tx, QueueEvict, work.LaneBulk, nativeEvictionPrefix+group, at.Add(a.cfg.EvictLocalAfter), nativeEviction{Group: group, CommittedAt: at})
}

func (a *Archiver) evictNativeGroup(ctx context.Context, lease work.Lease, item work.Item) error {
	var p nativeEviction
	if json.Unmarshal(item.Payload, &p) != nil || p.Group == "" || p.CommittedAt.IsZero() || item.Key != nativeEvictionPrefix+p.Group {
		return store.ErrIntegrity
	}
	authorize := func(tx *store.Tx) error {
		if err := lease.Check(tx); err != nil {
			return err
		}
		current, err := work.Get(tx, QueueEvict, item.Key)
		if err != nil {
			return err
		}
		if current == nil {
			return work.ErrItemChanged
		}
		return work.CheckItem(current, item)
	}
	deferred := false
	if err := a.st.Update(func(tx *store.Tx) error {
		if err := authorize(tx); err != nil {
			return err
		}
		if a.cfg.EvictLocalAfter <= 0 {
			return work.Complete(tx, item)
		}
		if due := p.CommittedAt.Add(a.cfg.EvictLocalAfter); a.st.Now().Before(due) {
			deferred = true
			return work.Defer(tx, item, due, p)
		}
		reason, err := tx.EvictNativeGroupRaw(p.Group, authorize)
		if err != nil {
			return err
		}
		if reason != "" {
			deferred = true
			return work.Defer(tx, item, a.st.Now().Add(time.Second), p)
		}
		return nil
	}); err != nil {
		return err
	}
	if deferred || a.cfg.EvictLocalAfter <= 0 {
		return nil
	}
	if err := a.st.CollectEvidenceGroup(ctx, p.Group, true, authorize); err != nil {
		return err
	}
	return a.st.Update(func(tx *store.Tx) error {
		if err := authorize(tx); err != nil {
			return err
		}
		g, err := tx.EvidenceGroup(p.Group)
		if err != nil {
			return err
		}
		if g == nil || !g.RawCollected || (g.RawEvictedAt == nil && g.RawRetiredAt == nil) {
			return store.ErrIntegrity
		}
		return work.Complete(tx, item)
	})
}

func isNativeEviction(item work.Item) bool { return strings.HasPrefix(item.Key, nativeEvictionPrefix) }
