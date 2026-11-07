package retention

import (
	"context"
	"errors"
	"time"

	"github.com/drost-ai/sentry/internal/catalog"
	"github.com/drost-ai/sentry/internal/contract"
	"github.com/drost-ai/sentry/internal/store"
	"github.com/drost-ai/sentry/internal/work"
)

// Certificates are durable accelerators. Startup and rotating discovery repair
// lost wakeups and restored/older uncertified groups. Every publication checks
// the current lease and exact snapshot input; readers fall back until it wins.
func (s *Service) RunGroupKeyFilters(ctx context.Context) {
	owner := "group-key-filters/" + contract.NewID("wk")
	after := ""
	lastLog := time.Time{}
	for {
		select {
		case <-ctx.Done():
			return
		default:
		}
		lease, err := work.Acquire(s.st, "group-key-filters", owner, time.Minute)
		if err == nil {
			after, err = s.GroupKeyFilterStep(ctx, lease, after)
		}
		if err != nil && ctx.Err() == nil && time.Since(lastLog) >= time.Minute {
			s.log.Warn("group key certification deferred", "error", err.Error())
			lastLog = time.Now()
		}
		timer := time.NewTimer(time.Second)
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-timer.C:
		}
	}
}

func (s *Service) GroupKeyFilterStep(ctx context.Context, lease work.Lease, after string) (string, error) {
	if !s.st.GroupKeyRoutingEnabled() {
		return "", nil
	}
	var groups []store.EvidenceGroup
	if err := s.st.View(func(tx *store.Tx) error {
		var err error
		groups, err = tx.EvidenceGroups(after, 16)
		return err
	}); err != nil {
		return after, err
	}
	if len(groups) == 0 {
		return "", nil
	}
	for _, group := range groups {
		if err := ctx.Err(); err != nil {
			return after, err
		}
		prepared, err := s.st.PrepareGroupKeyFilter(ctx, group.ID)
		if err != nil {
			return after, err
		}
		if prepared != nil {
			if err := s.st.PublishGroupKeyFilter(prepared, lease.Check); err != nil && !errors.Is(err, catalog.ErrGroupChanged) {
				return after, err
			}
		}
		after = group.ID
	}
	return after, nil
}
