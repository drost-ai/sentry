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
	journalAfter := ""
	lastLog := time.Time{}
	for {
		select {
		case <-ctx.Done():
			return
		default:
		}
		lease, err := work.Acquire(s.st, "group-key-filters", owner, time.Minute)
		if err == nil {
			var evidenceErr, journalErr error
			after, evidenceErr = s.GroupKeyFilterStep(ctx, lease, after)
			// A damaged evidence certificate must not starve independent journal
			// repair. Both publication paths independently check the current lease.
			if evidenceErr == nil || errors.Is(evidenceErr, store.ErrIntegrity) {
				journalAfter, journalErr = s.JournalKeyRangeStep(ctx, lease, journalAfter)
			}
			err = errors.Join(evidenceErr, journalErr)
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

func (s *Service) JournalKeyRangeStep(ctx context.Context, lease work.Lease, after string) (string, error) {
	if !s.st.JournalRangeRoutingEnabled() {
		return "", nil
	}
	var groups []string
	if err := s.st.View(func(tx *store.Tx) error {
		var err error
		groups, err = tx.JournalRangeCandidateIDs(after, 16)
		return err
	}); err != nil {
		return after, err
	}
	if len(groups) == 0 {
		return "", nil
	}
	var deferred error
	for _, group := range groups {
		if err := ctx.Err(); err != nil {
			return after, err
		}
		prepared, err := s.st.PrepareJournalRange(ctx, group)
		if errors.Is(err, store.ErrIntegrity) {
			deferred = errors.Join(deferred, err)
			after = group
			continue
		}
		if err != nil {
			return after, errors.Join(deferred, err)
		}
		if prepared != nil {
			if err := s.st.PublishJournalRange(prepared, lease.Check); err != nil && !errors.Is(err, catalog.ErrGroupChanged) {
				return after, err
			}
		}
		after = group
	}
	return after, deferred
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
