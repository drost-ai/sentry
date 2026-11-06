package retention

import (
	"context"
	"errors"
	"github.com/drost-ai/sentry/internal/contract"
	"github.com/drost-ai/sentry/internal/store"
	"github.com/drost-ai/sentry/internal/work"
	"time"
)

// RunGroups owns the new-admission group lifecycle. It has no authority over
// legacy per-record periods. A cursor is only a scheduling hint; every state
// and worker check is repeated in the publishing transaction.
func (s *Service) RunGroups(ctx context.Context) {
	if s.st.GroupRetention() == nil {
		return
	}
	owner := "group-retention/" + contract.NewID("wk")
	after := ""
	timer := time.NewTimer(0)
	defer timer.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
		}
		lease, err := work.Acquire(s.st, "group-retention", owner, time.Minute)
		if err == nil {
			after, err = s.GroupStep(ctx, lease, after)
		}
		if err != nil && !errors.Is(err, store.ErrBusy) && ctx.Err() == nil {
			s.log.Warn("group retention deferred", "error", err.Error())
		}
		timer.Reset(100 * time.Millisecond)
	}
}
func (s *Service) GroupStep(ctx context.Context, lease work.Lease, after string) (string, error) {
	if s.st.GroupRetention() == nil {
		return "", nil
	}
	var candidates []store.EvidenceGroup
	err := s.st.Update(func(tx *store.Tx) error {
		if err := lease.Check(tx); err != nil {
			return err
		}
		if _, err := tx.SealEvidenceGroups(32); err != nil {
			return err
		}
		var err error
		candidates, err = tx.EvidenceGroups(after, 32)
		return err
	})
	if err != nil {
		return after, err
	}
	if len(candidates) == 0 {
		return "", nil
	}
	for _, candidate := range candidates {
		if ctx.Err() != nil {
			return after, ctx.Err()
		}
		var current *store.EvidenceGroup
		err = s.update(func(tx *store.Tx) error {
			if err := lease.Check(tx); err != nil {
				return err
			}
			var err error
			current, err = tx.EvidenceGroup(candidate.ID)
			if err != nil || current == nil {
				return err
			}
			pol, err := policyOf(tx, current.Target)
			if err != nil {
				return err
			}
			if pol != nil && pol.Enabled {
				if _, err := tx.RetireEvidenceGroupForPolicy(candidate.ID, pol.RawSeconds, pol.DerivedSeconds, lease.Check); err != nil {
					return err
				}
			}
			current, err = tx.EvidenceGroup(candidate.ID)
			return err
		})
		if err != nil {
			return after, err
		}
		if current == nil {
			continue
		}
		if current.RawRetiredAt != nil && !current.RawCollected {
			if err := s.st.CollectEvidenceGroup(ctx, current.ID, true, lease.Check); err != nil {
				return after, err
			}
		}
		if current.DerivedRetiredAt != nil && !current.DerivedCollected {
			if err := s.st.CollectEvidenceGroup(ctx, current.ID, false, lease.Check); err != nil {
				return after, err
			}
		}
		err = s.st.Update(func(tx *store.Tx) error { _, err := tx.RetireGroupHistory(candidate.ID, lease.Check); return err })
		if err != nil {
			return after, err
		}
		after = candidate.ID
	}
	return after, nil
}
