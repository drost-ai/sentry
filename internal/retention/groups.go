package retention

import (
	"context"
	"github.com/drost-ai/sentry/internal/contract"
	"github.com/drost-ai/sentry/internal/store"
	"github.com/drost-ai/sentry/internal/work"
	"time"
)

// RunGroups owns the group lifecycle. Due rows are per group; completed
// summaries wait for their actual horizon instead of consuming the writer on
// every tick. Discovery is a hint; every consequence rechecks current state.
func (s *Service) RunGroups(ctx context.Context) {
	if s.st.GroupRetention() == nil {
		return
	}
	owner := "group-retention/" + contract.NewID("wk")
	lastLog := time.Time{}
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
			_, err = s.GroupStep(ctx, lease, "")
		}
		if err != nil && ctx.Err() == nil && time.Since(lastLog) >= time.Minute {
			s.log.Warn("group retention deferred", "error", err.Error())
			lastLog = time.Now()
		}
		timer.Reset(100 * time.Millisecond)
	}
}
func (s *Service) GroupStep(ctx context.Context, lease work.Lease, _ string) (string, error) {
	if s.st.GroupRetention() == nil {
		return "", nil
	}
	var candidates []store.EvidenceGroup
	var journal []string
	err := s.st.Update(func(tx *store.Tx) error {
		if err := lease.Check(tx); err != nil {
			return err
		}
		if err := s.resourceHistoryStep(tx, 32); err != nil {
			return err
		}
		if err := tx.MaintainJournal(64); err != nil {
			return err
		}
		var err error
		journal, err = tx.JournalGroupsForCollection(8)
		if err != nil {
			return err
		}
		candidates, err = tx.DueEvidenceGroups(s.st.Now(), 32)
		return err
	})
	if err != nil {
		return "", err
	}
	for _, id := range journal {
		if err := s.st.CollectJournalGroup(ctx, id, lease.Check); err != nil {
			return "", err
		}
	}
	for _, candidate := range candidates {
		if ctx.Err() != nil {
			return "", ctx.Err()
		}
		if err := s.groupCandidate(ctx, lease, candidate.ID); err != nil {
			// A failed/blocked effect remains pending. Move only the scheduling hint,
			// under the current worker fence, so other due groups are not starved.
			deferErr := s.st.Update(func(tx *store.Tx) error {
				if err := lease.Check(tx); err != nil {
					return err
				}
				return tx.ScheduleEvidenceGroup(candidate.ID, s.st.Now().Add(time.Second))
			})
			if deferErr != nil {
				return "", deferErr
			}
			return "", err
		}
	}
	return "", nil
}
func (s *Service) groupCandidate(ctx context.Context, lease work.Lease, id string) error {
	var current *store.EvidenceGroup
	err := s.update(func(tx *store.Tx) error {
		current = nil
		if err := lease.Check(tx); err != nil {
			return err
		}
		if err := tx.SealEvidenceGroup(id); err != nil {
			return err
		}
		var err error
		current, err = tx.EvidenceGroup(id)
		if err != nil || current == nil {
			return err
		}
		pol, err := policyOf(tx, current.Target)
		if err != nil {
			return err
		}
		if pol != nil && pol.Enabled {
			if _, err := tx.RetireEvidenceGroupForPolicy(id, pol.RawSeconds, pol.DerivedSeconds, lease.Check); err != nil {
				return err
			}
		}
		current, err = tx.EvidenceGroup(id)
		return err
	})
	if err != nil || current == nil {
		return err
	}
	if current.RawRetiredAt != nil && !current.RawCollected {
		if err := s.st.CollectEvidenceGroup(ctx, id, true, lease.Check); err != nil {
			return err
		}
	}
	if current.DerivedRetiredAt != nil && !current.DerivedCollected {
		if err := s.st.CollectEvidenceGroup(ctx, id, false, lease.Check); err != nil {
			return err
		}
	}
	return s.st.Update(func(tx *store.Tx) error {
		done, err := tx.RetireGroupHistory(id, lease.Check)
		if err != nil || done {
			return err
		}
		g, err := tx.EvidenceGroup(id)
		if err != nil || g == nil {
			return err
		}
		pol, err := policyOf(tx, g.Target)
		if err != nil {
			return err
		}
		return tx.NextGroupAttempt(id, pol, s.st.Now())
	})
}
