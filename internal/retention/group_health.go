package retention

import (
	"fmt"
	"time"

	"github.com/drost-ai/sentry/internal/contract"
	"github.com/drost-ai/sentry/internal/store"
)

// GroupHealth reports bounded scheduling and storage pressure. Counts describe
// at most 64 earliest scheduled groups, not a census of retained history.
// Current policy and consumer state are sampled in the same read transaction.
func (s *Service) GroupHealth() *contract.ComponentHealth {
	cfg := s.st.GroupRetention()
	if cfg == nil {
		return nil
	}
	now := s.st.Now()
	h := &contract.ComponentHealth{Component: "group_retention", Status: "ok", LastSeen: &now}
	allocated, retired, capacity, sampled, overdue, custody, consumer, paused, physical := 0, 0, 0, 0, 0, 0, 0, 0, 0
	oldest := time.Duration(0)
	physicalOverdue := false
	err := s.st.View(func(tx *store.Tx) error {
		// A read is run again on a fresh snapshot if a group slot it had
		// not read yet was retired under it (Store.View): start over.
		sampled, overdue, custody, consumer, paused, physical, oldest, physicalOverdue = 0, 0, 0, 0, 0, 0, 0, false
		var err error
		allocated, retired, capacity, err = tx.GroupStorageUsage()
		if err != nil {
			return err
		}
		groups, err := tx.DueEvidenceGroups(now.Add(time.Minute), 64)
		if err != nil {
			return err
		}
		floor := tx.GroupConsumerCheckpoint()
		policies := map[string]*contract.RetentionPolicy{}
		for _, g := range groups {
			sampled++
			if g.RawRetiredAt != nil && !g.RawCollected || g.DerivedRetiredAt != nil && !g.DerivedCollected {
				physical++
			}
			grace := time.Duration(cfg.BucketSeconds+1) * time.Second
			if g.RawRetiredAt != nil && !g.RawCollected && now.Sub(*g.RawRetiredAt) > grace || g.DerivedRetiredAt != nil && !g.DerivedCollected && now.Sub(*g.DerivedRetiredAt) > grace {
				physicalOverdue = true
			}
			if g.SealedAt == nil || g.RawRetiredAt != nil && g.DerivedRetiredAt != nil {
				continue
			}
			pol, known := policies[g.Target]
			if !known {
				pol, err = policyOf(tx, g.Target)
				if err != nil {
					return err
				}
				policies[g.Target] = pol
			}
			if pol == nil || !pol.Enabled {
				paused++
				continue
			}
			period := max(cfg.RawSeconds, pol.RawSeconds)
			if g.RawRetiredAt != nil {
				period = max(cfg.DerivedSeconds, pol.DerivedSeconds)
			}
			age := now.Sub(g.SealedAt.Add(time.Duration(period) * time.Second))
			// Normal sealing/worker scheduling gets one bucket of tolerance;
			// any longer lag is reported, even when custody correctly blocks it.
			if age <= time.Duration(cfg.BucketSeconds+1)*time.Second {
				continue
			}
			overdue++
			oldest = max(oldest, age)
			pending := g.PendingCustody
			if g.SealedCustody() {
				var err error
				pending, err = tx.NativeGroupPending(&g)
				if err != nil {
					return err
				}
			}
			if g.RawRetiredAt == nil && pending > 0 {
				custody++
			}
			if floor < g.JournalThrough {
				consumer++
			}
		}
		return nil
	})
	if err != nil {
		h.Status = "degraded"
		h.Detail = "group pressure could not be read"
		return h
	}
	if overdue > 0 || capacity-allocated <= 8 || physicalOverdue {
		h.Status = "degraded"
	}
	h.Detail = fmt.Sprintf("sealed-publication clock; native slots %d/%d (%d retired); sampled %d earliest groups: %d overdue (oldest %s), custody %d, consumer %d, policy paused %d, physical pending %d", allocated, capacity, retired, sampled, overdue, oldest.Round(time.Second), custody, consumer, paused, physical)
	if len(h.Detail) > 256 {
		h.Detail = h.Detail[:256]
	}
	return h
}
