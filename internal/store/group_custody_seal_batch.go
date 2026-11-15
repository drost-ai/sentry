package store

import "context"

// SealGroupsCustody charges complete member preparation off the writer, then
// stages at most eight pages in each transaction across at most eight groups.
// A final page and its head/coverage may publish together: the admission closure
// barrier is already committed, and no reader can see a partial transaction.
func (s *Store) SealGroupsCustody(ctx context.Context, ids []string) error {
	if len(ids) < 1 || len(ids) > 8 {
		return ErrIntegrity
	}
	seen := map[string]bool{}
	var pending []string
	if err := s.custodyView(ctx, func(tx *Tx) error {
		// A read is run again on a fresh snapshot if a group slot it had
		// not read yet was retired under it (Store.View): start over.
		clear(seen)
		pending = pending[:0]
		for _, id := range ids {
			if seen[id] {
				return ErrIntegrity
			}
			seen[id] = true
			g, err := tx.EvidenceGroup(id)
			if err != nil {
				return err
			}
			if g == nil || !g.SealedCustody() {
				return ErrIntegrity
			}
			var h GroupCustodySeal
			found, err := tx.sealGet(id, "head/"+id, &h)
			if err != nil {
				return err
			}
			if found {
				if _, err := tx.GroupCustodySeal(id); err != nil {
					return err
				}
			} else {
				pending = append(pending, id)
			}
		}
		return nil
	}); err != nil {
		return err
	}
	var prepared []*preparedGroupCustodySeal
	for _, id := range pending {
		p, err := s.prepareGroupCustodySealContext(ctx, id)
		if err != nil {
			return err
		}
		prepared = append(prepared, p)
	}
	done := make([]bool, len(prepared))
	remaining := len(prepared)
	for remaining > 0 {
		if err := ctx.Err(); err != nil {
			return err
		}
		var completed []int
		if err := s.Update(func(tx *Tx) error {
			completed = nil // backend SERIALIZABLE retries recompute this attempt
			budget := custodySealStagePages
			for i, p := range prepared {
				if done[i] {
					continue
				}
				if err := ctx.Err(); err != nil {
					return err
				}
				var current GroupCustodySeal
				found, err := tx.sealGet(p.head.Group, "head/"+p.head.Group, &current)
				if err != nil {
					return err
				}
				if found {
					if _, err := tx.GroupCustodySeal(p.head.Group); err != nil {
						return err
					}
					completed = append(completed, i)
					continue
				}
				if budget == 0 {
					break
				}
				ready, written, err := tx.stageCustodySealBudget(p, budget)
				if err != nil {
					return err
				}
				budget -= written
				if ready {
					if err := tx.activateCustodySeal(p); err != nil {
						return err
					}
					completed = append(completed, i)
				}
			}
			return nil
		}); err != nil {
			return err
		}
		// Never credit a failed/ambiguous transaction from callback-local work.
		for _, i := range completed {
			if !done[i] {
				done[i] = true
				remaining--
			}
		}
	}
	return nil
}
