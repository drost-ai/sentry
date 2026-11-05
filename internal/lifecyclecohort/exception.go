package lifecyclecohort

import (
	"context"

	"github.com/drost-ai/sentry/internal/catalog"
)

// RetireException removes a previously extracted member once its current
// guards allow it. The expected immutable reference prevents a stale task from
// removing another representation. A lost response replays the exact result.
func (r *Repository) RetireException(ctx context.Context, ref Reference, decide DecideRetirement) (Result, error) {
	if decide == nil || ref.Slot != 0 || ref.Identity.Validate() != nil || ref.Identity.Installation != r.installation {
		return Result{}, ErrReference
	}
	var result Result
	err := r.db.Update(ctx, func(tx catalog.Tx) error {
		result = Result{}
		if err := r.check(tx, true); err != nil {
			return err
		}
		var done retirementRecord
		if found, err := getJSON(tx, retirementBucket, ref.CohortID, &done); err != nil {
			return err
		} else if found {
			if err := done.validate(ref.CohortID, r.installation); err != nil {
				return err
			}
			if len(done.Retired) != 1 || len(done.Retained) != 0 || done.Source.identity(done.Retired[0]) != ref.Identity {
				return ErrReference
			}
			if raw, err := tx.Get(locationBucket, []byte(ref.Identity.EvidenceID())); err != nil {
				return err
			} else if raw != nil {
				return ErrInvalid
			}
			result = done.result()
			return nil
		}
		m, loc, err := r.read(tx, ref.Identity)
		if err != nil {
			return err
		}
		if loc.Kind != "exception" || loc.CohortID != ref.CohortID {
			return ErrReference
		}
		source := Source{Installation: ref.Identity.Installation, Target: ref.Identity.Target, Producer: ref.Identity.Producer, Epoch: ref.Identity.Epoch}
		decisions, err := decide(tx, source, []Member{m})
		if err != nil {
			return err
		}
		if len(decisions) != 1 {
			return ErrInvalid
		}
		result = Result{CohortID: ref.CohortID, Retained: 1}
		if !decisions[0] {
			return nil
		}
		done = retirementRecord{CohortID: ref.CohortID, Source: source, Retired: []uint64{m.Sequence}}
		var changes mutations
		removeMember(&changes, ref.Identity.EvidenceID(), m)
		changes.remove(exceptionBucket, ref.Identity.EvidenceID())
		if err := changes.putJSON(retirementBucket, ref.CohortID, done); err != nil {
			return err
		}
		result = done.result()
		return changes.apply(tx)
	})
	if err != nil {
		return Result{}, err
	}
	return result, nil
}
