package action

import (
	"fmt"
	"time"

	"github.com/drost-ai/sentry/internal/auth"
	"github.com/drost-ai/sentry/internal/contract"
	"github.com/drost-ai/sentry/internal/store"
)

// Gateway membership (docs/e02-edge-contract.md section 5): the executors a
// target's rollout must reach. Without membership the E01 behavior applies
// (any executor acknowledgment counts) and actions say so (rollout mode
// legacy). With it, a control is applied only when every eligible executor
// acknowledged it, reverted only when every one acknowledged its removal,
// and acknowledgments are fenced by executor instance and membership
// generation.

const (
	bucketMembership       = "gateway_membership"
	bucketInstances        = "executor_instances"
	bucketRetiredInstances = "executor_retired_instances"
)

// Membership returns target's gateway membership: generation 0 and no
// gateways when none was configured.
func Membership(tx *store.Tx, target string) (contract.GatewayMembership, error) {
	m := contract.GatewayMembership{Format: contract.FormatGatewayMembership, Target: target, Gateways: []contract.GatewayMember{}}
	_, err := tx.Get(bucketMembership, target, &m)
	return m, err
}

// SetMembership replaces target's membership. The update must name the
// current generation; the stored one is the next. Every executor must be an
// active executor principal bound to the target. Active controls get rollout
// entries for the new membership, and controls no longer acknowledged by
// every member leave applied (see refreshRollouts).
func (s *Service) SetMembership(tx *store.Tx, admin contract.Principal, m contract.GatewayMembership) (contract.GatewayMembership, MembershipChange, error) {
	var res MembershipChange
	current, err := Membership(tx, m.Target)
	if err != nil {
		return m, res, err
	}
	if m.Generation != current.Generation {
		return m, res, contract.Errorf(contract.ErrStaleRevision, "membership generation %d is not current (current is %d)", m.Generation, current.Generation)
	}
	if err := m.Validate(); err != nil {
		return m, res, contract.Errorf(contract.ErrInvalidRequest, "%s", err.Error())
	}
	if len(m.Gateways) > contract.MaxGatewayMembers {
		return m, res, contract.Errorf(contract.ErrInvalidRequest, "at most %d gateways per target", contract.MaxGatewayMembers)
	}
	for _, g := range m.Gateways {
		p, found, err := auth.Principal(tx, g.Executor)
		if err != nil {
			return m, res, err
		}
		if !found || p.Role != contract.RoleExecutor || p.Status != "active" || p.Target != m.Target {
			return m, res, contract.Errorf(contract.ErrInvalidRequest, "gateway %s: %s is not an active executor of target %s", g.Name, g.Executor, m.Target)
		}
	}
	m.Format, m.Generation, m.UpdatedAt, m.UpdatedBy = contract.FormatGatewayMembership, current.Generation+1, s.now(), admin.PrincipalID
	if m.Gateways == nil {
		m.Gateways = []contract.GatewayMember{}
	}
	if err := tx.Put(bucketMembership, m.Target, m); err != nil {
		return m, res, err
	}
	if res, err = s.refreshRollouts(tx, m); err != nil {
		return m, res, err
	}
	ch := changed{}
	if _, err := s.bumpSet(tx, m.Target, ch); err != nil {
		return m, res, err
	}
	// Verifications of the previous generation are history.
	if res.Stale, err = s.retireStale(tx, m.Target); err != nil {
		return m, res, err
	}
	tx.OnCommit(func() { s.notify(ch) })
	return m, res, nil
}

// MembershipChange lists controls a membership change completed (applied
// through every member, or removed from every member) and those whose
// stored verification it retired (Stale).
type MembershipChange struct {
	Applied, Reverted []string
	Stale             Reverify
}

// newRollout is the rollout of a control authorized under m.
func newRollout(m contract.GatewayMembership) *contract.Rollout {
	if m.Generation == 0 || len(m.Gateways) == 0 {
		return &contract.Rollout{Mode: contract.RolloutLegacy, Executors: []contract.ExecutorRollout{}}
	}
	r := &contract.Rollout{Mode: contract.RolloutMembership, Generation: m.Generation, Eligible: len(m.Gateways), Executors: []contract.ExecutorRollout{}}
	for _, g := range m.Gateways {
		r.Executors = append(r.Executors, contract.ExecutorRollout{Executor: g.Executor, Gateway: g.Name, State: contract.ExecPending})
	}
	return r
}

// count recomputes the applied and removed totals.
func count(r *contract.Rollout) {
	r.Applied, r.Removed = 0, 0
	for _, e := range r.Executors {
		switch e.State {
		case contract.ExecApplied:
			r.Applied++
		case contract.ExecRemoved:
			r.Removed++
		}
	}
}

// entry returns the rollout entry for executor, or nil.
func entry(r *contract.Rollout, executor string) *contract.ExecutorRollout {
	for i := range r.Executors {
		if r.Executors[i].Executor == executor {
			return &r.Executors[i]
		}
	}
	return nil
}

// refreshRollouts re-bases every active control on target onto membership
// m: entries of executors still eligible keep their state, new ones start
// pending (removal_pending for a control being revoked), and removed ones
// are dropped. A control that was applied or verified but is no longer
// acknowledged by every member returns to dispatched; one now acknowledged
// by every member is applied (and reverted when every member removed it).
func (s *Service) refreshRollouts(tx *store.Tx, m contract.GatewayMembership) (MembershipChange, error) {
	var res MembershipChange
	var active []*actionRecord
	if err := s.forActive(tx, m.Target, func(rec *actionRecord) error { active = append(active, rec); return nil }); err != nil {
		return res, err
	}
	removals := map[string]bool{}
	if err := tx.ForEach(bucketRemovals, m.Target+"\x00", "", func(k string, _ []byte) error {
		removals[k[len(m.Target)+1:]] = true
		return nil
	}); err != nil {
		return res, err
	}
	for id := range removals {
		rec, err := getAction(tx, id)
		if err != nil {
			return res, err
		}
		if rec != nil && rec.State == contract.StateRevoking {
			active = append(active, rec)
		}
	}
	for _, rec := range active {
		old := rec.Rollout
		next := newRollout(m)
		for i := range next.Executors {
			e := &next.Executors[i]
			if old != nil {
				if prev := entry(old, e.Executor); prev != nil {
					*e = *prev
					e.Gateway = next.Executors[i].Gateway
					continue
				}
			}
			if rec.State == contract.StateRevoking {
				e.State = contract.ExecRemovalPending
			}
		}
		count(next)
		rec.Rollout = next
		reason := fmt.Sprintf("gateway membership generation %d", m.Generation)
		switch {
		case next.Mode == contract.RolloutMembership && rec.State == contract.StateRevoking && next.Removed == next.Eligible:
			if err := s.transition(tx, rec, contract.StateReverted, "platform", reason+": every eligible executor removed the policy"); err != nil {
				return res, err
			}
			res.Reverted = append(res.Reverted, rec.ActionID)
		case next.Mode == contract.RolloutMembership && isApplied(rec.State) && next.Applied < next.Eligible:
			// The previous verification covered the former membership: it
			// stays as history and verifies nothing about the new scope.
			if rec.Verification != nil {
				prior := *rec.Verification
				prior.Note = prefixNote(reason+" replaced the verified scope", prior.Note)
				rec.SupersededVerification, rec.Verification = &prior, nil
			}
			if err := s.transition(tx, rec, contract.StateDispatched, "platform", reason+": awaiting acknowledgment from every eligible executor"); err != nil {
				return res, err
			}
		case next.Mode == contract.RolloutMembership && (rec.State == contract.StateDispatched || rec.State == contract.StateOutcomeUnknown) && next.Applied == next.Eligible:
			if err := s.transition(tx, rec, contract.StateApplied, "platform", reason+": every eligible executor installed the policy"); err != nil {
				return res, err
			}
			res.Applied = append(res.Applied, rec.ActionID)
		default:
			if err := putAction(tx, rec); err != nil {
				return res, err
			}
		}
	}
	return res, nil
}

func isApplied(state string) bool {
	return state == contract.StateApplied || state == contract.StateVerified || state == contract.StateVerificationFailed
}

// executorInstance is the last instance an executor acknowledged from, and
// the lineages it replaced.
type executorInstance struct {
	Lineage string `json:"lineage"`
	Counter uint64 `json:"counter"`
	// Retired is the legacy, potentially truncated list. Version1 moves
	// known lineages into separate exact fence rows and clears this slice.
	Retired           []string `json:"retired,omitempty"`
	HistoryVersion    int      `json:"history_version,omitempty"`
	HistoryIncomplete bool     `json:"history_incomplete,omitempty"`
	RetiredCount      uint64   `json:"retired_count,omitempty"`
}

// fenceInstance refuses an acknowledgment from an instance older than the
// executor's current one: a lower start counter of the same lineage, or a
// lineage a newer one replaced. A new lineage (a replacement process with a
// fresh state directory) supersedes the previous one.
func fenceInstance(tx *store.Tx, executor string, inst contract.ExecutorInstance) error {
	validLineage := func(s string) bool {
		if len(s) != 26 {
			return false
		}
		for _, c := range s {
			if !(c >= 'a' && c <= 'z' || c >= '2' && c <= '7') {
				return false
			}
		}
		return true
	}
	if !validLineage(inst.Lineage) || inst.Counter == 0 {
		return fmt.Errorf("%w: invalid executor instance", store.ErrIntegrity)
	}
	var cur executorInstance
	found, err := tx.Get(bucketInstances, executor, &cur)
	if err != nil {
		return err
	}
	if !found {
		return tx.Put(bucketInstances, executor, executorInstance{Lineage: inst.Lineage, Counter: inst.Counter, HistoryVersion: 1})
	}
	if !validLineage(cur.Lineage) || cur.Counter == 0 || cur.HistoryVersion < 0 || cur.HistoryVersion > 1 {
		return fmt.Errorf("%w: invalid executor instance history", store.ErrIntegrity)
	}
	if cur.HistoryVersion == 0 {
		// Exactly eight retained IDs is ambiguous: the old writer kept at
		// most eight, so more may already have been forgotten. Refuse a
		// new lineage in that case; a current process can still restart.
		if len(cur.Retired) > 8 || cur.HistoryIncomplete || cur.RetiredCount != 0 {
			return fmt.Errorf("%w: invalid legacy executor history", store.ErrIntegrity)
		}
		seen := map[string]bool{cur.Lineage: true}
		for _, lineage := range cur.Retired {
			if !validLineage(lineage) || seen[lineage] {
				return fmt.Errorf("%w: inconsistent legacy executor history", store.ErrIntegrity)
			}
			seen[lineage] = true
			if err := tx.Put(bucketRetiredInstances, executor+"\x00"+lineage, true); err != nil {
				return err
			}
		}
		cur.HistoryVersion, cur.HistoryIncomplete, cur.RetiredCount = 1, len(cur.Retired) == 8, uint64(len(cur.Retired))
		cur.Retired = nil
	} else if len(cur.Retired) != 0 {
		return fmt.Errorf("%w: mixed executor history representations", store.ErrIntegrity)
	}
	var currentRetired bool
	if retired, err := tx.Get(bucketRetiredInstances, executor+"\x00"+cur.Lineage, &currentRetired); err != nil {
		return err
	} else if retired {
		return fmt.Errorf("%w: current executor lineage is retired", store.ErrIntegrity)
	}
	if inst.Lineage == cur.Lineage {
		if inst.Counter < cur.Counter {
			return contract.Errorf(contract.ErrStaleRevision, "executor instance %s is older than the current %s/%d", inst, cur.Lineage, cur.Counter)
		}
		cur.Counter = inst.Counter
	} else {
		var retired bool
		if found, err := tx.Get(bucketRetiredInstances, executor+"\x00"+inst.Lineage, &retired); err != nil {
			return err
		} else if found {
			if !retired {
				return fmt.Errorf("%w: invalid retired executor fence", store.ErrIntegrity)
			}
			return contract.Errorf(contract.ErrStaleRevision, "executor instance lineage %s was replaced", inst.Lineage)
		}
		if cur.HistoryIncomplete {
			return contract.Errorf(contract.ErrStaleRevision, "executor history was truncated by an earlier build; a new lineage requires a newly enrolled executor principal; the current lineage may continue").WithDetail("reason", "executor_history_incomplete")
		}
		if cur.RetiredCount == ^uint64(0) {
			return fmt.Errorf("%w: executor retirement count overflow", store.ErrIntegrity)
		}
		if err := tx.Put(bucketRetiredInstances, executor+"\x00"+cur.Lineage, true); err != nil {
			return err
		}
		cur.RetiredCount++
		cur.Lineage, cur.Counter = inst.Lineage, inst.Counter
	}
	return tx.Put(bucketInstances, executor, cur)
}

// prefixNote puts why a verification was superseded before its own note.
func prefixNote(why, note string) string {
	if note != "" {
		why += "; " + note
	}
	return truncate(why, 256)
}

// markUnknown records unknown for every eligible executor still pending.
func markUnknown(r *contract.Rollout) {
	if r == nil {
		return
	}
	for i := range r.Executors {
		if r.Executors[i].State == contract.ExecPending {
			r.Executors[i].State = contract.ExecUnknown
		}
	}
}

// ackAt is the time an executor acknowledgment was accepted.
func ackAt(now time.Time) *time.Time { return &now }

func isMember(m contract.GatewayMembership, executor string) bool {
	for _, g := range m.Gateways {
		if g.Executor == executor {
			return true
		}
	}
	return false
}
