package action

import (
	"fmt"
	"time"

	"github.com/drost-ai/sentry/internal/contract"
	"github.com/drost-ai/sentry/internal/store"
)

const bucketExecutors = "executor_status"

// AckTimeout is how long a dispatched control may go unacknowledged before
// its outcome is recorded as unknown. Tests shorten it.
var AckTimeout = 30 * time.Second

// ExecutorStatus is what the platform last observed from an executor.
type ExecutorStatus struct {
	Principal    string    `json:"principal"`
	Target       string    `json:"target"`
	LastPoll     time.Time `json:"last_poll"`
	LastAck      time.Time `json:"last_ack"`
	AckedSet     uint64    `json:"acked_set_revision"`
	GatewayClock time.Time `json:"gateway_clock"`
	SkewMillis   int64     `json:"skew_millis"`
}

// NotePoll records that an executor is polling (before any long-poll wait),
// so health reflects a connected executor even while nothing changes. It
// reports whether this is the executor's first contact with a restored
// catalog's recovery history: a restore clears every executor's status, and
// a set is handed out only after this record exists.
func (s *Service) NotePoll(exec contract.Principal) (first bool) {
	s.store.Update(func(tx *store.Tx) error {
		var st ExecutorStatus
		found, _ := tx.Get(bucketExecutors, exec.PrincipalID, &st)
		first = !found && s.store.Incarnation() != ""
		st.Principal, st.Target, st.LastPoll = exec.PrincipalID, exec.Target, s.now()
		return tx.Put(bucketExecutors, exec.PrincipalID, st)
	})
	return first
}

// Rebase advances target's set revision by one, with the same controls, if
// it is still after. An executor first polling a restored catalog while
// holding a set at its current revision got that set from another
// recovery history (one backup restored twice reuses revision numbers),
// and an executor that does not name incarnations (before E03) installs a
// set only when its revision changes.
func (s *Service) Rebase(target string, after uint64) error {
	ch := changed{}
	err := s.store.Update(func(tx *store.Tx) error {
		var st setState
		if _, err := tx.Get(bucketSets, target, &st); err != nil || st.Revision != after {
			return err
		}
		_, err := s.bumpSet(tx, target, ch)
		return err
	})
	if err == nil {
		s.notify(ch)
	}
	return err
}

// Dispatch builds the executor's desired set and records which controls
// were handed to it (authorized -> dispatched).
func (s *Service) Dispatch(exec contract.Principal) (contract.PolicySet, error) {
	set, err := s.PolicySet(exec.Target)
	if err != nil {
		return set, err
	}
	err = s.store.Update(func(tx *store.Tx) error {
		var st ExecutorStatus
		tx.Get(bucketExecutors, exec.PrincipalID, &st)
		st.Principal, st.Target, st.LastPoll = exec.PrincipalID, exec.Target, s.now()
		if err := tx.Put(bucketExecutors, exec.PrincipalID, st); err != nil {
			return err
		}
		for _, p := range set.Policies {
			rec, err := getAction(tx, p.ActionID)
			if err != nil || rec == nil {
				return err
			}
			if rec.State == contract.StateAuthorized {
				if err := s.transition(tx, rec, contract.StateDispatched, exec.PrincipalID, fmt.Sprintf("in desired set revision %d", set.SetRevision)); err != nil {
					return err
				}
			}
		}
		return nil
	})
	return set, err
}

// boundToHistory refuses an acknowledgment that is not bound to the
// platform's recovery history inc (the restore ID of its latest restore,
// "" for a platform never restored).
func boundToHistory(ack contract.ExecutorAck, inc string) error {
	switch {
	case inc == "" && ack.Incarnation == "":
		return nil
	case inc == "":
		return contract.Errorf(contract.ErrStaleRevision, "acknowledgment is for a set of a restored recovery history (%s); this platform was never restored", ack.Incarnation).WithDetail("reason", "other_recovery_history")
	case ack.Format != contract.FormatExecutorAckV2 || ack.Incarnation == "":
		return contract.Errorf(contract.ErrStaleRevision, "the platform was restored (recovery history %s): acknowledgments must be executor-ack v2 naming restore_incarnation %q; an executor that cannot (before E03) must be upgraded", inc, inc).WithDetail("reason", "restore_incarnation_required")
	case ack.Incarnation != inc:
		return contract.Errorf(contract.ErrStaleRevision, "acknowledgment is for a set of another recovery history (%s); the platform continues %s", ack.Incarnation, inc).WithDetail("reason", "other_recovery_history")
	}
	return nil
}

// AckOutcome lists actions whose state changed because of an ack.
type AckOutcome struct {
	Applied  []string
	Reverted []string
	Failed   []string
	// Stale lists controls whose stored verification this acknowledgment
	// made stale (a new executor instance or effective policy): it was
	// retired and must run again.
	Stale Reverify
}

// Ack records what an executor installed. Applied is the executor's claim
// that the policy revision is in its table; it is not verification.
//
// Receipts are fenced by set revision. An executor's acknowledged revision
// never moves backward: an acknowledgment older than the last one accepted
// is refused with stale_revision and changes nothing. A per-policy result
// counts only if the acknowledged revision's recorded snapshot contains that
// exact action and policy revision. A control being revoked becomes reverted
// only when the executor acknowledges its removal revision (the first set
// revision without it) or a later one.
func (s *Service) Ack(exec contract.Principal, ack contract.ExecutorAck) (AckOutcome, error) {
	var out AckOutcome
	if ack.Target != exec.Target {
		return out, contract.Errorf(contract.ErrTargetOutOfScope, "executor is bound to another target")
	}
	err := s.store.Update(func(tx *store.Tx) error {
		// A serialization retry must publish only the committed attempt.
		out = AckOutcome{}
		now := s.now()
		var current setState
		if _, err := tx.Get(bucketSets, exec.Target, &current); err != nil {
			return err
		}
		// A set of another recovery history (one backup restored twice)
		// may carry the same revision number with other content, so every
		// acknowledgment to a restored platform must name the history of
		// the set it acknowledges: executor-ack v2 with the set's
		// restore_incarnation. An acknowledgment that cannot (executor-ack
		// v1, or v2 without it: an executor before E03, or a receipt
		// delayed from before the restore) is refused whether or not the
		// executor has polled since, and so is one naming another history.
		if err := boundToHistory(ack, s.store.Incarnation()); err != nil {
			return err
		}
		if ack.SetRevision > current.Revision {
			return contract.Errorf(contract.ErrConflict, "acknowledged set revision %d does not exist", ack.SetRevision)
		}
		m, err := Membership(tx, exec.Target)
		if err != nil {
			return err
		}
		member := m.Generation > 0 && len(m.Gateways) > 0
		switch {
		case member && ack.Format != contract.FormatExecutorAckV2:
			return contract.Errorf(contract.ErrConflict, "target %s has gateway membership; acknowledgments must be executor-ack v2", exec.Target)
		case member && !isMember(m, exec.PrincipalID):
			return contract.Errorf(contract.ErrConflict, "executor %s is not an eligible gateway of target %s (membership generation %d)", exec.PrincipalID, exec.Target, m.Generation)
		case ack.Format == contract.FormatExecutorAckV2 && member && ack.MembershipGeneration != m.Generation:
			return contract.Errorf(contract.ErrStaleRevision, "acknowledgment names membership generation %d; the current generation is %d", ack.MembershipGeneration, m.Generation)
		case ack.Format == contract.FormatExecutorAckV2 && !member && ack.MembershipGeneration != 0:
			return contract.Errorf(contract.ErrStaleRevision, "acknowledgment names membership generation %d; target %s has no gateway membership", ack.MembershipGeneration, exec.Target)
		}
		if ack.Instance != nil {
			if err := fenceInstance(tx, exec.PrincipalID, *ack.Instance); err != nil {
				return err
			}
		}
		var st ExecutorStatus
		if _, err := tx.Get(bucketExecutors, exec.PrincipalID, &st); err != nil {
			return err
		}
		if !st.LastAck.IsZero() && ack.SetRevision < st.AckedSet {
			return contract.Errorf(contract.ErrStaleRevision, "acknowledged set revision %d is older than the last acknowledged revision %d", ack.SetRevision, st.AckedSet)
		}
		var snap setSnapshot
		hasSnap, err := tx.Get(bucketSetHistory, fmt.Sprintf("%s\x00%016x", exec.Target, ack.SetRevision), &snap)
		if err != nil {
			return err
		}
		inSnap := map[string]int{}
		for _, p := range snap.Policies {
			inSnap[p.ActionID] = p.Revision
		}
		for _, r := range ack.Results {
			rev, listed := inSnap[r.ActionID]
			if !hasSnap || !listed || rev != r.Revision {
				continue // not part of the acknowledged revision; proves nothing
			}
			rec, err := getAction(tx, r.ActionID)
			if err != nil {
				return err
			}
			if rec == nil || rec.Target != exec.Target || rec.PolicyID != r.PolicyID || rec.PolicyRevision != r.Revision {
				continue // a result for something this executor should not have; ignore
			}
			var e *contract.ExecutorRollout
			if member && rec.Rollout != nil && rec.Rollout.Mode == contract.RolloutMembership {
				e = entry(rec.Rollout, exec.PrincipalID)
			}
			switch r.Result {
			case "applied":
				if rec.State == contract.StateAuthorized {
					if err := s.transition(tx, rec, contract.StateDispatched, exec.PrincipalID, "acknowledged before dispatch was recorded"); err != nil {
						return err
					}
				}
				if e != nil && (rec.State == contract.StateDispatched || rec.State == contract.StateOutcomeUnknown || isApplied(rec.State)) {
					e.State, e.SetRevision, e.Instance, e.AckedAt, e.Error = contract.ExecApplied, ack.SetRevision, ack.Instance.String(), ackAt(now), ""
					count(rec.Rollout)
					if rec.Rollout.Applied < rec.Rollout.Eligible || isApplied(rec.State) {
						// Applied only when every eligible executor installed it.
						if err := putAction(tx, rec); err != nil {
							return err
						}
						continue
					}
				}
				if rec.State == contract.StateDispatched || rec.State == contract.StateOutcomeUnknown {
					rec.Applied = &contract.AppliedState{Executor: exec.PrincipalID, SetRevision: ack.SetRevision, AppliedAt: ack.AppliedAt, AckedAt: now, GatewayClock: ack.GatewayClock}
					if err := s.transition(tx, rec, contract.StateApplied, exec.PrincipalID, fmt.Sprintf("executor installed policy %s revision %d", r.PolicyID, r.Revision)); err != nil {
						return err
					}
					out.Applied = append(out.Applied, rec.ActionID)
				}
			case "rejected":
				if e != nil {
					e.State, e.SetRevision, e.Instance, e.AckedAt, e.Error = contract.ExecRejected, ack.SetRevision, ack.Instance.String(), ackAt(now), truncate(r.Error, 256)
					count(rec.Rollout)
				}
				if contract.CanTransition(rec.State, contract.StateFailed) {
					if err := s.transition(tx, rec, contract.StateFailed, exec.PrincipalID, "executor rejected policy: "+r.Error); err != nil {
						return err
					}
					out.Failed = append(out.Failed, rec.ActionID)
				}
			}
		}
		if hasSnap {
			var removed []*actionRecord
			if err := tx.ForEach(bucketRemovals, exec.Target+"\x00", "", func(k string, _ []byte) error {
				rec, err := getAction(tx, k[len(exec.Target)+1:])
				if err != nil || rec == nil {
					return err
				}
				if _, listed := inSnap[rec.ActionID]; rec.State == contract.StateRevoking && rec.RemovalSet != 0 && ack.SetRevision >= rec.RemovalSet && !listed {
					removed = append(removed, rec)
				}
				return nil
			}); err != nil {
				return err
			}
			for _, rec := range removed {
				if member && rec.Rollout != nil && rec.Rollout.Mode == contract.RolloutMembership {
					if e := entry(rec.Rollout, exec.PrincipalID); e != nil {
						e.State, e.SetRevision, e.Instance, e.AckedAt = contract.ExecRemoved, ack.SetRevision, ack.Instance.String(), ackAt(now)
					}
					count(rec.Rollout)
					if rec.Rollout.Removed < rec.Rollout.Eligible {
						// Reverted only when every eligible executor removed it.
						if err := putAction(tx, rec); err != nil {
							return err
						}
						continue
					}
				}
				if err := s.transition(tx, rec, contract.StateReverted, exec.PrincipalID, fmt.Sprintf("executor installed set revision %d, which excludes this policy from revision %d on", ack.SetRevision, rec.RemovalSet)); err != nil {
					return err
				}
				out.Reverted = append(out.Reverted, rec.ActionID)
			}
		}
		st.Principal, st.Target, st.LastAck, st.AckedSet, st.GatewayClock = exec.PrincipalID, exec.Target, now, ack.SetRevision, ack.GatewayClock
		st.SkewMillis = ack.GatewayClock.Sub(now).Milliseconds()
		if len(out.Failed) > 0 {
			// A failed control leaves the desired set: every executor,
			// including those that installed it, receives a set without it.
			ch := changed{}
			if _, err := s.bumpSet(tx, exec.Target, ch); err != nil {
				return err
			}
			tx.OnCommit(func() { s.notify(ch) })
		}
		if err := tx.Put(bucketExecutors, exec.PrincipalID, st); err != nil {
			return err
		}
		if err := noteAcknowledged(tx, exec.Target, ack.SetRevision); err != nil {
			return err
		}
		// What this executor enforces is now its new instance and set
		// revision: verifications of the former scope are retired.
		out.Stale, err = s.retireStale(tx, exec.Target)
		return err
	})
	return out, err
}

// MarkUnacknowledged records outcome_unknown for controls dispatched longer
// than AckTimeout ago without an acknowledgment.
func (s *Service) MarkUnacknowledged() (int, error) {
	n := 0
	err := s.store.Update(func(tx *store.Tx) error {
		n = 0 // a retried transaction starts over
		now := s.now()
		return tx.ForEach(bucketActive, "", "", func(k string, _ []byte) error {
			rec, err := getAction(tx, k[indexByte(k, 0)+1:])
			if err != nil || rec == nil || rec.State != contract.StateDispatched {
				return err
			}
			dispatchedAt := lastTransitionAt(tx, rec, contract.StateDispatched)
			if !dispatchedAt.IsZero() && now.Sub(dispatchedAt) > AckTimeout {
				n++
				reason := "no executor acknowledgment within ack timeout"
				if rec.Rollout != nil && rec.Rollout.Mode == contract.RolloutMembership {
					markUnknown(rec.Rollout)
					reason = fmt.Sprintf("%d of %d eligible executors acknowledged within ack timeout", rec.Rollout.Applied, rec.Rollout.Eligible)
				}
				return s.transition(tx, rec, contract.StateOutcomeUnknown, "platform", reason)
			}
			return nil
		})
	})
	return n, err
}

func indexByte(s string, b byte) int {
	for i := 0; i < len(s); i++ {
		if s[i] == b {
			return i
		}
	}
	return -1
}

func lastTransitionAt(tx *store.Tx, rec *actionRecord, state string) time.Time {
	var at time.Time
	tx.ForEach(bucketEvents, rec.ActionID+"\x00", "", func(_ string, raw []byte) error {
		var ev contract.ActionEvent
		if jsonUnmarshal(raw, &ev) == nil && ev.To == state {
			at = ev.RecordedAt
		}
		return nil
	})
	return at
}

// Executors returns the observed status of every executor.
func (s *Service) Executors() []ExecutorStatus {
	var out []ExecutorStatus
	s.store.View(func(tx *store.Tx) error {
		// A read is run again on a fresh snapshot if a group slot it had
		// not read yet was retired under it (Store.View): start over.
		out = out[:0]
		return tx.ForEach(bucketExecutors, "", "", func(_ string, raw []byte) error {
			var st ExecutorStatus
			if jsonUnmarshal(raw, &st) == nil {
				out = append(out, st)
			}
			return nil
		})
	})
	return out
}

// Lookup returns an action for platform-internal use (verification).
func (s *Service) Lookup(id string) (contract.Action, bool, error) {
	var out contract.Action
	found := false
	err := s.store.View(func(tx *store.Tx) error {
		var err error
		out, found, err = LookupTx(tx, id)
		return err
	})
	return out, found, err
}

// LookupTx is Lookup inside an existing transaction.
func LookupTx(tx *store.Tx, id string) (contract.Action, bool, error) {
	rec, err := getAction(tx, id)
	if err != nil || rec == nil {
		return contract.Action{}, false, err
	}
	return rec.Action, true, nil
}

// PolicyOfTx returns the policy revision an action installed, inside an
// existing transaction.
func PolicyOfTx(tx *store.Tx, a contract.Action) (contract.GatewayPolicy, bool, error) {
	return policyRevision(tx, a.PolicyID, a.PolicyRevision)
}

// RecordVerification stores an independent verification result and moves
// applied/verified controls to verified or verification_failed. The result
// is fenced in the same transaction: if the rollout it observed (its scope)
// is no longer the action's current one (membership generation, eligible
// executors, an executor instance or acknowledged effective policy, or the
// policy revision changed while probes ran), it is kept as
// superseded_verification, changes no state, and requeue reports that the
// current scope still needs verifying.
func (s *Service) RecordVerification(id string, v contract.Verification, release bool) (requeue bool, err error) {
	original := v
	err = s.store.Update(func(tx *store.Tx) error {
		v = original    // discard note decoration from an aborted attempt
		requeue = false // a retried transaction starts over
		rec, err := getAction(tx, id)
		if err != nil || rec == nil {
			return err
		}
		cur, err := VerificationScope(tx, rec.Action)
		if err != nil {
			return err
		}
		change := v.Scope.ScopeChange(cur)
		if !release && !isApplied(rec.State) {
			// Revoked, expired or re-dispatched while the probes ran: the
			// rollout the result describes is no longer in force.
			change = "the control is now " + rec.State
		}
		if change != "" && v.State != "not_applicable" {
			v.Note = prefixNote("superseded before it was recorded: "+change, v.Note)
			rec.SupersededVerification = &v
			if release {
				requeue = rec.State == contract.StateReverted || rec.State == contract.StateExpired
			} else {
				requeue = isApplied(rec.State)
			}
			return putAction(tx, rec)
		}
		if release {
			rec.ReleaseVerification = &v
			return putAction(tx, rec)
		}
		rec.Verification = &v
		switch {
		case v.State == "verified" && rec.State != contract.StateVerified && contract.CanTransition(rec.State, contract.StateVerified):
			return s.transition(tx, rec, contract.StateVerified, "verifier", "independent probe observed the policy effect")
		case v.State == "failed" && contract.CanTransition(rec.State, contract.StateVerificationFailed):
			return s.transition(tx, rec, contract.StateVerificationFailed, "verifier", v.Note)
		}
		return putAction(tx, rec)
	})
	return requeue, err
}
