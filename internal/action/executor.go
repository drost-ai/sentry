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
// so health reflects a connected executor even while nothing changes.
func (s *Service) NotePoll(exec contract.Principal) {
	s.store.Update(func(tx *store.Tx) error {
		var st ExecutorStatus
		tx.Get(bucketExecutors, exec.PrincipalID, &st)
		st.Principal, st.Target, st.LastPoll = exec.PrincipalID, exec.Target, s.now()
		return tx.Put(bucketExecutors, exec.PrincipalID, st)
	})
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

// AckOutcome lists actions whose state changed because of an ack.
type AckOutcome struct {
	Applied  []string
	Reverted []string
	Failed   []string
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
		now := s.now()
		var current setState
		if _, err := tx.Get(bucketSets, exec.Target, &current); err != nil {
			return err
		}
		if ack.SetRevision > current.Revision {
			return contract.Errorf(contract.ErrConflict, "acknowledged set revision %d does not exist", ack.SetRevision)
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
			switch r.Result {
			case "applied":
				if rec.State == contract.StateAuthorized {
					if err := s.transition(tx, rec, contract.StateDispatched, exec.PrincipalID, "acknowledged before dispatch was recorded"); err != nil {
						return err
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
				if err := s.transition(tx, rec, contract.StateReverted, exec.PrincipalID, fmt.Sprintf("executor installed set revision %d, which excludes this policy from revision %d on", ack.SetRevision, rec.RemovalSet)); err != nil {
					return err
				}
				out.Reverted = append(out.Reverted, rec.ActionID)
			}
		}
		st.Principal, st.Target, st.LastAck, st.AckedSet, st.GatewayClock = exec.PrincipalID, exec.Target, now, ack.SetRevision, ack.GatewayClock
		st.SkewMillis = ack.GatewayClock.Sub(now).Milliseconds()
		return tx.Put(bucketExecutors, exec.PrincipalID, st)
	})
	return out, err
}

// MarkUnacknowledged records outcome_unknown for controls dispatched longer
// than AckTimeout ago without an acknowledgment.
func (s *Service) MarkUnacknowledged() (int, error) {
	n := 0
	err := s.store.Update(func(tx *store.Tx) error {
		now := s.now()
		return tx.ForEach(bucketActive, "", "", func(k string, _ []byte) error {
			rec, err := getAction(tx, k[indexByte(k, 0)+1:])
			if err != nil || rec == nil || rec.State != contract.StateDispatched {
				return err
			}
			dispatchedAt := lastTransitionAt(tx, rec, contract.StateDispatched)
			if !dispatchedAt.IsZero() && now.Sub(dispatchedAt) > AckTimeout {
				n++
				return s.transition(tx, rec, contract.StateOutcomeUnknown, "platform", "no executor acknowledgment within ack timeout")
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
// applied/verified controls to verified or verification_failed.
func (s *Service) RecordVerification(id string, v contract.Verification, release bool) error {
	return s.store.Update(func(tx *store.Tx) error {
		rec, err := getAction(tx, id)
		if err != nil || rec == nil {
			return err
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
}
