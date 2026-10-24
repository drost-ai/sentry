package action

import (
	"fmt"
	"sort"
	"time"

	"github.com/drost-ai/sentry/internal/auth"
	"github.com/drost-ai/sentry/internal/contract"
	"github.com/drost-ai/sentry/internal/store"
	"github.com/drost-ai/sentry/internal/targets"
)

// SetRevision returns the current desired-set revision of target.
func (s *Service) SetRevision(target string) uint64 {
	var st setState
	s.store.View(func(tx *store.Tx) error { _, err := tx.Get(bucketSets, target, &st); return err })
	return st.Revision
}

// revalidate re-checks the authority behind an active control at the moment
// it is distributed: the owner must still be an active principal and the
// grant's current revision must still cover the target, capability and mode.
func revalidate(tx *store.Tx, rec *actionRecord, now time.Time) string {
	owner, found, err := auth.Principal(tx, rec.Owner)
	if err != nil {
		return "owner lookup failed"
	}
	if !found || owner.Status != "active" {
		return "owner principal revoked"
	}
	if owner.Role == contract.RoleAdmin {
		return "" // operator-restored control
	}
	g, found, err := auth.CurrentGrant(tx, rec.GrantID)
	if err != nil || !found {
		return "grant missing"
	}
	if g.EffectiveAt(now) != nil {
		return "grant no longer effective"
	}
	if !g.CoversTarget(rec.Target) || !g.Has(capabilityFor(rec.Type)) || !g.AllowsMode(rec.Mode) {
		return "current grant revision no longer authorizes this control"
	}
	return ""
}

// PolicySet builds the desired set for target. Controls whose authority no
// longer holds are moved to revoking here (delayed revalidation), so an
// executor never receives a policy the platform would not authorize now.
func (s *Service) PolicySet(target string) (contract.PolicySet, error) {
	var out contract.PolicySet
	ch := changed{}
	err := s.store.Update(func(tx *store.Tx) error {
		now := s.now()
		var invalid []*actionRecord
		var keep []*actionRecord
		if err := s.forActive(tx, target, func(rec *actionRecord) error {
			if reason := revalidate(tx, rec, now); reason != "" {
				rec.EndReason = reason
				invalid = append(invalid, rec)
				return nil
			}
			keep = append(keep, rec)
			return nil
		}); err != nil {
			return err
		}
		for _, rec := range invalid {
			if err := s.transition(tx, rec, contract.StateRevoking, "platform", rec.EndReason); err != nil {
				return err
			}
		}
		if len(invalid) > 0 {
			if _, err := s.bumpSet(tx, target, ch); err != nil {
				return err
			}
		}
		var st setState
		if _, err := tx.Get(bucketSets, target, &st); err != nil {
			return err
		}
		cfg, err := targets.Get(tx, target)
		if err != nil {
			return err
		}
		flags, err := flagsFor(tx, target)
		if err != nil {
			return err
		}
		out = contract.PolicySet{Format: contract.FormatPolicySet, Target: target, SetRevision: st.Revision, GeneratedAt: st.UpdatedAt, ServerTime: now,
			Policies: []contract.GatewayPolicy{}, Protected: ProtectedScope(cfg), Suspended: flags.Suspended}
		if out.GeneratedAt.IsZero() {
			out.GeneratedAt = now
		}
		for _, rec := range keep {
			if rec.ExpiresAt == nil || !now.Before(*rec.ExpiresAt) {
				continue // the expiry sweep will record it; never distribute it
			}
			pol, found, err := policyRevision(tx, rec.PolicyID, rec.PolicyRevision)
			if err != nil {
				return err
			}
			if found {
				out.Policies = append(out.Policies, pol)
			}
		}
		sort.Slice(out.Policies, func(i, j int) bool { return out.Policies[i].PolicyID < out.Policies[j].PolicyID })
		return nil
	})
	if err == nil {
		s.notify(ch)
	}
	return out, err
}

func (s *Service) setFlags(target string, admin contract.Principal, suspended bool, reason, op string) (contract.RecoveryResult, error) {
	res := contract.RecoveryResult{Target: target, Operation: op, ActionsChanged: []string{}, Remaining: []string{}}
	ch := changed{}
	err := s.store.Update(func(tx *store.Tx) error {
		if err := tx.Put(bucketFlags, target, targetFlags{Suspended: suspended, Reason: reason, At: s.now()}); err != nil {
			return err
		}
		rev, err := s.bumpSet(tx, target, ch)
		if err != nil {
			return err
		}
		res.SetRevision = rev
		res.NewActionsBlocked = suspended
		if err := s.forActive(tx, target, func(rec *actionRecord) error { res.Remaining = append(res.Remaining, rec.ActionID); return nil }); err != nil {
			return err
		}
		return tx.Audit(contract.AuditEntry{Principal: admin.PrincipalID, Operation: "recovery." + op, Target: target, Outcome: "allowed", Reason: reason})
	})
	if err == nil {
		s.notify(ch)
	}
	return res, err
}

// StopNewActions makes every new action on target fail with
// actions_suspended. Existing controls continue under their leases.
func (s *Service) StopNewActions(admin contract.Principal, target, reason string) (contract.RecoveryResult, error) {
	return s.setFlags(target, admin, true, reason, "stop_new_actions")
}

// ResumeActions lifts StopNewActions.
func (s *Service) ResumeActions(admin contract.Principal, target, reason string) (contract.RecoveryResult, error) {
	return s.setFlags(target, admin, false, reason, "resume_actions")
}

// RevokeControls moves every active Sentry-owned control on target to
// revoking, independent of the agents that issued them.
func (s *Service) RevokeControls(admin contract.Principal, target, reason string) (contract.RecoveryResult, error) {
	res := contract.RecoveryResult{Target: target, Operation: "revoke_controls", ActionsChanged: []string{}, Remaining: []string{}}
	ch := changed{}
	err := s.store.Update(func(tx *store.Tx) error {
		var active []*actionRecord
		if err := s.forActive(tx, target, func(rec *actionRecord) error { active = append(active, rec); return nil }); err != nil {
			return err
		}
		for _, rec := range active {
			rec.RevokedBy = admin.PrincipalID
			if err := s.transition(tx, rec, contract.StateRevoking, admin.PrincipalID, "operator revoke_controls: "+reason); err != nil {
				return err
			}
			res.ActionsChanged = append(res.ActionsChanged, rec.ActionID)
		}
		rev, err := s.bumpSet(tx, target, ch)
		if err != nil {
			return err
		}
		res.SetRevision = rev
		flags, _ := flagsFor(tx, target)
		res.NewActionsBlocked = flags.Suspended
		return tx.Audit(contract.AuditEntry{Principal: admin.PrincipalID, Operation: "recovery.revoke_controls", Target: target, Outcome: "allowed", Reason: reason})
	})
	if err == nil {
		s.notify(ch)
	}
	return res, err
}

// RestorePolicySet returns target to the policies that were active at a
// prior set revision: controls active now but absent then are revoked, and
// policies present then but no longer active are reinstated as new
// operator-owned revisions with their original expiry. Nothing is extended
// past its original lease; policies whose lease already ended stay ended.
func (s *Service) RestorePolicySet(admin contract.Principal, target string, revision uint64, reason string) (contract.RecoveryResult, error) {
	res := contract.RecoveryResult{Target: target, Operation: "restore_policy_set", ActionsChanged: []string{}, Remaining: []string{}}
	ch := changed{}
	err := s.store.Update(func(tx *store.Tx) error {
		now := s.now()
		var snap setSnapshot
		found, err := tx.Get(bucketSetHistory, fmt.Sprintf("%s\x00%016x", target, revision), &snap)
		if err != nil {
			return err
		}
		if !found {
			return contract.Errorf(contract.ErrNotFound, "set revision %d not recorded for this target", revision)
		}
		wanted := map[string]snapshotPolicy{}
		for _, p := range snap.Policies {
			wanted[p.PolicyID] = p
		}
		var active []*actionRecord
		if err := s.forActive(tx, target, func(rec *actionRecord) error { active = append(active, rec); return nil }); err != nil {
			return err
		}
		activeByPolicy := map[string]*actionRecord{}
		for _, rec := range active {
			w, keep := wanted[rec.PolicyID]
			if keep && w.Revision == rec.PolicyRevision {
				activeByPolicy[rec.PolicyID] = rec
				continue
			}
			rec.RevokedBy = admin.PrincipalID
			if err := s.transition(tx, rec, contract.StateRevoking, admin.PrincipalID, fmt.Sprintf("operator restore to set revision %d", revision)); err != nil {
				return err
			}
			res.ActionsChanged = append(res.ActionsChanged, rec.ActionID)
		}
		for policyID, w := range wanted {
			if activeByPolicy[policyID] != nil {
				continue
			}
			old, found, err := policyRevision(tx, policyID, w.Revision)
			if err != nil {
				return err
			}
			if !found || !now.Before(old.ExpiresAt) {
				continue
			}
			var head policyHead
			tx.Get(bucketPolicies, policyID, &head)
			restored := old
			restored.Revision = head.Revision + 1
			restored.Owner = admin.PrincipalID
			restored.NotBefore = now
			rec := &actionRecord{Action: contract.Action{
				Format: contract.FormatAction, ActionID: contract.NewID("ac"), Type: typeOf(old.Kind), Target: target, Mode: old.Mode,
				Owner: admin.PrincipalID, Origin: "operator_restore", RestoredFrom: w.ActionID, CreatedAt: now, ClaimNotice: contract.ActionClaimNotice,
			}}
			restored.ActionID = rec.ActionID
			if err := tx.Put(bucketPolicyRevs, fmt.Sprintf("%s\x00%08d", policyID, restored.Revision), restored); err != nil {
				return err
			}
			if err := tx.Put(bucketPolicies, policyID, policyHead{PolicyID: policyID, Revision: restored.Revision, ActionID: rec.ActionID, Owner: admin.PrincipalID, Target: target}); err != nil {
				return err
			}
			rec.PolicyID, rec.PolicyRevision = policyID, restored.Revision
			expires := old.ExpiresAt
			rec.ExpiresAt, rec.AuthorizedAt = &expires, &now
			if err := s.transition(tx, rec, contract.StateRequested, admin.PrincipalID, fmt.Sprintf("operator restore of %s from set revision %d", w.ActionID, revision)); err != nil {
				return err
			}
			if err := s.transition(tx, rec, contract.StateAuthorized, admin.PrincipalID, "operator recovery"); err != nil {
				return err
			}
			if err := tx.PutRaw(bucketByTarget, target+"\x00"+rec.ActionID, nil); err != nil {
				return err
			}
			res.ActionsChanged = append(res.ActionsChanged, rec.ActionID)
		}
		rev, err := s.bumpSet(tx, target, ch)
		if err != nil {
			return err
		}
		res.SetRevision = rev
		if err := s.forActive(tx, target, func(rec *actionRecord) error { res.Remaining = append(res.Remaining, rec.ActionID); return nil }); err != nil {
			return err
		}
		return tx.Audit(contract.AuditEntry{Principal: admin.PrincipalID, Operation: "recovery.restore_policy_set", Target: target, Outcome: "allowed", Reason: reason})
	})
	if err == nil {
		s.notify(ch)
	}
	return res, err
}

func typeOf(kind string) string {
	if kind == "exemption" {
		return contract.ActionPolicyExemption
	}
	return contract.ActionRequestDeny
}
