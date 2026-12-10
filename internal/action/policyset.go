package action

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/drost-ai/sentry/internal/auth"
	"github.com/drost-ai/sentry/internal/contract"
	"github.com/drost-ai/sentry/internal/store"
	"github.com/drost-ai/sentry/internal/targets"
	"github.com/drost-ai/sentry/internal/work"
)

// SetRevision returns the current desired-set revision of target.
func (s *Service) SetRevision(target string) uint64 {
	var st setState
	s.store.View(func(tx *store.Tx) error { _, err := tx.Get(bucketSets, target, &st); return err })
	return st.Revision
}

// revalidate re-checks one active control against the authority and limits
// in force now. It returns the reason the control may no longer stay in the
// desired set, or "", and the current grant revision for agent-owned
// controls (nil for operator-restored ones, which carry operator authority).
//
// Everything bounded per control is re-evaluated: the owner and grant must
// still be active and effective; the current grant revision must still cover
// the target, capability and mode; the requested duration and predicate size
// must fit the current constraints; the cited evidence must meet the current
// durability and age bounds at the original decision instant; and an
// enforce-mode deny must pass the current impact limits with the protected
// scope and labeled samples in force now (its baseline fraction is the one
// measured at admission); and an exemption to another owner's deny needs the
// supplemental authority it was admitted with (see exemptionAuthority). The
// hourly action rate and the cited incident's currency are admission-time
// checks only.
func revalidate(tx *store.Tx, rec *actionRecord, cfg contract.TargetConfig, now time.Time) (string, *contract.Grant) {
	owner, found, err := auth.Principal(tx, rec.Owner)
	if err != nil {
		return "owner lookup failed", nil
	}
	if !found || owner.Status != "active" {
		return "owner principal revoked", nil
	}
	if owner.Role == contract.RoleAdmin {
		return "", nil // operator-restored control
	}
	g, found, err := auth.CurrentGrant(tx, rec.GrantID)
	if err != nil || !found {
		return "grant missing", nil
	}
	if g.EffectiveAt(now) != nil {
		return "grant no longer effective", nil
	}
	if !g.CoversTarget(rec.Target) || !g.Has(capabilityFor(rec.Type)) || !g.AllowsMode(rec.Mode) {
		return "current grant revision no longer authorizes this control", nil
	}
	req := rec.Request
	if req == nil {
		return "agent control has no recorded request", nil
	}
	if req.DurationSeconds > g.Constraints.MaxDurationSeconds {
		return fmt.Sprintf("duration %ds exceeds the current grant revision's %ds", req.DurationSeconds, g.Constraints.MaxDurationSeconds), nil
	}
	if n := req.Predicate().Conditions(); n > g.Constraints.MaxPredicateConditions {
		return fmt.Sprintf("predicate has %d clauses; the current grant revision allows %d", n, g.Constraints.MaxPredicateConditions), nil
	}
	decided := now
	if rec.AuthorizedAt != nil {
		decided = *rec.AuthorizedAt
	}
	if apiErr := checkEvidence(tx, g, req, decided, now); apiErr != nil {
		return "cited evidence no longer satisfies the current grant revision: " + apiErr.Message, nil
	}
	if apiErr := clauseCapabilities(g, req.Predicate()); apiErr != nil {
		return "current grant revision no longer authorizes this control's clauses: " + apiErr.Message, nil
	}
	if rec.Type == contract.ActionPolicyExemption {
		if reason := exemptionAuthority(tx, rec, owner, now); reason != "" {
			return reason, nil
		}
	}
	if reason := trustBinding(tx, rec, cfg); reason != "" {
		return reason, nil
	}
	if reason := bodyBinding(tx, rec, cfg); reason != "" {
		return reason, nil
	}
	if rec.Type == contract.ActionRequestDeny && rec.Mode == contract.ModeEnforce && rec.Impact != nil {
		pol, found, err := policyRevision(tx, rec.PolicyID, rec.PolicyRevision)
		if err != nil || !found {
			return "policy revision missing", nil
		}
		current := *rec.Impact
		current.Labeled, current.Protected, _ = labeledAndProtected(cfg, impactInput{actionType: rec.Type, match: pol.Match})
		if apiErr := impactBounds(g, &current); apiErr != nil {
			return "no longer within current limits: " + apiErr.Message, nil
		}
	}
	return "", &g
}

// trustBinding refuses a source-clause control whose compiled trust rule is
// no longer the target's: identities are resolved under the current rule,
// so a control bound to an earlier rule or revision cannot stay installed.
func trustBinding(tx *store.Tx, rec *actionRecord, cfg contract.TargetConfig) string {
	if rec.Request == nil || rec.Request.Predicate() == nil || rec.Request.Predicate().Source == nil {
		return ""
	}
	pol, found, err := policyRevision(tx, rec.PolicyID, rec.PolicyRevision)
	if err != nil || !found || pol.Match.Source == nil {
		return "policy revision missing"
	}
	trust := cfg.Trust()
	if pol.Match.Source.TrustRule != trust.RuleID || pol.Match.Source.TrustRevision != trust.Revision {
		return fmt.Sprintf("client identity trust rule changed from %s revision %d to %s revision %d",
			pol.Match.Source.TrustRule, pol.Match.Source.TrustRevision, trust.RuleID, trust.Revision)
	}
	return ""
}

// bodyBinding refuses a body-clause control that the target's current
// body_inspection or this platform's matcher no longer admits: the target
// stopped inspecting bodies, lowered its bound below the clause's, or
// withdrew on_indeterminate pass; or the compiled clause names a matcher
// version this platform does not implement. The grant's bound is checked
// with the clause capabilities.
func bodyBinding(tx *store.Tx, rec *actionRecord, cfg contract.TargetConfig) string {
	if rec.Request == nil || rec.Request.Predicate() == nil || rec.Request.Predicate().Body == nil {
		return ""
	}
	pol, found, err := policyRevision(tx, rec.PolicyID, rec.PolicyRevision)
	if err != nil || !found || pol.Match.Body == nil {
		return "policy revision missing"
	}
	b := pol.Match.Body
	insp := cfg.Inspection()
	switch {
	case b.Matcher != contract.BodyMatcherVersion:
		return fmt.Sprintf("body matcher %s is not this platform's %s", b.Matcher, contract.BodyMatcherVersion)
	case insp == nil:
		return "the target no longer configures body_inspection"
	case b.MaxInspectBytes > insp.MaxInspectBytes:
		return fmt.Sprintf("the body clause inspects %d bytes; the target now allows %d", b.MaxInspectBytes, insp.MaxInspectBytes)
	case b.OnIndeterminate == contract.BodyIndeterminatePass && !insp.AllowIndeterminatePass:
		return "the target no longer allows on_indeterminate pass"
	}
	return ""
}

// exemptionAuthority checks the continuing authority behind an exemption
// beyond its own grant: exempting another owner's deny was admitted with
// action.release_others, so the owner must still hold it on the target. It
// may come from any of the owner's effective grants, as at admission. The
// deny's owner is its current one, so an exemption becomes cross-owner if
// another agent takes the deny over by renewal.
func exemptionAuthority(tx *store.Tx, rec *actionRecord, owner contract.Principal, now time.Time) string {
	pol, found, err := policyRevision(tx, rec.PolicyID, rec.PolicyRevision)
	if err != nil || !found {
		return "policy revision missing"
	}
	var head policyHead
	if found, err := tx.Get(bucketPolicies, pol.ExemptsPolicy, &head); err != nil || !found {
		return "exempted policy missing"
	}
	if head.Owner != rec.Owner && !hasReleaseOthers(tx, owner, rec.Target, now) {
		return "an exemption to another owner's deny requires action.release_others, which the owner no longer holds on this target"
	}
	return ""
}

// impactEpsilon absorbs float summation order when budgets are re-added.
const impactEpsilon = 1e-9

// reconcile moves every active control on target whose authority no longer
// holds to revoking (delayed revalidation), so an executor never receives a
// policy the platform would not authorize now. Per-control bounds come from
// revalidate; shared budgets (the grant's concurrent actions, the target's
// active controls and combined impact) are re-added in authorization order,
// and the newest controls beyond a reduced budget are revoked. The set
// revision is bumped when anything was revoked or force is set (the
// distributed protected scope changed). It returns the controls that stay.
func (s *Service) reconcile(tx *store.Tx, target string, force bool, ch changed) ([]*actionRecord, error) {
	now := s.now()
	cfg, err := targets.Get(tx, target)
	if err != nil {
		return nil, err
	}
	var active []*actionRecord
	if err := s.forActive(tx, target, func(rec *actionRecord) error { active = append(active, rec); return nil }); err != nil {
		return nil, err
	}
	sort.SliceStable(active, func(i, j int) bool {
		a, b := active[i].AuthorizedAt, active[j].AuthorizedAt
		if a != nil && b != nil && !a.Equal(*b) {
			return a.Before(*b)
		}
		return active[i].ActionID < active[j].ActionID
	})
	perGrant := map[string]int{}
	total, impact, unknown := 0, 0.0, 0
	var keep, invalid []*actionRecord
	for _, rec := range active {
		reason, g := revalidate(tx, rec, cfg, now)
		key := rec.Owner + "\x00" + rec.GrantID
		if reason == "" && g != nil {
			switch {
			case perGrant[key] >= g.Constraints.MaxConcurrentActions:
				reason = fmt.Sprintf("current grant revision allows %d concurrent actions", g.Constraints.MaxConcurrentActions)
			case total >= cfg.Limits.MaxActiveControls:
				reason = fmt.Sprintf("target now allows %d active controls", cfg.Limits.MaxActiveControls)
			case impact+rec.ImpactCharged > cfg.Limits.MaxTotalImpactFraction+impactEpsilon:
				reason = fmt.Sprintf("combined impact would exceed the target's %.3f", cfg.Limits.MaxTotalImpactFraction)
			case rec.ImpactBasis == "unknown_waived" && unknown >= cfg.Limits.MaxUnknownImpactControls:
				reason = fmt.Sprintf("target now admits %d controls with unknown impact", cfg.Limits.MaxUnknownImpactControls)
			}
		}
		if reason != "" {
			rec.EndReason = "authority changed: " + reason
			invalid = append(invalid, rec)
			continue
		}
		perGrant[key]++
		total++
		impact += rec.ImpactCharged
		if rec.ImpactBasis == "unknown_waived" {
			unknown++
		}
		keep = append(keep, rec)
	}
	for _, rec := range invalid {
		if err := s.transition(tx, rec, contract.StateRevoking, "platform", rec.EndReason); err != nil {
			return nil, err
		}
		// The external agent decides what to do next; the platform never
		// reinstates the control (recovered evidence needs a new request).
		var cited []string
		if rec.Request != nil {
			cited = rec.Request.Citations.EvidenceIDs
		}
		data, _ := json.Marshal(contract.ReassessmentEventData{ActionID: rec.ActionID, Owner: rec.Owner, GrantID: rec.GrantID, Reason: truncate(rec.EndReason, 256), EvidenceIDs: append([]string{}, cited...)})
		if _, err := tx.AppendEvent(contract.Event{Type: contract.EventReassessmentRequested, Target: target, Subject: contract.Subject{Kind: "action", ID: rec.ActionID}, Data: data}); err != nil {
			return nil, err
		}
	}
	if err := s.scheduleCustodyDeadline(tx, target, keep, now); err != nil {
		return nil, err
	}
	if len(invalid) > 0 || force {
		if _, err := s.bumpSet(tx, target, ch); err != nil {
			return nil, err
		}
	}
	return keep, nil
}

// scheduleCustodyDeadline queues the target's next revalidation at the
// earliest instant a kept control's pending-age condition would lapse
// (max_archive_pending_seconds), so the control is withdrawn when its
// evidence has waited too long rather than at the next unrelated change.
func (s *Service) scheduleCustodyDeadline(tx *store.Tx, target string, keep []*actionRecord, now time.Time) error {
	var next time.Time
	for _, rec := range keep {
		if rec.Request == nil || rec.GrantID == "" {
			continue
		}
		g, found, err := auth.CurrentGrant(tx, rec.GrantID)
		if err != nil {
			return err
		}
		if !found || g.Constraints.MaxArchivePendingSeconds <= 0 || g.Constraints.MinEvidenceDurability == contract.ArchiveCommitted {
			continue
		}
		for _, id := range rec.Request.Citations.EvidenceIDs {
			ce, found, err := tx.CitedEvidence(id)
			if err != nil {
				return err
			}
			if !found || (ce.Durability.Archive != contract.ArchivePending && ce.Durability.Archive != contract.ArchiveOverdue) {
				continue
			}
			obs := contract.Observation{EvidenceID: id, Target: ce.Target, Durability: ce.Durability}
			since, err := pendingSince(tx, obs)
			if err != nil {
				return err
			}
			at := since.Add(time.Duration(g.Constraints.MaxArchivePendingSeconds)*time.Second + time.Second)
			if next.IsZero() || at.Before(next) {
				next = at
			}
		}
	}
	if next.IsZero() {
		return nil
	}
	if next.Before(now) {
		next = now
	}
	return work.Enqueue(tx, work.QueueRevalidate, work.LaneControl, target, next, nil)
}

// RevalidationRunner revalidates targets queued by custody changes and
// pending-age deadlines (control lane, its own lease).
func (s *Service) RevalidationRunner() *work.Runner {
	return &work.Runner{Store: s.store, Name: "revalidator", Owner: "revalidator/" + contract.NewID("wk"), Queue: work.QueueRevalidate, ScanEvery: time.Second, Handle: s.revalidateTarget, Log: s.log}
}

func (s *Service) revalidateTarget(_ context.Context, lease work.Lease, it work.Item) error {
	ch := changed{}
	err := s.store.Update(func(tx *store.Tx) error {
		for k := range ch {
			delete(ch, k)
		}
		if err := lease.Check(tx); err != nil {
			return err
		}
		cur, err := work.Get(tx, it.Queue, it.Key)
		if err != nil || cur == nil || cur.DueAt.After(s.now()) {
			return err
		}
		if err := work.Complete(tx, *cur); err != nil {
			return err
		}
		active := false
		if err := s.forActive(tx, it.Key, func(*actionRecord) error { active = true; return store.ErrStop }); err != nil && !errors.Is(err, store.ErrStop) {
			return err
		}
		if !active {
			return nil
		}
		_, err = s.reconcile(tx, it.Key, false, ch)
		return err
	})
	if err == nil {
		s.notify(ch)
	}
	return err
}

// Reconcile revalidates the active controls on targets inside an authority
// change (grant revision or revocation, principal revocation, target
// configuration) so the change and its consequences commit together.
// force bumps the set revision even if nothing was revoked, for changes to
// distributed content such as the protected scope. Executors are woken
// after the transaction commits.
func (s *Service) Reconcile(tx *store.Tx, targets []string, force bool) error {
	ch := changed{}
	for _, target := range targets {
		if _, err := s.reconcile(tx, target, force, ch); err != nil {
			return err
		}
	}
	tx.OnCommit(func() { s.notify(ch) })
	return nil
}

// TargetsWithControlsBy lists targets on which owner has active controls.
func TargetsWithControlsBy(tx *store.Tx, owner string) ([]string, error) {
	seen := map[string]bool{}
	var out []string
	err := tx.ForEach(bucketActive, "", "", func(k string, _ []byte) error {
		target := k[:strings.IndexByte(k, 0)]
		if seen[target] {
			return nil
		}
		rec, err := getAction(tx, k[len(target)+1:])
		if err == nil && rec != nil && rec.Owner == owner {
			seen[target] = true
			out = append(out, target)
		}
		return err
	})
	return out, err
}

// PolicySet builds the desired set for target, revalidating every active
// control first (see reconcile).
func (s *Service) PolicySet(target string) (contract.PolicySet, error) {
	var out contract.PolicySet
	ch := changed{}
	err := s.store.Update(func(tx *store.Tx) error {
		now := s.now()
		keep, err := s.reconcile(tx, target, false, ch)
		if err != nil {
			return err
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
		m, err := Membership(tx, target)
		if err != nil {
			return err
		}
		if len(m.Gateways) > 0 {
			out.MembershipGeneration = m.Generation
		}
		out.Incarnation = s.store.Incarnation()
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
		if rules, err := s.activeDetectionRules(tx, target, cfg, now); err != nil {
			return err
		} else if len(rules) > 0 {
			out.DetectionRules = rules
		}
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
		res = contract.RecoveryResult{Target: target, Operation: op, ActionsChanged: []string{}, Remaining: []string{}}
		ch = changed{}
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
		res = contract.RecoveryResult{Target: target, Operation: "revoke_controls", ActionsChanged: []string{}, Remaining: []string{}}
		ch = changed{}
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
		res = contract.RecoveryResult{Target: target, Operation: "restore_policy_set", ActionsChanged: []string{}, Remaining: []string{}}
		ch = changed{}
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
			if err := SavePolicyRevision(tx, restored); err != nil {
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
