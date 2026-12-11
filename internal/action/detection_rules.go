package action

import (
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"time"

	"github.com/drost-ai/sentry/internal/auth"
	"github.com/drost-ai/sentry/internal/contract"
	"github.com/drost-ai/sentry/internal/store"
	"github.com/drost-ai/sentry/internal/targets"
)

const (
	bucketDetRules         = "detection_rules"
	bucketDetRulesByTarget = "detection_rules_by_target"
	bucketDetRulesActive   = "detection_rules_active"
	bucketDetRuleIdem      = "detection_rule_idempotency"
	maxActiveDetRules      = 256
)

type detectionRuleRecord struct {
	contract.DetectionRule
	// SealedBody holds the request predicate and compiled match under
	// authenticated encryption bound to rule_id.
	SealedBody []byte `json:"sealed_body,omitempty"`
}

type sealedDetectionBody struct {
	Predicate contract.RequestPredicate `json:"predicate"`
	Match     contract.CompiledMatch    `json:"match"`
}

func detectionRuleContext(ruleID string) string { return "detection-rule/" + ruleID }

func detectionRuleRequestDigest(st *store.Store, r *contract.DetectionRuleRequest) string {
	data, _ := json.Marshal(r)
	return st.MAC([]byte("detection-rule-request"), data)
}

func putDetectionRule(tx *store.Tx, rec *detectionRuleRecord, match contract.CompiledMatch) error {
	payload, err := json.Marshal(sealedDetectionBody{Predicate: rec.Predicate, Match: match})
	if err != nil {
		return err
	}
	sealed, err := tx.SealValue(detectionRuleContext(rec.RuleID), payload)
	if err != nil {
		return err
	}
	stored := *rec
	stored.Predicate = contract.RequestPredicate{}
	stored.SealedBody = sealed
	if err := tx.Put(bucketDetRules, rec.RuleID, &stored); err != nil {
		return err
	}
	key := rec.Target + "\x00" + rec.RuleID
	if err := tx.PutRaw(bucketDetRulesByTarget, key, nil); err != nil {
		return err
	}
	if rec.Status == "active" {
		return tx.PutRaw(bucketDetRulesActive, key, nil)
	}
	return tx.Delete(bucketDetRulesActive, key)
}

func getDetectionRule(tx *store.Tx, ruleID string) (*detectionRuleRecord, contract.CompiledMatch, error) {
	var rec detectionRuleRecord
	found, err := tx.Get(bucketDetRules, ruleID, &rec)
	if err != nil || !found {
		return nil, contract.CompiledMatch{}, err
	}
	var body sealedDetectionBody
	if len(rec.SealedBody) > 0 {
		plain, err := tx.OpenValue(detectionRuleContext(rec.RuleID), rec.SealedBody, maxSealedRecord)
		if err != nil {
			return nil, contract.CompiledMatch{}, fmt.Errorf("detection rule %s failed authentication: %w", rec.RuleID, err)
		}
		if err := json.Unmarshal(plain, &body); err != nil {
			return nil, contract.CompiledMatch{}, err
		}
		rec.Predicate = body.Predicate
	}
	return &rec, body.Match, nil
}

func viewDetectionRule(rule contract.DetectionRule, viewer contract.Principal) contract.DetectionRule {
	if viewer.PrincipalID == rule.Owner || viewer.Role == contract.RoleAdmin {
		return rule
	}
	p := rule.Predicate
	p.Headers = append([]contract.FieldCondition(nil), p.Headers...)
	p.Query = append([]contract.FieldCondition(nil), p.Query...)
	for i := range p.Headers {
		if p.Headers[i].Value != "" {
			p.Headers[i].Value = "[redacted]"
		}
	}
	for i := range p.Query {
		if p.Query[i].Value != "" {
			p.Query[i].Value = "[redacted]"
		}
	}
	if p.Body != nil {
		b := *p.Body
		if len(b.Multipart) > 0 {
			b.Multipart = append([]contract.MultipartCondition(nil), b.Multipart...)
			for i := range b.Multipart {
				if b.Multipart[i].Value != "" {
					b.Multipart[i].Value = "[redacted]"
				}
			}
		}
		if len(b.JSON) > 0 {
			b.JSON = append([]contract.JSONCondition(nil), b.JSON...)
			for i := range b.JSON {
				if b.JSON[i].Value != "" {
					b.JSON[i].Value = "[redacted]"
				}
			}
		}
		if len(b.Form) > 0 {
			b.Form = append([]contract.FormCondition(nil), b.Form...)
			for i := range b.Form {
				if b.Form[i].Value != "" {
					b.Form[i].Value = "[redacted]"
				}
			}
		}
		p.Body = &b
	}
	rule.Predicate = p
	return rule
}

// CreateDetectionRule authorizes and installs a custom finding-linked
// detection rule for a target and bumps the target's desired policy set so
// gateways evaluate it in memory immediately.
func (s *Service) CreateDetectionRule(p contract.Principal, req contract.DetectionRuleRequest) (contract.DetectionRule, error) {
	if err := contract.RequireCapability("detection.custom_rules"); err != nil {
		return contract.DetectionRule{}, err
	}
	var out contract.DetectionRule
	ch := changed{}
	err := s.store.Update(func(tx *store.Tx) error {
		out = contract.DetectionRule{}
		ch = changed{}
		now := s.now()
		digest := detectionRuleRequestDigest(s.store, &req)
		idemKey := p.PrincipalID + "\x00" + req.IdempotencyKey
		var prior idemEntry
		if found, err := tx.Get(bucketDetRuleIdem, idemKey, &prior); err != nil {
			return err
		} else if found {
			if prior.Digest != digest {
				return contract.Errorf(contract.ErrIdempotencyConflict, "idempotency key was used with a different detection rule request").WithDetail("rule_id", prior.ActionID)
			}
			rec, _, err := getDetectionRule(tx, prior.ActionID)
			if err != nil {
				return err
			}
			if rec == nil {
				return fmt.Errorf("idempotency entry names missing detection rule %s", prior.ActionID)
			}
			out = rec.DetectionRule
			return nil
		}

		grant, err := auth.ResolveGrant(tx, p, req.GrantID, req.GrantRevision, now)
		if err != nil {
			return err
		}
		if !grant.CoversTarget(req.Target) {
			return contract.Errorf(contract.ErrTargetOutOfScope, "grant does not cover this target")
		}
		if !grant.Has(contract.CapDetectionRuleManage) {
			return contract.Errorf(contract.ErrCapabilityNotGranted, "grant does not include %s", contract.CapDetectionRuleManage)
		}
		if apiErr := clauseCapabilities(grant, &req.Predicate); apiErr != nil {
			return apiErr
		}
		if req.Predicate.Conditions() > grant.Constraints.MaxPredicateConditions {
			return contract.Errorf(contract.ErrPolicyInvalid, "predicate has %d clauses; the grant allows %d", req.Predicate.Conditions(), grant.Constraints.MaxPredicateConditions)
		}
		cfg, err := targets.Get(tx, req.Target)
		if err != nil {
			return err
		}
		activeCount := 0
		if err := tx.ForEach(bucketDetRulesActive, req.Target+"\x00", "", func(string, []byte) error {
			activeCount++
			return nil
		}); err != nil {
			return err
		}
		if activeCount >= maxActiveDetRules {
			return contract.Errorf(contract.ErrConcurrencyExceeded, "target already has %d active custom detection rules", maxActiveDetRules)
		}
		compiled, err := Compile(tx, cfg, &req.Predicate, "deny")
		if err != nil {
			return err
		}
		extFindings, apiValidateErr := req.ResolvedExternalFindings()
		if apiValidateErr != nil {
			return contract.Errorf(contract.ErrCitationInvalid, "%s", apiValidateErr.Error())
		}
		primaryFinding, primaryDigest := req.ExternalFindingID, req.ProofDigest
		if primaryFinding == "" && len(extFindings) > 0 {
			primaryFinding, primaryDigest = extFindings[0].ExternalFindingID, extFindings[0].ProofDigest
		}
		rec := &detectionRuleRecord{
			DetectionRule: contract.DetectionRule{
				Format:            contract.FormatDetectionRule,
				RuleID:            contract.NewID("dr"),
				Target:            req.Target,
				Owner:             p.PrincipalID,
				GrantID:           grant.GrantID,
				GrantRevision:     grant.Revision,
				RuleName:          req.RuleName,
				ExternalFindingID: primaryFinding,
				ProofDigest:       primaryDigest,
				ExternalFindings:  extFindings,
				Severity:          req.Severity,
				Class:             req.Class,
				Status:            "active",
				Predicate:         req.Predicate,
				Reason:            req.Reason,
				AgentName:         req.AgentName,
				AgentVersion:      req.AgentVersion,
				CreatedAt:         now,
			},
		}
		if err := putDetectionRule(tx, rec, compiled); err != nil {
			return err
		}
		if err := tx.Put(bucketDetRuleIdem, idemKey, idemEntry{ActionID: rec.RuleID, Digest: digest}); err != nil {
			return err
		}
		if _, err := s.bumpSet(tx, req.Target, ch); err != nil {
			return err
		}
		out = rec.DetectionRule
		return tx.Audit(contract.AuditEntry{Principal: p.PrincipalID, Operation: "detection_rule.create", Target: req.Target, Subject: rec.RuleID, Outcome: "allowed"})
	})
	if err != nil {
		var apiErr *contract.APIError
		if errors.As(err, &apiErr) {
			return contract.DetectionRule{}, apiErr
		}
		return contract.DetectionRule{}, err
	}
	s.notify(ch)
	return out, nil
}

// ListDetectionRules lists custom detection rules on target in caller scope.
func (s *Service) ListDetectionRules(p contract.Principal, target, status string, limit int) ([]contract.DetectionRule, error) {
	out := []contract.DetectionRule{}
	err := s.store.View(func(tx *store.Tx) error {
		out = out[:0]
		if !inScope(tx, p, target, s.now()) {
			return contract.Errorf(contract.ErrTargetOutOfScope, "target is outside the caller's grants")
		}
		return tx.ForEach(bucketDetRulesByTarget, target+"\x00", "", func(k string, _ []byte) error {
			rec, _, err := getDetectionRule(tx, k[len(target)+1:])
			if err != nil || rec == nil {
				return err
			}
			if status == "" || rec.Status == status {
				out = append(out, viewDetectionRule(rec.DetectionRule, p))
			}
			if len(out) > limit {
				out = out[1:]
			}
			return nil
		})
	})
	return out, err
}

// RevokeDetectionRule revokes an active custom detection rule and wakes executors.
func (s *Service) RevokeDetectionRule(p contract.Principal, ruleID, reason string) (contract.DetectionRule, error) {
	var out contract.DetectionRule
	ch := changed{}
	err := s.store.Update(func(tx *store.Tx) error {
		out = contract.DetectionRule{}
		ch = changed{}
		now := s.now()
		rec, compiled, err := getDetectionRule(tx, ruleID)
		if err != nil {
			return err
		}
		if rec == nil || !inScope(tx, p, rec.Target, now) {
			return contract.Errorf(contract.ErrNotFound, "not found")
		}
		if rec.Owner != p.PrincipalID && p.Role != contract.RoleAdmin && !hasReleaseOthers(tx, p, rec.Target, now) {
			tx.Audit(contract.AuditEntry{Principal: p.PrincipalID, Operation: "detection_rule.revoke", Target: rec.Target, Subject: ruleID, Outcome: "denied", Code: string(contract.ErrOwnershipConflict)})
			return contract.Errorf(contract.ErrOwnershipConflict, "revoking another owner's detection rule requires action.release_others")
		}
		if rec.Status != "active" {
			return contract.Errorf(contract.ErrActionState, "detection rule is %s", rec.Status)
		}
		rec.Status = "revoked"
		rec.RevokedAt = &now
		rec.RevokedBy = p.PrincipalID
		rec.RevokeReason = truncate(reason, 256)
		if err := putDetectionRule(tx, rec, compiled); err != nil {
			return err
		}
		if _, err := s.bumpSet(tx, rec.Target, ch); err != nil {
			return err
		}
		out = viewDetectionRule(rec.DetectionRule, p)
		return tx.Audit(contract.AuditEntry{Principal: p.PrincipalID, Operation: "detection_rule.revoke", Target: rec.Target, Subject: ruleID, Outcome: "allowed", Reason: reason})
	})
	if err == nil {
		s.notify(ch)
	}
	return out, err
}

func (s *Service) releaseDetectionRulesForGrant(tx *store.Tx, g contract.Grant, target string, ch changed) error {
	now := s.now()
	var revoked []*detectionRuleRecord
	var matches []contract.CompiledMatch
	if err := tx.ForEach(bucketDetRulesActive, target+"\x00", "", func(k string, _ []byte) error {
		rec, compiled, err := getDetectionRule(tx, k[len(target)+1:])
		if err != nil || rec == nil {
			return err
		}
		if rec.GrantID == g.GrantID {
			revoked = append(revoked, rec)
			matches = append(matches, compiled)
		}
		return nil
	}); err != nil {
		return err
	}
	for i, rec := range revoked {
		rec.Status = "revoked"
		rec.RevokedAt = &now
		rec.RevokedBy = "platform"
		rec.RevokeReason = "grant revoked"
		if err := putDetectionRule(tx, rec, matches[i]); err != nil {
			return err
		}
	}
	if len(revoked) > 0 {
		_, err := s.bumpSet(tx, target, ch)
		return err
	}
	return nil
}

func (s *Service) activeDetectionRules(tx *store.Tx, target string, cfg contract.TargetConfig, now time.Time) ([]contract.CompiledDetectionRule, error) {
	var out []contract.CompiledDetectionRule
	err := tx.ForEach(bucketDetRulesActive, target+"\x00", "", func(k string, _ []byte) error {
		rec, compiled, err := getDetectionRule(tx, k[len(target)+1:])
		if err != nil || rec == nil || rec.Status != "active" {
			return err
		}
		owner, found, err := auth.Principal(tx, rec.Owner)
		if err != nil || !found || owner.Status != "active" {
			return err
		}
		g, found, err := auth.CurrentGrant(tx, rec.GrantID)
		if err != nil || !found || g.EffectiveAt(now) != nil || !g.CoversTarget(target) || !g.Has(contract.CapDetectionRuleManage) {
			return err
		}
		if compiled.Source != nil {
			trust := cfg.Trust()
			if compiled.Source.TrustRule != trust.RuleID || compiled.Source.TrustRevision != trust.Revision {
				return nil
			}
		}
		if compiled.Body != nil {
			insp := cfg.Inspection()
			if insp == nil || compiled.Body.MaxInspectBytes > insp.MaxInspectBytes {
				return nil
			}
		}
		extIDs := contract.ExternalFindingIDsOf(rec.ExternalFindings)
		if len(extIDs) == 0 && rec.ExternalFindingID != "" {
			extIDs = []string{rec.ExternalFindingID}
		}
		out = append(out, contract.CompiledDetectionRule{
			RuleID:             rec.RuleID,
			RuleName:           rec.RuleName,
			Target:             rec.Target,
			ExternalFindingID:  rec.ExternalFindingID,
			ExternalFindingIDs: extIDs,
			Severity:           rec.Severity,
			Class:              rec.Class,
			Match:              compiled,
		})
		return nil
	})
	if err != nil {
		return nil, err
	}
	sort.Slice(out, func(i, j int) bool { return out[i].RuleID < out[j].RuleID })
	return out, nil
}
