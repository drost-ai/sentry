package contract

import (
	"errors"
	"fmt"
	"regexp"
	"time"
)

// Formats for custom finding-linked detection rules.
const (
	FormatDetectionRuleRequest = "drost.sentry.detection-rule-request.v1"
	FormatDetectionRule        = "drost.sentry.detection-rule.v1"
)

var detectionRuleNameRE = regexp.MustCompile(`^[a-z][a-z0-9_.]{1,55}$`)

// ValidDetectionRuleName reports whether s is an allowed custom detection rule name.
// Prefixed with "custom.", the resulting incident signal rule_id always matches
// IncidentRevision's rule_id grammar (^[a-z][a-z0-9_.]{2,63}$).
func ValidDetectionRuleName(s string) bool { return detectionRuleNameRE.MatchString(s) }

// DetectionRuleRequest installs a bounded, finding-linked custom detection rule
// on a target under a standing grant carrying detection.rule_manage. Custom
// detection rules never block traffic; they evaluate in memory at the gateway
// and emit incidents/escalations on the platform when matched.
type DetectionRuleRequest struct {
	Format            string                    `json:"format" schema:"enum=drost.sentry.detection-rule-request.v1"`
	Target            string                    `json:"target" schema:"pattern=^[a-z0-9][a-z0-9-]{0,62}$"`
	GrantID           string                    `json:"grant_id" schema:"pattern=^gr_[a-z2-7]{26}$"`
	GrantRevision     int                       `json:"grant_revision" schema:"min=1"`
	RuleName          string                    `json:"rule_name" schema:"pattern=^[a-z][a-z0-9_.]{1,55}$"`
	ExternalFindingID string                    `json:"external_finding_id,omitempty" schema:"maxLength=128"`
	ProofDigest       string                    `json:"proof_digest,omitempty" schema:"pattern=^[0-9a-f]{64}$"`
	ExternalFindings  []ExternalFindingCitation `json:"external_findings,omitempty" schema:"maxItems=32"`
	Severity          string                    `json:"severity" schema:"enum=info|low|medium|high|critical"`
	Class             string                    `json:"class" schema:"enum=reconnaissance|attempt|consequence"`
	Predicate         RequestPredicate          `json:"predicate"`
	Reason            string                    `json:"reason" schema:"minLength=1;maxLength=1024"`
	IdempotencyKey    string                    `json:"idempotency_key" schema:"pattern=^[A-Za-z0-9._:-]{8,128}$"`
	AgentName         string                    `json:"agent_name" schema:"pattern=^[A-Za-z0-9._ -]{1,64}$"`
	AgentVersion      string                    `json:"agent_version" schema:"pattern=^[A-Za-z0-9._+-]{1,32}$"`
}

// ResolvedExternalFindings returns the canonical validated external finding
// citations carried on the detection rule request.
func (r *DetectionRuleRequest) ResolvedExternalFindings() ([]ExternalFindingCitation, error) {
	return NormalizeExternalFindings(r.ExternalFindingID, r.ProofDigest, r.ExternalFindings)
}

// Validate checks semantic constraints of a custom detection rule request.
func (r *DetectionRuleRequest) Validate() error {
	if !ValidDetectionRuleName(r.RuleName) {
		return fmt.Errorf("rule_name %q is not valid", r.RuleName)
	}
	if err := r.Predicate.Validate(); err != nil {
		return err
	}
	_, err := r.ResolvedExternalFindings()
	return err
}

// DetectionRule is a persisted custom detection rule record.
type DetectionRule struct {
	Format            string                    `json:"format" schema:"enum=drost.sentry.detection-rule.v1"`
	RuleID            string                    `json:"rule_id" schema:"pattern=^dr_[a-z2-7]{26}$"`
	Target            string                    `json:"target" schema:"pattern=^[a-z0-9][a-z0-9-]{0,62}$"`
	Owner             string                    `json:"owner" schema:"pattern=^pr_[a-z2-7]{26}$"`
	GrantID           string                    `json:"grant_id" schema:"pattern=^gr_[a-z2-7]{26}$"`
	GrantRevision     int                       `json:"grant_revision" schema:"min=1"`
	RuleName          string                    `json:"rule_name" schema:"pattern=^[a-z][a-z0-9_.]{1,55}$"`
	ExternalFindingID string                    `json:"external_finding_id,omitempty" schema:"maxLength=128"`
	ProofDigest       string                    `json:"proof_digest,omitempty" schema:"pattern=^[0-9a-f]{64}$"`
	ExternalFindings  []ExternalFindingCitation `json:"external_findings,omitempty" schema:"maxItems=32"`
	Severity          string                    `json:"severity" schema:"enum=info|low|medium|high|critical"`
	Class             string                    `json:"class" schema:"enum=reconnaissance|attempt|consequence"`
	Status            string                    `json:"status" schema:"enum=active|revoked"`
	Predicate         RequestPredicate          `json:"predicate"`
	Reason            string                    `json:"reason" schema:"maxLength=1024"`
	AgentName         string                    `json:"agent_name" schema:"maxLength=64"`
	AgentVersion      string                    `json:"agent_version" schema:"maxLength=32"`
	CreatedAt         time.Time                 `json:"created_at"`
	RevokedAt         *time.Time                `json:"revoked_at,omitempty"`
	RevokedBy         string                    `json:"revoked_by,omitempty" schema:"pattern=^pr_[a-z2-7]{26}$"`
	RevokeReason      string                    `json:"revoke_reason,omitempty" schema:"maxLength=256"`
}

// DetectionRuleList is a bounded list of custom detection rules.
type DetectionRuleList struct {
	Rules []DetectionRule `json:"rules" schema:"maxItems=200"`
}

// CompiledDetectionRule is the gateway-side form of an active custom detection
// rule distributed inside PolicySet.
type CompiledDetectionRule struct {
	RuleID             string        `json:"rule_id" schema:"pattern=^dr_[a-z2-7]{26}$"`
	RuleName           string        `json:"rule_name" schema:"pattern=^[a-z][a-z0-9_.]{1,55}$"`
	Target             string        `json:"target" schema:"pattern=^[a-z0-9][a-z0-9-]{0,62}$"`
	ExternalFindingID  string        `json:"external_finding_id,omitempty" schema:"maxLength=128"`
	ExternalFindingIDs []string      `json:"external_finding_ids,omitempty" schema:"maxItems=32;itemMaxLength=128"`
	Severity           string        `json:"severity" schema:"enum=info|low|medium|high|critical"`
	Class              string        `json:"class" schema:"enum=reconnaissance|attempt|consequence"`
	Match              CompiledMatch `json:"match"`
}

// Validate checks a compiled detection rule before gateway installation.
func (r *CompiledDetectionRule) Validate() error {
	if !ValidID("dr", r.RuleID) {
		return errors.New("compiled detection rule has invalid rule_id")
	}
	if !ValidDetectionRuleName(r.RuleName) {
		return errors.New("compiled detection rule has invalid rule_name")
	}
	if !ValidName(r.Target) {
		return errors.New("compiled detection rule has invalid target")
	}
	switch r.Severity {
	case "info", "low", "medium", "high", "critical":
	default:
		return fmt.Errorf("invalid detection severity %q", r.Severity)
	}
	switch r.Class {
	case ClassReconnaissance, ClassAttempt, ClassConsequence:
	default:
		return fmt.Errorf("invalid detection class %q", r.Class)
	}
	return r.Match.Validate()
}

// DetectionMatch records a custom detection rule that matched a request at the
// gateway. Detection rules never block traffic; they ensure hit-only capture
// and feed finding-linked signals into platform incident escalation.
type DetectionMatch struct {
	RuleID             string   `json:"rule_id" schema:"pattern=^dr_[a-z2-7]{26}$"`
	RuleName           string   `json:"rule_name" schema:"pattern=^[a-z][a-z0-9_.]{1,55}$"`
	ExternalFindingID  string   `json:"external_finding_id,omitempty" schema:"maxLength=128"`
	ExternalFindingIDs []string `json:"external_finding_ids,omitempty" schema:"maxItems=32;itemMaxLength=128"`
	Severity           string   `json:"severity" schema:"enum=info|low|medium|high|critical"`
	Class              string   `json:"class" schema:"enum=reconnaissance|attempt|consequence"`
	Indeterminate      bool     `json:"indeterminate"`
}
