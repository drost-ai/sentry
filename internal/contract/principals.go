package contract

import (
	"errors"
	"fmt"
	"time"
)

// Roles. A principal has exactly one role; the platform authorizes every
// route by role first and then by grant.
const (
	RoleAdmin    = "admin"
	RoleProducer = "producer"
	RoleExecutor = "executor"
	RoleReader   = "reader"
	RoleDefender = "defender"
	// RoleSensor (E05) submits sensor records for one target under its
	// registered sensor source; it cannot use the HTTP producer routes,
	// read evidence, assess or act.
	RoleSensor = "sensor"
)

// Roles lists all roles.
var Roles = []string{RoleAdmin, RoleProducer, RoleExecutor, RoleReader, RoleDefender, RoleCustodian, RoleSensor}

// Grant capabilities. Projected reads of observations, features, incidents
// and events are implied by any active grant on a target; everything else is
// listed explicitly.
const (
	CapRawRead          = "evidence.raw_read"
	CapAssessmentSubmit = "assessment.submit"
	CapActionPreview    = "action.preview"
	CapRequestDeny      = "action.gateway.request_deny"
	CapPolicyExemption  = "action.gateway.policy_exemption"
	CapReleaseOthers    = "action.release_others"
	// CapSourcePredicate and CapBodyPredicate (E02) are needed, in addition
	// to the action type's capability, to use a source or body clause.
	CapSourcePredicate = "action.predicate.source"
	CapBodyPredicate   = "action.predicate.body"
	// CapDetectionRuleManage allows managing target-scoped custom detection
	// rules; CapExternalProofCitation allows citing verified external finding
	// proofs when installing virtual patches.
	CapDetectionRuleManage   = "detection.rule_manage"
	CapExternalProofCitation = "action.citation.external_proof"
)

// GrantCapabilities lists valid capabilities.
var GrantCapabilities = []string{CapRawRead, CapAssessmentSubmit, CapActionPreview, CapRequestDeny, CapPolicyExemption, CapReleaseOthers, CapSourcePredicate, CapBodyPredicate, CapDetectionRuleManage, CapExternalProofCitation, CapRetentionAdminister, CapEvidenceHold, CapIncidentClose}

// readerCapabilities may be granted to reader principals; defender
// principals may hold any capability.
var readerCapabilities = map[string]bool{CapRawRead: true}

// custodianCapabilities are the only capabilities of custodian principals
// (E03); retention administration is a custodian's alone, so it stays
// separate from raw reads and agent actions. Defenders may also hold
// evidence.
var custodianCapabilities = map[string]bool{CapRetentionAdminister: true, CapEvidenceHold: true, CapIncidentClose: true}

// Principal is an authenticated identity. Tokens are never stored or
// returned after creation; only a non-secret hint is kept.
type Principal struct {
	PrincipalID string `json:"principal_id" schema:"pattern=^pr_[a-z2-7]{26}$"`
	Name        string `json:"name" schema:"pattern=^[a-z0-9][a-z0-9-]{0,62}$"`
	Role        string `json:"role" schema:"enum=admin|producer|executor|reader|defender|custodian|sensor"`
	Target      string `json:"target,omitempty" schema:"pattern=^[a-z0-9][a-z0-9-]{0,62}$"`
	Producer    string `json:"producer,omitempty" schema:"pattern=^[a-z0-9][a-z0-9-]{0,62}$"`
	Status      string `json:"status" schema:"enum=active|revoked"`
	// TokenHint is the token's prefix and last four characters, or four
	// asterisks for the admin credential, whose token the platform never
	// stores (E04: the pattern now admits that masked form).
	TokenHint  string     `json:"token_hint" schema:"pattern=^sst_[a-z]{2,10}_([A-Za-z0-9_-]{4}|[*]{4})$"`
	CreatedAt  time.Time  `json:"created_at"`
	RotatedAt  *time.Time `json:"rotated_at,omitempty"`
	RevokedAt  *time.Time `json:"revoked_at,omitempty"`
	Credential int        `json:"credential_generation" schema:"min=1"`
}

// CreatePrincipalRequest is an admin request to create a machine principal.
// Producer and executor principals are bound to exactly one target (and
// producers to one producer name). Additional admins cannot be created
// through the API in E01; the single admin is bootstrapped out of band.
type CreatePrincipalRequest struct {
	Name     string `json:"name" schema:"pattern=^[a-z0-9][a-z0-9-]{0,62}$"`
	Role     string `json:"role" schema:"enum=producer|executor|reader|defender|custodian|sensor"`
	Target   string `json:"target,omitempty" schema:"pattern=^[a-z0-9][a-z0-9-]{0,62}$"`
	Producer string `json:"producer,omitempty" schema:"pattern=^[a-z0-9][a-z0-9-]{0,62}$"`
}

// Validate performs cross-field checks.
func (r *CreatePrincipalRequest) Validate() error {
	switch r.Role {
	case RoleProducer, RoleSensor:
		if r.Target == "" || r.Producer == "" {
			return errors.New("producer and sensor principals require target and producer")
		}
	case RoleExecutor:
		if r.Target == "" || r.Producer != "" {
			return errors.New("executor principals require target and no producer")
		}
	case RoleReader, RoleDefender, RoleCustodian:
		if r.Target != "" || r.Producer != "" {
			return errors.New("reader, defender and custodian scope comes from grants, not the principal")
		}
	}
	return nil
}

// IssuedCredential returns a newly minted token exactly once.
type IssuedCredential struct {
	Principal Principal `json:"principal"`
	Token     string    `json:"token" schema:"pattern=^sst_[a-z]{2,10}_[A-Za-z0-9_-]{43}$"`
	Notice    string    `json:"notice" schema:"maxLength=256"`
}

// CredentialNotice accompanies every issued token.
const CredentialNotice = "This token is shown once. Store it in an owner-only file; the platform keeps only its SHA-256 digest."

// GrantConstraints bound what a grant's holder may do.
// MinEvidenceDurability "remote_committed" requires remotely archived
// evidence; E01 has no archive, so such a grant can never act (it is the
// honest denial path for archive-requiring delegation).
type GrantConstraints struct {
	MaxDurationSeconds     int     `json:"max_duration_seconds" schema:"min=1;max=86400"`
	MaxConcurrentActions   int     `json:"max_concurrent_actions" schema:"min=0;max=64"`
	MaxActionsPerHour      int     `json:"max_actions_per_hour" schema:"min=0;max=1000"`
	MaxImpactFraction      float64 `json:"max_impact_fraction"`
	MaxBenignLabelMatches  int     `json:"max_benign_label_matches" schema:"min=0;max=1000"`
	OnInsufficientBaseline string  `json:"on_insufficient_baseline" schema:"enum=deny|allow"`
	MinEvidenceDurability  string  `json:"min_evidence_durability" schema:"enum=local_durable|remote_committed"`
	MaxEvidenceAgeSeconds  int     `json:"max_evidence_age_seconds" schema:"min=1;max=604800"`
	MaxPredicateConditions int     `json:"max_predicate_conditions" schema:"min=1;max=16"`
	// MinEvidenceFinality (E02) is final (the default and E01 behavior) or
	// open: citing an open-stage record or a segment of an unfinished
	// transaction needs open. Open evidence is semantically partial; this is
	// independent of archival assurance.
	MinEvidenceFinality string `json:"min_evidence_finality,omitempty" schema:"enum=final|open"`
	// MaxBodyInspectBytes (E02) bounds the body clause's max_inspect_bytes;
	// absent or zero means body clauses are not allowed under this grant.
	MaxBodyInspectBytes int64 `json:"max_body_inspect_bytes,omitempty" schema:"min=0;max=1048576"`
	// E03 custody conditions (docs/e03-custody-contract.md section 9).
	// Absent, each keeps the E01/E02 meaning. They are independent of any
	// assessment's confidence.
	//
	// MaxArchivePendingSeconds: under local_durable, every cited record
	// still pending or overdue must have waited for archive commitment no
	// longer than this; active controls are withdrawn when it elapses.
	MaxArchivePendingSeconds int `json:"max_archive_pending_seconds,omitempty" schema:"min=1;max=604800"`
	// AllowArchiveOverdue false refuses citing overdue evidence (absent:
	// true).
	AllowArchiveOverdue *bool `json:"allow_archive_overdue,omitempty"`
	// RequireCompleteCapture: every cited record must be a complete
	// capture.
	RequireCompleteCapture bool `json:"require_complete_capture,omitempty"`
}

// OverdueAllowed reports whether overdue evidence may be cited.
func (c GrantConstraints) OverdueAllowed() bool {
	return c.AllowArchiveOverdue == nil || *c.AllowArchiveOverdue
}

// Finality returns the evidence finality the grant requires.
func (c GrantConstraints) Finality() string {
	if c.MinEvidenceFinality == "" {
		return "final"
	}
	return c.MinEvidenceFinality
}

// Validate checks numeric ranges JSON Schema integers cannot express.
func (c GrantConstraints) Validate() error {
	if c.MaxImpactFraction < 0 || c.MaxImpactFraction > 1 {
		return errors.New("max_impact_fraction must be within [0, 1]")
	}
	return nil
}

// GrantSpec is the authority an admin delegates.
type GrantSpec struct {
	Principal    string           `json:"principal" schema:"pattern=^pr_[a-z2-7]{26}$"`
	Targets      []string         `json:"targets" schema:"minItems=1;maxItems=16;itemPattern=^[a-z0-9][a-z0-9-]{0,62}$"`
	Capabilities []string         `json:"capabilities,omitempty" schema:"maxItems=12;itemPattern=^[a-z][a-z._]{2,63}$"`
	Modes        []string         `json:"modes,omitempty" schema:"maxItems=2;itemPattern=^(simulate|enforce)$"`
	Constraints  GrantConstraints `json:"constraints"`
	ValidFrom    *time.Time       `json:"valid_from,omitempty"`
	ValidUntil   *time.Time       `json:"valid_until,omitempty"`
	Note         string           `json:"note,omitempty" schema:"maxLength=256"`
}

// Validate performs semantic checks of a grant specification. role is the
// grantee's role.
func (g *GrantSpec) Validate(role string) error {
	if role != RoleReader && role != RoleDefender && role != RoleCustodian {
		return fmt.Errorf("grants apply to reader, defender and custodian principals, not %s", role)
	}
	if err := g.Constraints.Validate(); err != nil {
		return err
	}
	if err := uniqueStrings("targets", g.Targets); err != nil {
		return err
	}
	if err := uniqueStrings("capabilities", g.Capabilities); err != nil {
		return err
	}
	if err := uniqueStrings("modes", g.Modes); err != nil {
		return err
	}
	for _, c := range g.Capabilities {
		if !contains(GrantCapabilities, c) {
			return fmt.Errorf("unknown capability %q", c)
		}
		if role == RoleReader && !readerCapabilities[c] {
			return fmt.Errorf("reader principals cannot hold %s", c)
		}
		if role == RoleCustodian && !custodianCapabilities[c] {
			return fmt.Errorf("custodian principals cannot hold %s", c)
		}
		if role == RoleDefender && c == CapRetentionAdminister {
			return fmt.Errorf("retention administration belongs to custodian principals")
		}
	}
	actions := contains(g.Capabilities, CapRequestDeny) || contains(g.Capabilities, CapPolicyExemption)
	rules := contains(g.Capabilities, CapDetectionRuleManage)
	if (contains(g.Capabilities, CapSourcePredicate) || contains(g.Capabilities, CapBodyPredicate)) && !actions && !rules {
		return errors.New("predicate capabilities require an action or detection rule capability")
	}
	if contains(g.Capabilities, CapExternalProofCitation) && !actions {
		return errors.New("action.citation.external_proof requires an action capability")
	}
	if contains(g.Capabilities, CapBodyPredicate) && g.Constraints.MaxBodyInspectBytes < 1 {
		return errors.New("action.predicate.body requires constraints.max_body_inspect_bytes")
	}
	if actions && len(g.Modes) == 0 {
		return errors.New("action capabilities require at least one mode")
	}
	if !actions && len(g.Modes) > 0 {
		return errors.New("modes require an action capability")
	}
	if g.ValidFrom != nil && g.ValidUntil != nil && !g.ValidUntil.After(*g.ValidFrom) {
		return errors.New("valid_until must be after valid_from")
	}
	return nil
}

// Grant is one immutable revision of a standing delegated grant.
type Grant struct {
	GrantID   string     `json:"grant_id" schema:"pattern=^gr_[a-z2-7]{26}$"`
	Revision  int        `json:"revision" schema:"min=1"`
	Status    string     `json:"status" schema:"enum=active|revoked|superseded"`
	IssuedBy  string     `json:"issued_by" schema:"pattern=^pr_[a-z2-7]{26}$"`
	IssuedAt  time.Time  `json:"issued_at"`
	RevokedAt *time.Time `json:"revoked_at,omitempty"`
	Reason    string     `json:"reason,omitempty" schema:"maxLength=256"`
	GrantSpec
}

// Has reports whether the grant includes capability c.
func (g *Grant) Has(c string) bool { return contains(g.Capabilities, c) }

// CoversTarget reports whether the grant includes target.
func (g *Grant) CoversTarget(target string) bool { return contains(g.Targets, target) }

// AllowsMode reports whether the grant allows mode.
func (g *Grant) AllowsMode(mode string) bool { return contains(g.Modes, mode) }

// EffectiveAt reports whether the grant revision is usable at t.
func (g *Grant) EffectiveAt(t time.Time) error {
	switch {
	case g.Status == "revoked":
		return Errorf(ErrGrantRevoked, "grant %s revision %d is revoked", g.GrantID, g.Revision)
	case g.Status == "superseded":
		return Errorf(ErrGrantMismatch, "grant %s revision %d has been superseded", g.GrantID, g.Revision)
	case g.ValidFrom != nil && t.Before(*g.ValidFrom):
		return Errorf(ErrGrantExpired, "grant %s is not yet valid", g.GrantID)
	case g.ValidUntil != nil && !t.Before(*g.ValidUntil):
		return Errorf(ErrGrantExpired, "grant %s has expired", g.GrantID)
	}
	return nil
}

// RevokeRequest carries an audited reason.
type RevokeRequest struct {
	Reason string `json:"reason" schema:"minLength=1;maxLength=256"`
}

// Whoami describes the caller.
type Whoami struct {
	Principal Principal `json:"principal"`
	Grants    []Grant   `json:"grants" schema:"maxItems=64"`
}

func uniqueStrings(field string, values []string) error {
	seen := map[string]bool{}
	for _, v := range values {
		if seen[v] {
			return fmt.Errorf("%s contains duplicate %q", field, v)
		}
		seen[v] = true
	}
	return nil
}

func contains(values []string, v string) bool {
	for _, x := range values {
		if x == v {
			return true
		}
	}
	return false
}
