package contract

import (
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"strings"
	"time"
)

// Formats for action documents.
const (
	FormatActionRequest   = "drost.sentry.action-request.v1"
	FormatActionRequestV2 = "drost.sentry.action-request.v2"
	FormatAction          = "drost.sentry.action.v1"
	FormatImpactPreview   = "drost.sentry.impact-preview.v1"
	FormatGatewayPolicy   = "drost.sentry.gateway-policy.v1"
	FormatPolicySet       = "drost.sentry.policy-set.v1"
	FormatExecutorAck     = "drost.sentry.executor-ack.v1"
	FormatExecutorAckV2   = "drost.sentry.executor-ack.v2"
	FormatVerification    = "drost.sentry.verification.v1"
	PolicyLanguageVersion = "drost.sentry.metadata-predicate.v1"
	// PolicyLanguageV2 adds source and body clauses. Policies without them
	// keep PolicyLanguageVersion so E01 gateways still install them.
	PolicyLanguageV2 = "drost.sentry.request-predicate.v2"
	// PolicyLanguageV3 adds a path compared without regard to the case of
	// ASCII letters (PathMatch.ASCIICaseInsensitive). It is a language of its
	// own, and used only by a policy with such a path: a gateway that does not
	// know it rejects the policy, where one that read the path as it reads any
	// other would enforce less than was asked and say nothing.
	PolicyLanguageV3 = "drost.sentry.request-predicate.v3"
)

// Action types implemented in E01. Any other type is rejected; body-content
// patches and workload containment are reported unavailable.
const (
	ActionRequestDeny     = "gateway.request_deny"
	ActionPolicyExemption = "gateway.policy_exemption"
)

// ActionTypes lists implemented action types.
var ActionTypes = []string{ActionRequestDeny, ActionPolicyExemption}

// Modes.
const (
	ModeSimulate = "simulate"
	ModeEnforce  = "enforce"
)

// Action states. Transitions are append-only events; not every state is
// reached by every action.
const (
	StateRequested          = "requested"
	StateDenied             = "denied"
	StateAuthorized         = "authorized"
	StateDispatched         = "dispatched"
	StateApplied            = "applied"
	StateVerified           = "verified"
	StateVerificationFailed = "verification_failed"
	StateFailed             = "failed"
	StateOutcomeUnknown     = "outcome_unknown"
	StateExpired            = "expired"
	StateRevoking           = "revoking"
	StateReverted           = "reverted"
	StateSuperseded         = "superseded"
)

// transitions is the action state machine.
var transitions = map[string][]string{
	StateRequested:      {StateDenied, StateAuthorized},
	StateAuthorized:     {StateDispatched, StateRevoking, StateExpired, StateSuperseded},
	StateDispatched:     {StateApplied, StateFailed, StateOutcomeUnknown, StateRevoking, StateExpired, StateSuperseded},
	StateOutcomeUnknown: {StateApplied, StateFailed, StateRevoking, StateExpired},
	// Under gateway membership an applied control returns to dispatched
	// when the membership gains an executor that has not acknowledged it.
	// A verified or verification-failed control returns to applied when
	// the scope its verification observed is no longer current (ED-19).
	StateApplied:            {StateVerified, StateVerificationFailed, StateRevoking, StateExpired, StateSuperseded, StateDispatched},
	StateVerified:           {StateVerificationFailed, StateRevoking, StateExpired, StateSuperseded, StateDispatched, StateApplied},
	StateVerificationFailed: {StateVerified, StateRevoking, StateExpired, StateSuperseded, StateDispatched, StateApplied},
	StateRevoking:           {StateReverted, StateExpired},
	StateFailed:             {},
	StateDenied:             {},
	StateExpired:            {},
	StateReverted:           {},
	StateSuperseded:         {},
}

// CanTransition reports whether from -> to is a legal action transition.
func CanTransition(from, to string) bool {
	for _, next := range transitions[from] {
		if next == to {
			return true
		}
	}
	return false
}

// ActiveStates are states whose policy is part of the desired policy set.
var ActiveStates = []string{StateAuthorized, StateDispatched, StateOutcomeUnknown, StateApplied, StateVerified, StateVerificationFailed}

// IsActiveState reports whether an action in state s holds an installed or
// installable control.
func IsActiveState(s string) bool { return contains(ActiveStates, s) }

// KnownState reports whether s is a state of the action state machine.
func KnownState(s string) bool {
	_, ok := transitions[s]
	return ok
}

// IsTerminalState reports whether s has no outgoing transitions.
func IsTerminalState(s string) bool { return len(transitions[s]) == 0 && s != "" }

// Predicate vocabulary bounds.
const (
	MaxMethods        = 8
	MaxFieldConds     = 8
	MaxLiteralLength  = 256
	MaxReasonLength   = 1024
	MaxCitations      = 32
	MinDurationSecond = 10
)

var (
	methodRE       = regexp.MustCompile(`^[A-Z]{1,16}$`)
	headerNameRE   = regexp.MustCompile(`^[a-z0-9!#$%&'*+.^_|~-]{1,64}$`)
	queryNameRE    = regexp.MustCompile(`^[A-Za-z0-9._~\[\]-]{1,64}$`)
	printableASCII = regexp.MustCompile(`^[\x20-\x7e]*$`)
)

// RouteSelector picks the path scope of a predicate: an approved route ID
// from target configuration, the exact canonical path behind an opaque
// path handle from request features, or (v2) a canonical path selector.
// Exactly one must be set, or neither for a method/header/query-only predicate.
type RouteSelector struct {
	RouteID    string     `json:"route_id,omitempty" schema:"pattern=^[a-z0-9][a-z0-9-]{0,62}$"`
	PathHandle string     `json:"path_handle,omitempty" schema:"pattern=^mh_[a-z2-7]{26}$"`
	Path       *PathMatch `json:"path,omitempty"`
}

// FieldCondition matches a header or query parameter. "present" and "absent"
// need only the name; "equals" and "not_equals" need exactly one of a literal
// value or an opaque value handle obtained from request features; "contains",
// "regex" and "not_regex" (v2) take a bounded printable ASCII literal or RE2
// pattern. Negated operators ("not_equals", "not_regex") evaluate with
// all-occurrences allowlist semantics when the field is present: the condition
// matches (denies) if any occurrence of the named field fails to conform
// ("not_regex" is always anchored to the entire field value \A(?:...)\z).
// "longer_than" takes a decimal number of bytes and matches if any occurrence
// of the field is longer: a length limit costs no pattern instructions.
type FieldCondition struct {
	Name            string `json:"name" schema:"pattern=^[A-Za-z0-9!#$%&'*+.^_|~\\[\\]-]{1,64}$"`
	Op              string `json:"op" schema:"enum=present|absent|equals|not_equals|contains|regex|not_regex|longer_than"`
	Value           string `json:"value,omitempty" schema:"maxLength=256"`
	ValueHandle     string `json:"value_handle,omitempty" schema:"pattern=^mh_[a-z2-7]{26}$"`
	CaseInsensitive bool   `json:"ascii_case_insensitive,omitempty"`
}

// RequestPredicate is the bounded match language. With only methods, route,
// headers and query it is drost.sentry.metadata-predicate.v1: all present
// clauses must match (AND); methods match if the request method is any listed
// method; a header or query "equals" clause matches if any occurrence of that
// name equals the value. Request-predicate v2 (action-request v2 only) adds
// the source clause (qualified client network sources) and the body clause
// (bounded payload inspection), each behind its own capability. Code, remote
// lookups and backtracking patterns are not part of either language.
type RequestPredicate struct {
	Methods []string         `json:"methods,omitempty" schema:"maxItems=8;itemPattern=^[A-Z]{1,16}$"`
	Route   *RouteSelector   `json:"route,omitempty"`
	Headers []FieldCondition `json:"headers,omitempty" schema:"maxItems=8"`
	Query   []FieldCondition `json:"query,omitempty" schema:"maxItems=8"`
	Source  *SourceClause    `json:"source,omitempty"`
	Body    *BodyClause      `json:"body,omitempty"`
}

// Conditions counts predicate clauses for grant limits.
func (p *RequestPredicate) Conditions() int {
	n := len(p.Headers) + len(p.Query)
	if len(p.Methods) > 0 {
		n++
	}
	if p.Route != nil {
		n++
	}
	if p.Source != nil {
		n++
	}
	if p.Body != nil {
		n += len(p.Body.Literals) + len(p.Body.Multipart) + len(p.Body.JSON) + len(p.Body.Form)
		if p.Body.Pattern != "" {
			n++
		}
	}
	return n
}

// UsesV2 reports whether the predicate needs request-predicate v2.
func (p *RequestPredicate) UsesV2() bool {
	if p.Source != nil || p.Body != nil {
		return true
	}
	if p.Route != nil && p.Route.Path != nil {
		return true
	}
	for _, list := range [][]FieldCondition{p.Headers, p.Query} {
		for _, c := range list {
			if c.Op == "absent" || c.Op == "not_equals" || c.Op == "contains" || c.Op == "regex" || c.Op == "not_regex" || c.Op == "longer_than" {
				return true
			}
		}
	}
	return false
}

// Validate checks predicate structure. A predicate must constrain at least
// one dimension; an empty predicate (match everything) is rejected.
func (p *RequestPredicate) Validate() error {
	if p.Conditions() == 0 {
		return errors.New("predicate must contain at least one clause")
	}
	if err := uniqueStrings("methods", p.Methods); err != nil {
		return err
	}
	for _, m := range p.Methods {
		if !methodRE.MatchString(m) {
			return fmt.Errorf("method %q is not an uppercase token", m)
		}
	}
	if p.Route != nil {
		set := 0
		if p.Route.RouteID != "" {
			set++
		}
		if p.Route.PathHandle != "" {
			set++
		}
		if p.Route.Path != nil {
			set++
		}
		if set != 1 {
			return errors.New("route selector needs exactly one of route_id, path_handle or path")
		}
		if p.Route.Path != nil {
			if p.Route.Path.Op != "exact" && p.Route.Path.Op != "prefix" {
				return fmt.Errorf("route path op %q must be exact or prefix", p.Route.Path.Op)
			}
			r := CanonicalPath(p.Route.Path.Value)
			if !r.Determinate || r.Canonical != p.Route.Path.Value {
				return errors.New("route path value must be a canonical path")
			}
			if p.Route.Path.Op == "prefix" && !strings.HasSuffix(p.Route.Path.Value, "/") {
				return errors.New("route prefix path must end with /")
			}
		}
	}
	if err := validateConditions("header", p.Headers, func(n string) bool { return headerNameRE.MatchString(n) }); err != nil {
		return err
	}
	if err := validateConditions("query", p.Query, func(n string) bool { return queryNameRE.MatchString(n) }); err != nil {
		return err
	}
	if p.Source != nil {
		if err := p.Source.Validate(); err != nil {
			return err
		}
	}
	if p.Body != nil {
		if err := p.Body.Validate(); err != nil {
			return err
		}
	}
	return nil
}

func validateConditions(kind string, conds []FieldCondition, validName func(string) bool) error {
	seen := map[string]bool{}
	for _, c := range conds {
		name := c.Name
		if kind == "header" {
			name = strings.ToLower(name)
			if c.Name != name {
				return fmt.Errorf("header name %q must be lowercase", c.Name)
			}
		}
		if !validName(name) {
			return fmt.Errorf("%s name %q is not permitted", kind, c.Name)
		}
		ci := "0"
		if c.CaseInsensitive {
			ci = "1"
		}
		key := name + "\x00" + c.Op + "\x00" + c.Value + "\x00" + c.ValueHandle + "\x00" + ci
		if seen[key] {
			return fmt.Errorf("duplicate %s condition on %q", kind, c.Name)
		}
		seen[key] = true
		switch c.Op {
		case "present", "absent":
			if c.Value != "" || c.ValueHandle != "" || c.CaseInsensitive {
				return fmt.Errorf("%s %s condition on %q takes no value", kind, c.Op, c.Name)
			}
		case "equals", "not_equals":
			if c.CaseInsensitive {
				return fmt.Errorf("%s %s condition on %q does not support ascii_case_insensitive", kind, c.Op, c.Name)
			}
			if (c.Value == "") == (c.ValueHandle == "") {
				return fmt.Errorf("%s %s condition on %q needs exactly one of value or value_handle", kind, c.Op, c.Name)
			}
			if len(c.Value) > MaxLiteralLength || !printableASCII.MatchString(c.Value) {
				return fmt.Errorf("%s literal for %q must be printable ASCII up to %d bytes", kind, c.Name, MaxLiteralLength)
			}
		case "contains":
			if c.ValueHandle != "" || c.Value == "" {
				return fmt.Errorf("%s contains condition on %q requires value and no value_handle", kind, c.Name)
			}
			if len(c.Value) > MaxLiteralLength || !printableASCII.MatchString(c.Value) {
				return fmt.Errorf("%s contains value for %q must be printable ASCII up to %d bytes", kind, c.Name, MaxLiteralLength)
			}
		case "regex", "not_regex":
			if c.ValueHandle != "" || c.Value == "" {
				return fmt.Errorf("%s %s condition on %q requires value and no value_handle", kind, c.Op, c.Name)
			}
			if !printableASCII.MatchString(c.Value) {
				return fmt.Errorf("%s %s pattern for %q must be printable ASCII", kind, c.Op, c.Name)
			}
			if err := CheckBodyPattern(c.Value, c.CaseInsensitive, 4096); err != nil {
				return fmt.Errorf("%s %s for %q: %w", kind, c.Op, c.Name, err)
			}
		case "longer_than":
			if c.ValueHandle != "" || c.CaseInsensitive {
				return fmt.Errorf("%s longer_than condition on %q takes a value only", kind, c.Name)
			}
			if _, err := ParseLengthBound(c.Value); err != nil {
				return fmt.Errorf("%s longer_than condition on %q: %w", kind, c.Name, err)
			}
		default:
			return fmt.Errorf("unknown %s operator %q", kind, c.Op)
		}
	}
	return nil
}

var proofDigestRE = regexp.MustCompile(`^[0-9a-f]{64}$`)

// ExternalFindingCitation binds an external finding identifier to the SHA-256
// digest of its machine-readable proof record.
type ExternalFindingCitation struct {
	ExternalFindingID string `json:"external_finding_id" schema:"minLength=1;maxLength=128"`
	ProofDigest       string `json:"proof_digest" schema:"pattern=^[0-9a-f]{64}$"`
}

// NormalizeExternalFindings validates and merges singular (primaryID,
// primaryDigest) and plural external_findings citations into a canonical,
// deduplicated list preserving caller order.
func NormalizeExternalFindings(primaryID, primaryDigest string, list []ExternalFindingCitation) ([]ExternalFindingCitation, error) {
	if (primaryID == "") != (primaryDigest == "") {
		return nil, errors.New("external_finding_id and proof_digest must be given together")
	}
	if len(list) > 32 {
		return nil, errors.New("external_findings allows at most 32 entries")
	}
	var out []ExternalFindingCitation
	seen := make(map[string]string, len(list)+1)
	add := func(id, digest string) error {
		if id == "" || len(id) > 128 {
			return errors.New("external_finding_id must be 1 to 128 bytes")
		}
		if !proofDigestRE.MatchString(digest) {
			return fmt.Errorf("proof_digest for %q must be 64 lowercase hex characters", id)
		}
		if prev, ok := seen[id]; ok {
			if prev != digest {
				return fmt.Errorf("conflicting proof_digest values for external_finding_id %q", id)
			}
			return nil
		}
		seen[id] = digest
		out = append(out, ExternalFindingCitation{ExternalFindingID: id, ProofDigest: digest})
		return nil
	}
	if primaryID != "" && len(list) == 0 {
		if err := add(primaryID, primaryDigest); err != nil {
			return nil, err
		}
		return out, nil
	}
	for _, item := range list {
		if err := add(item.ExternalFindingID, item.ProofDigest); err != nil {
			return nil, err
		}
	}
	if primaryID != "" {
		if prev, ok := seen[primaryID]; ok {
			if prev != primaryDigest {
				return nil, fmt.Errorf("conflicting proof_digest values for external_finding_id %q", primaryID)
			}
		} else {
			if len(out) >= 32 {
				return nil, errors.New("external_findings allows at most 32 entries")
			}
			out = append([]ExternalFindingCitation{{ExternalFindingID: primaryID, ProofDigest: primaryDigest}}, out...)
		}
	}
	return out, nil
}

// ExternalFindingIDsOf extracts the ordered finding IDs from citations.
func ExternalFindingIDsOf(list []ExternalFindingCitation) []string {
	if len(list) == 0 {
		return nil
	}
	ids := make([]string, len(list))
	for i, c := range list {
		ids[i] = c.ExternalFindingID
	}
	return ids
}

// Citations bind an action or assessment to platform evidence, or (for v2
// actions under action.citation.external_proof) to one or more external
// finding proofs covered by the control.
type Citations struct {
	IncidentID        string                    `json:"incident_id,omitempty" schema:"pattern=^in_[a-z2-7]{26}$"`
	IncidentRevision  int                       `json:"incident_revision,omitempty" schema:"min=1"`
	EvidenceIDs       []string                  `json:"evidence_ids,omitempty" schema:"maxItems=32;itemPattern=^ev1_[0-9a-f]{32}$"`
	ExternalFindingID string                    `json:"external_finding_id,omitempty" schema:"maxLength=128"`
	ProofDigest       string                    `json:"proof_digest,omitempty" schema:"pattern=^[0-9a-f]{64}$"`
	ExternalFindings  []ExternalFindingCitation `json:"external_findings,omitempty" schema:"maxItems=32"`
}

// ResolvedExternalFindings returns the validated canonical list of external
// finding citations carried on c.
func (c *Citations) ResolvedExternalFindings() ([]ExternalFindingCitation, error) {
	return NormalizeExternalFindings(c.ExternalFindingID, c.ProofDigest, c.ExternalFindings)
}

// ExemptionSpec carves an owned exception out of one specific Sentry deny
// action's policy. It never affects any other policy or downstream control.
type ExemptionSpec struct {
	DenyActionID string           `json:"deny_action_id" schema:"pattern=^ac_[a-z2-7]{26}$"`
	Predicate    RequestPredicate `json:"predicate"`
}

// ActionRequest is a typed defender decision submitted under a standing
// grant. The reason is the client's claim and is recorded verbatim; it never
// authorizes anything by itself.
//
// This unified type carries both formats. v1 is validated against the frozen
// E01 schema (internal/contract/v1) and admits metadata predicates only; v2
// admits the request-predicate v2 source and body clauses.
type ActionRequest struct {
	Format             string            `json:"format" schema:"enum=drost.sentry.action-request.v1|drost.sentry.action-request.v2"`
	Type               string            `json:"type" schema:"enum=gateway.request_deny|gateway.policy_exemption"`
	Target             string            `json:"target" schema:"pattern=^[a-z0-9][a-z0-9-]{0,62}$"`
	Mode               string            `json:"mode" schema:"enum=simulate|enforce"`
	DurationSeconds    int               `json:"duration_seconds" schema:"min=10;max=86400"`
	GrantID            string            `json:"grant_id" schema:"pattern=^gr_[a-z2-7]{26}$"`
	GrantRevision      int               `json:"grant_revision" schema:"min=1"`
	PreviewID          string            `json:"preview_id" schema:"pattern=^ip_[a-z2-7]{26}$"`
	Citations          Citations         `json:"citations"`
	Reason             string            `json:"reason" schema:"minLength=1;maxLength=1024"`
	IdempotencyKey     string            `json:"idempotency_key" schema:"pattern=^[A-Za-z0-9._:-]{8,128}$"`
	Renews             string            `json:"renews,omitempty" schema:"pattern=^ac_[a-z2-7]{26}$"`
	Deny               *RequestPredicate `json:"deny,omitempty"`
	Exemption          *ExemptionSpec    `json:"exemption,omitempty"`
	AgentName          string            `json:"agent_name" schema:"pattern=^[A-Za-z0-9._ -]{1,64}$"`
	AgentVersion       string            `json:"agent_version" schema:"pattern=^[A-Za-z0-9._+-]{1,32}$"`
	ExternalFindingID  string            `json:"external_finding_id,omitempty" schema:"maxLength=128"`
	ExternalFindingIDs []string          `json:"external_finding_ids,omitempty" schema:"maxItems=32;itemMaxLength=128"`
	LoopRunID          string            `json:"loop_run_id,omitempty" schema:"maxLength=128"`
}

// Validate performs cross-field checks of the variant structure.
func (r *ActionRequest) Validate() error {
	if r.Format != FormatActionRequestV2 {
		if p := r.Predicate(); p != nil && p.UsesV2() {
			return errors.New("source, body, path and substring/regex clauses require action-request v2")
		}
		if r.Citations.ExternalFindingID != "" || r.Citations.ProofDigest != "" || len(r.Citations.ExternalFindings) > 0 || r.ExternalFindingID != "" || len(r.ExternalFindingIDs) > 0 || r.LoopRunID != "" {
			return errors.New("external finding metadata and citations require action-request v2")
		}
	}
	switch r.Type {
	case ActionRequestDeny:
		if r.Deny == nil || r.Exemption != nil {
			return errors.New("gateway.request_deny carries exactly the deny predicate")
		}
		if err := r.Deny.Validate(); err != nil {
			return err
		}
	case ActionPolicyExemption:
		if r.Exemption == nil || r.Deny != nil {
			return errors.New("gateway.policy_exemption carries exactly the exemption section")
		}
		if err := r.Exemption.Predicate.Validate(); err != nil {
			return err
		}
	default:
		return fmt.Errorf("unknown action type %q", r.Type)
	}
	if (r.Citations.IncidentID == "") != (r.Citations.IncidentRevision == 0) {
		return errors.New("citations.incident_id and incident_revision must be given together")
	}
	extFindings, err := r.Citations.ResolvedExternalFindings()
	if err != nil {
		return fmt.Errorf("citations: %w", err)
	}
	if len(r.Citations.EvidenceIDs) == 0 && len(extFindings) == 0 {
		return errors.New("citations require at least one evidence_id or external finding with proof_digest")
	}
	if len(r.Citations.EvidenceIDs) == 0 && r.Citations.IncidentID != "" {
		return errors.New("citing an incident requires at least one evidence_id")
	}
	if err := uniqueStrings("external_finding_ids", r.ExternalFindingIDs); err != nil {
		return err
	}
	return uniqueStrings("citations.evidence_ids", r.Citations.EvidenceIDs)
}

// Predicate returns the predicate the request carries.
func (r *ActionRequest) Predicate() *RequestPredicate {
	if r.Deny != nil {
		return r.Deny
	}
	if r.Exemption != nil {
		return &r.Exemption.Predicate
	}
	return nil
}

// PreviewRequest asks the platform to compute impact for a proposed
// predicate. It has no side effects on traffic. Source and body clauses need
// the same capabilities to preview as to act.
type PreviewRequest struct {
	Type      string            `json:"type" schema:"enum=gateway.request_deny|gateway.policy_exemption"`
	Target    string            `json:"target" schema:"pattern=^[a-z0-9][a-z0-9-]{0,62}$"`
	Deny      *RequestPredicate `json:"deny,omitempty"`
	Exemption *ExemptionSpec    `json:"exemption,omitempty"`
}

// Validate mirrors ActionRequest variant checks.
func (r *PreviewRequest) Validate() error {
	a := ActionRequest{Format: FormatActionRequestV2, Type: r.Type, Deny: r.Deny, Exemption: r.Exemption, Citations: Citations{EvidenceIDs: []string{"x"}}}
	return a.Validate()
}

// RouteImpact is per-route matched traffic.
type RouteImpact struct {
	RouteID string `json:"route_id" schema:"maxLength=64"`
	Total   int    `json:"total"`
	Matched int    `json:"matched"`
}

// BaselineImpact is computed over recent observed traffic. Recent traffic is
// not assumed benign; this is an estimate of how much traffic the predicate
// would affect, not a prediction of harm.
type BaselineImpact struct {
	WindowStart      time.Time     `json:"window_start"`
	WindowEnd        time.Time     `json:"window_end"`
	Considered       int           `json:"observations_considered"`
	Matched          int           `json:"observations_matched"`
	Indeterminate    int           `json:"observations_indeterminate"`
	ExcludedProbes   int           `json:"excluded_probes"`
	DistinctSources  int           `json:"distinct_sources_matched"`
	MatchedFraction  float64       `json:"matched_fraction"`
	NewestSampleAgeS int64         `json:"newest_sample_age_seconds"`
	Truncated        bool          `json:"truncated"`
	Routes           []RouteImpact `json:"routes" schema:"maxItems=64"`
	// E02: recorded bodies a body clause was evaluated over, those whose
	// outcome was indeterminate (counted per on_indeterminate, never as a
	// non-match), and observations of transactions still open (their
	// bodies are partial).
	BodiesInspected     int `json:"bodies_inspected,omitempty" schema:"min=0"`
	BodiesIndeterminate int `json:"bodies_indeterminate,omitempty" schema:"min=0"`
	// BodiesUnknown: bodies the evidence could not show in full (gaps,
	// transactions still open, beyond the preview's budget), counted as
	// matched for a deny.
	BodiesUnknown    int `json:"bodies_unknown,omitempty" schema:"min=0"`
	OpenTransactions int `json:"open_transactions,omitempty" schema:"min=0"`
}

// LabeledImpact is computed over platform-owned labeled samples.
type LabeledImpact struct {
	ConfigRevision int      `json:"target_config_revision"`
	BenignSamples  int      `json:"benign_samples"`
	BenignMatched  []string `json:"benign_matched" schema:"maxItems=64"`
	CanarySamples  int      `json:"canary_samples"`
	CanaryMatched  []string `json:"canary_matched" schema:"maxItems=64"`
}

// ProtectedViolation names a protected element a predicate would affect.
type ProtectedViolation struct {
	Kind string `json:"kind" schema:"enum=route|method|sample"`
	ID   string `json:"id" schema:"maxLength=64"`
}

// ImpactPreview is a platform-computed preview. The client cannot supply or
// alter any of these numbers.
type ImpactPreview struct {
	Format          string               `json:"format" schema:"enum=drost.sentry.impact-preview.v1"`
	PreviewID       string               `json:"preview_id" schema:"pattern=^ip_[a-z2-7]{26}$"`
	Target          string               `json:"target" schema:"pattern=^[a-z0-9][a-z0-9-]{0,62}$"`
	Type            string               `json:"type" schema:"enum=gateway.request_deny|gateway.policy_exemption"`
	PredicateDigest string               `json:"predicate_digest" schema:"pattern=^[0-9a-f]{64}$"`
	ComputedAt      time.Time            `json:"computed_at"`
	ValidUntil      time.Time            `json:"valid_until"`
	State           string               `json:"state" schema:"enum=sufficient|insufficient|stale"`
	Reasons         []string             `json:"reasons" schema:"maxItems=16;itemMaxLength=128"`
	Baseline        BaselineImpact       `json:"baseline"`
	Labeled         LabeledImpact        `json:"labeled"`
	Protected       []ProtectedViolation `json:"protected_violations" schema:"maxItems=64"`
	Budget          TargetBudget         `json:"target_budget"`
	Inspection      string               `json:"inspection" schema:"enum=metadata_only|payload_bytes.v1"`
	Method          string               `json:"method" schema:"maxLength=128"`
}

// TargetBudget is the target-wide budget in use, across every owner, when a
// preview or decision was computed (excluding the control being decided).
// Controls admitted with unknown impact are counted separately: their
// exposure is unmeasured, not zero.
type TargetBudget struct {
	ActiveControls           int     `json:"active_controls" schema:"min=0"`
	MaxActiveControls        int     `json:"max_active_controls" schema:"min=0"`
	ChargedImpactFraction    float64 `json:"charged_impact_fraction"`
	MaxTotalImpactFraction   float64 `json:"max_total_impact_fraction"`
	UnknownImpactControls    int     `json:"unknown_impact_controls" schema:"min=0"`
	MaxUnknownImpactControls int     `json:"max_unknown_impact_controls" schema:"min=0"`
}

// AppliedState is the executor's acknowledgment: the policy revision was
// installed in the gateway's policy table. It is not effect verification.
type AppliedState struct {
	Executor     string    `json:"executor" schema:"pattern=^pr_[a-z2-7]{26}$"`
	SetRevision  uint64    `json:"set_revision"`
	AppliedAt    time.Time `json:"applied_at"`
	AckedAt      time.Time `json:"acked_at"`
	GatewayClock time.Time `json:"gateway_clock"`
}

// ProbeObservation is what an independent HTTP probe saw on the network.
type ProbeObservation struct {
	ProbeID        string `json:"probe_id" schema:"pattern=^pb_[a-z2-7]{26}$"`
	Kind           string `json:"kind" schema:"enum=match|control"`
	Expected       string `json:"expected" schema:"enum=deny|pass"`
	Status         int    `json:"status" schema:"min=0;max=999"`
	SentryDecision string `json:"sentry_decision" schema:"maxLength=128"`
	PolicyID       string `json:"policy_id,omitempty" schema:"maxLength=64"`
	Error          string `json:"error,omitempty" schema:"maxLength=256"`
	Passed         bool   `json:"passed"`
	Gateway        string `json:"gateway,omitempty" schema:"pattern=^[a-z0-9][a-z0-9-]{0,62}$"`
}

// Verification is the independently observed outcome.
type Verification struct {
	Format     string             `json:"format" schema:"enum=drost.sentry.verification.v1"`
	State      string             `json:"state" schema:"enum=pending|verified|failed|not_applicable"`
	Method     string             `json:"method" schema:"enum=gateway_http_probe|simulate_no_traffic_effect"`
	Probes     []ProbeObservation `json:"probes" schema:"maxItems=32"`
	VerifiedAt *time.Time         `json:"verified_at,omitempty"`
	Note       string             `json:"note,omitempty" schema:"maxLength=256"`
	// Scope (E02) is the rollout the probes observed.
	Scope *VerificationScope `json:"scope,omitempty"`
}

// Denial explains why an action was not authorized.
type Denial struct {
	Code    ErrorCode `json:"code" schema:"pattern=^[a-z_]{3,64}$"`
	Message string    `json:"message" schema:"maxLength=512"`
}

// Action is the platform's authoritative action record. The request (the
// client's claim), the authorization decision, the executor's applied state
// and the independent verification are kept as distinct fields. Controls an
// operator reinstated during recovery have origin operator_restore, no
// request and no grant.
type Action struct {
	Format              string         `json:"format" schema:"enum=drost.sentry.action.v1"`
	ActionID            string         `json:"action_id" schema:"pattern=^ac_[a-z2-7]{26}$"`
	Type                string         `json:"type" schema:"enum=gateway.request_deny|gateway.policy_exemption"`
	Target              string         `json:"target" schema:"pattern=^[a-z0-9][a-z0-9-]{0,62}$"`
	Mode                string         `json:"mode" schema:"enum=simulate|enforce"`
	State               string         `json:"state" schema:"maxLength=32"`
	Owner               string         `json:"owner" schema:"pattern=^pr_[a-z2-7]{26}$"`
	Origin              string         `json:"origin" schema:"enum=agent_request|operator_restore"`
	Request             *ActionRequest `json:"request,omitempty"`
	RequestDigest       string         `json:"request_digest,omitempty" schema:"pattern=^[0-9a-f]{64}$"`
	RestoredFrom        string         `json:"restored_from,omitempty" schema:"pattern=^ac_[a-z2-7]{26}$"`
	Denial              *Denial        `json:"denial,omitempty"`
	GrantID             string         `json:"grant_id,omitempty" schema:"pattern=^gr_[a-z2-7]{26}$"`
	GrantRevision       int            `json:"grant_revision,omitempty" schema:"min=1"`
	Impact              *ImpactPreview `json:"impact,omitempty"`
	ImpactBasis         string         `json:"impact_basis,omitempty" schema:"enum=measured|unknown_waived|not_charged"`
	PolicyID            string         `json:"policy_id,omitempty" schema:"pattern=^po_[a-z2-7]{26}$"`
	PolicyRevision      int            `json:"policy_revision,omitempty" schema:"min=1"`
	CreatedAt           time.Time      `json:"created_at"`
	AuthorizedAt        *time.Time     `json:"authorized_at,omitempty"`
	ExpiresAt           *time.Time     `json:"expires_at,omitempty"`
	EndedAt             *time.Time     `json:"ended_at,omitempty"`
	Applied             *AppliedState  `json:"applied,omitempty"`
	Verification        *Verification  `json:"verification,omitempty"`
	ReleaseVerification *Verification  `json:"release_verification,omitempty"`
	// SupersededVerification (E02) is the latest verification or release
	// verification result that no longer described the action's rollout:
	// one recorded after its scope changed, or a current one retired when
	// a membership change returned the control to dispatched. It is kept
	// as an observation and promotes nothing.
	SupersededVerification *Verification             `json:"superseded_verification,omitempty"`
	RevokedBy              string                    `json:"revoked_by,omitempty" schema:"pattern=^pr_[a-z2-7]{26}$"`
	EndReason              string                    `json:"end_reason,omitempty" schema:"maxLength=256"`
	SupersededBy           string                    `json:"superseded_by,omitempty" schema:"pattern=^ac_[a-z2-7]{26}$"`
	ExternalFindingID      string                    `json:"external_finding_id,omitempty" schema:"maxLength=128"`
	ExternalFindingIDs     []string                  `json:"external_finding_ids,omitempty" schema:"maxItems=32;itemMaxLength=128"`
	ExternalFindings       []ExternalFindingCitation `json:"external_findings,omitempty" schema:"maxItems=32"`
	LoopRunID              string                    `json:"loop_run_id,omitempty" schema:"maxLength=128"`
	ClaimNotice            string                    `json:"claim_notice" schema:"maxLength=256"`
	Rollout                *Rollout                  `json:"rollout,omitempty"`
}

// ActionClaimNotice is attached to every action record.
const ActionClaimNotice = "request.reason and citations are the client's claim; authorization checks delegated authority only; applied is the executor's acknowledgment; only verification records an independently observed effect."

// ActionEvent is one append-only transition in the action ledger.
type ActionEvent struct {
	ActionID   string    `json:"action_id" schema:"pattern=^ac_[a-z2-7]{26}$"`
	Sequence   int       `json:"sequence" schema:"min=1"`
	From       string    `json:"from" schema:"maxLength=32"`
	To         string    `json:"to" schema:"maxLength=32"`
	Actor      string    `json:"actor" schema:"maxLength=64"`
	Reason     string    `json:"reason,omitempty" schema:"maxLength=512"`
	RecordedAt time.Time `json:"recorded_at"`
}

// CompiledCondition is the gateway-side form of a field condition. Equality
// values are compiled to salted SHA-256 digests so policy sets and gateway
// policy caches never contain literal equality values; v2 substring/regex
// values are sealed with policy revisions and gateway caches at rest.
type CompiledCondition struct {
	Name            string `json:"name" schema:"maxLength=64"`
	Op              string `json:"op" schema:"enum=present|absent|equals_digest|not_equals_digest|contains|regex|not_regex|longer_than"`
	Salt            string `json:"salt,omitempty" schema:"pattern=^[0-9a-f]{32}$"`
	Digest          string `json:"digest,omitempty" schema:"pattern=^[0-9a-f]{64}$"`
	Value           string `json:"value,omitempty" schema:"maxLength=256"`
	CaseInsensitive bool   `json:"ascii_case_insensitive,omitempty"`
}

// PathMatch is a compiled path selector over canonical paths.
type PathMatch struct {
	Op    string `json:"op" schema:"enum=exact|prefix"`
	Value string `json:"value" schema:"maxLength=1024"`
	// ASCIICaseInsensitive compares the path without regard to the case of
	// ASCII letters, for an application, or a proxy in front of it, that
	// routes /Api and /api alike. Nothing else of the path is folded: it is
	// canonicalized as every path is, and then compared. Only a path given
	// in the request may ask for it; an approved route and a path handle
	// name one path as the target's configuration or the evidence has it.
	ASCIICaseInsensitive bool `json:"ascii_case_insensitive,omitempty"`
}

// Matches reports whether a canonical path satisfies the selector.
func (p PathMatch) Matches(canonical string) bool {
	if p.ASCIICaseInsensitive {
		return PathMatches(p.Op, ASCIILower(p.Value), ASCIILower(canonical))
	}
	return PathMatches(p.Op, p.Value, canonical)
}

// ASCIILower lowers the ASCII letters of s and leaves every other byte.
func ASCIILower(s string) string {
	for i := 0; i < len(s); i++ {
		if c := s[i]; c >= 'A' && c <= 'Z' {
			b := []byte(s)
			for j := i; j < len(b); j++ {
				if b[j] >= 'A' && b[j] <= 'Z' {
					b[j] += 'a' - 'A'
				}
			}
			return string(b)
		}
	}
	return s
}

// CompiledMatch is the gateway-evaluable predicate. Source and body clauses
// exist only in language drost.sentry.request-predicate.v2; a gateway that
// does not know a policy's language rejects the policy.
type CompiledMatch struct {
	Language        string              `json:"language" schema:"enum=drost.sentry.metadata-predicate.v1|drost.sentry.request-predicate.v2|drost.sentry.request-predicate.v3"`
	Methods         []string            `json:"methods,omitempty" schema:"maxItems=8"`
	Path            *PathMatch          `json:"path,omitempty"`
	Headers         []CompiledCondition `json:"headers,omitempty" schema:"maxItems=8"`
	Query           []CompiledCondition `json:"query,omitempty" schema:"maxItems=8"`
	Source          *CompiledSource     `json:"source,omitempty"`
	Body            *CompiledBody       `json:"body,omitempty"`
	OnIndeterminate string              `json:"on_indeterminate" schema:"enum=match|no_match"`
}

// hasExtendedFieldOp reports whether m uses v2 header/query operators.
func (m *CompiledMatch) hasExtendedFieldOp() bool {
	for _, list := range [][]CompiledCondition{m.Headers, m.Query} {
		for _, c := range list {
			if c.Op == "absent" || c.Op == "not_equals_digest" || c.Op == "contains" || c.Op == "regex" || c.Op == "not_regex" || c.Op == "longer_than" {
				return true
			}
		}
	}
	return false
}

// Validate checks the compiled form the gateway is about to install.
func (m *CompiledMatch) Validate() error {
	folded := m.Path != nil && m.Path.ASCIICaseInsensitive
	switch m.Language {
	case PolicyLanguageVersion:
		if m.Source != nil || m.Body != nil || m.hasExtendedFieldOp() {
			return errors.New("metadata-predicate v1 carries no source, body or substring/regex clause")
		}
		if folded {
			return errors.New("a case-insensitive path is request-predicate v3")
		}
	case PolicyLanguageV2:
		if m.Source == nil && m.Body == nil && !m.hasExtendedFieldOp() {
			return errors.New("request-predicate v2 is used only with a source, body or substring/regex clause")
		}
		if folded {
			return errors.New("a case-insensitive path is request-predicate v3")
		}
	case PolicyLanguageV3:
		if !folded {
			return errors.New("request-predicate v3 is used only with a case-insensitive path")
		}
	default:
		return fmt.Errorf("unsupported policy language %q", m.Language)
	}
	if m.Language != PolicyLanguageVersion {
		if m.Source != nil {
			if err := m.Source.validate(); err != nil {
				return err
			}
		}
		if m.Body != nil {
			if err := m.Body.Validate(); err != nil {
				return err
			}
		}
	}
	if len(m.Methods) == 0 && m.Path == nil && len(m.Headers) == 0 && len(m.Query) == 0 && m.Source == nil && m.Body == nil {
		return errors.New("compiled match has no clauses")
	}
	for _, method := range m.Methods {
		if !methodRE.MatchString(method) {
			return fmt.Errorf("invalid method %q", method)
		}
	}
	if m.Path != nil {
		r := CanonicalPath(m.Path.Value)
		if !r.Determinate || r.Canonical != m.Path.Value {
			return errors.New("compiled path is not canonical")
		}
		if m.Path.Op != "exact" && m.Path.Op != "prefix" {
			return fmt.Errorf("invalid path op %q", m.Path.Op)
		}
	}
	for _, list := range [][]CompiledCondition{m.Headers, m.Query} {
		for _, c := range list {
			switch c.Op {
			case "present", "absent":
				if c.Salt != "" || c.Digest != "" || c.Value != "" || c.CaseInsensitive {
					return fmt.Errorf("%s condition has digest or value material", c.Op)
				}
			case "equals_digest", "not_equals_digest":
				if len(c.Salt) != 32 || len(c.Digest) != 64 || c.Value != "" || c.CaseInsensitive {
					return fmt.Errorf("%s condition lacks salt or digest", c.Op)
				}
			case "contains":
				if c.Salt != "" || c.Digest != "" || c.Value == "" || len(c.Value) > MaxLiteralLength || !printableASCII.MatchString(c.Value) {
					return errors.New("contains condition has invalid value")
				}
			case "regex", "not_regex":
				if c.Salt != "" || c.Digest != "" || c.Value == "" || !printableASCII.MatchString(c.Value) {
					return fmt.Errorf("%s condition has invalid value", c.Op)
				}
				if err := CheckBodyPattern(c.Value, c.CaseInsensitive, 4096); err != nil {
					return err
				}
			case "longer_than":
				if c.Salt != "" || c.Digest != "" || c.CaseInsensitive {
					return errors.New("longer_than condition has digest material")
				}
				if _, err := ParseLengthBound(c.Value); err != nil {
					return err
				}
			default:
				return fmt.Errorf("unsupported compiled op %q", c.Op)
			}
		}
	}
	for _, c := range m.Headers {
		if c.Name != strings.ToLower(http.CanonicalHeaderKey(c.Name)) {
			return fmt.Errorf("compiled header name %q is not lowercase", c.Name)
		}
	}
	if m.OnIndeterminate != "match" && m.OnIndeterminate != "no_match" {
		return errors.New("on_indeterminate must be match or no_match")
	}
	return nil
}

// GatewayPolicy is one compiled, owned, expiring policy revision.
type GatewayPolicy struct {
	Format        string        `json:"format" schema:"enum=drost.sentry.gateway-policy.v1"`
	PolicyID      string        `json:"policy_id" schema:"pattern=^po_[a-z2-7]{26}$"`
	Revision      int           `json:"revision" schema:"min=1"`
	ActionID      string        `json:"action_id" schema:"pattern=^ac_[a-z2-7]{26}$"`
	Owner         string        `json:"owner" schema:"pattern=^pr_[a-z2-7]{26}$"`
	Target        string        `json:"target" schema:"pattern=^[a-z0-9][a-z0-9-]{0,62}$"`
	Kind          string        `json:"kind" schema:"enum=deny|exemption"`
	ExemptsPolicy string        `json:"exempts_policy,omitempty" schema:"pattern=^po_[a-z2-7]{26}$"`
	Mode          string        `json:"mode" schema:"enum=simulate|enforce"`
	Match         CompiledMatch `json:"match"`
	NotBefore     time.Time     `json:"not_before"`
	ExpiresAt     time.Time     `json:"expires_at"`
	DenyStatus    int           `json:"deny_status" schema:"min=400;max=499"`
}

// Validate checks policy invariants the executor relies on.
func (p *GatewayPolicy) Validate() error {
	if !p.ExpiresAt.After(p.NotBefore) {
		return errors.New("policy expires before it starts")
	}
	if p.Kind == "exemption" && p.ExemptsPolicy == "" {
		return errors.New("exemption policy must name the deny policy it exempts")
	}
	if p.Kind == "deny" && p.ExemptsPolicy != "" {
		return errors.New("deny policy cannot name an exempted policy")
	}
	return p.Match.Validate()
}

// ProtectedScope is the platform-owned scope no agent deny policy applies to.
// The gateway carves it out at evaluation time.
type ProtectedScope struct {
	Routes  []PathMatch `json:"routes" schema:"maxItems=64"`
	Methods []string    `json:"methods" schema:"maxItems=8"`
}

// PolicySet is the complete desired policy state for one target. Executors
// replace their installed set atomically; a set never extends a policy beyond
// its own expires_at.
type PolicySet struct {
	Format         string                  `json:"format" schema:"enum=drost.sentry.policy-set.v1"`
	Target         string                  `json:"target" schema:"pattern=^[a-z0-9][a-z0-9-]{0,62}$"`
	SetRevision    uint64                  `json:"set_revision"`
	GeneratedAt    time.Time               `json:"generated_at"`
	ServerTime     time.Time               `json:"server_time"`
	Policies       []GatewayPolicy         `json:"policies" schema:"maxItems=256"`
	DetectionRules []CompiledDetectionRule `json:"detection_rules,omitempty" schema:"maxItems=256"`
	Protected      ProtectedScope          `json:"protected"`
	Suspended      bool                    `json:"new_actions_suspended"`
	// MembershipGeneration (v2 executors) is the gateway membership the set
	// was built under; acknowledgments must name it.
	MembershipGeneration uint64 `json:"membership_generation,omitempty"`
	// Incarnation (E03) identifies the platform's recovery history: the
	// restore ID of its latest restore, absent before any. Set revisions
	// are comparable only within one incarnation: one backup restored
	// twice reuses revision numbers for different sets. An executor
	// installs a set of another incarnation whatever its revision, and
	// acknowledges with it.
	Incarnation string `json:"restore_incarnation,omitempty" schema:"maxLength=64"`
}

// PolicyApplyResult is the executor's per-policy installation result.
type PolicyApplyResult struct {
	PolicyID string `json:"policy_id" schema:"pattern=^po_[a-z2-7]{26}$"`
	Revision int    `json:"revision" schema:"min=1"`
	ActionID string `json:"action_id" schema:"pattern=^ac_[a-z2-7]{26}$"`
	Result   string `json:"result" schema:"enum=applied|rejected|expired_locally"`
	Error    string `json:"error,omitempty" schema:"maxLength=256"`
}

// ExecutorAck reports what the gateway actually installed. v2 adds the
// executor instance, the membership generation it polled under and the
// trust rule the gateway enforces; v1 (frozen in internal/contract/v1) is
// accepted only for targets without gateway membership.
type ExecutorAck struct {
	Format               string              `json:"format" schema:"enum=drost.sentry.executor-ack.v1|drost.sentry.executor-ack.v2"`
	Target               string              `json:"target" schema:"pattern=^[a-z0-9][a-z0-9-]{0,62}$"`
	SetRevision          uint64              `json:"set_revision"`
	AppliedAt            time.Time           `json:"applied_at"`
	GatewayClock         time.Time           `json:"gateway_clock"`
	Results              []PolicyApplyResult `json:"results" schema:"maxItems=256"`
	Instance             *ExecutorInstance   `json:"instance,omitempty"`
	MembershipGeneration uint64              `json:"membership_generation,omitempty"`
	TrustRule            string              `json:"trust_rule,omitempty" schema:"pattern=^[a-z0-9][a-z0-9-]{0,62}$"`
	TrustRevision        int                 `json:"trust_revision,omitempty" schema:"min=1"`
	// Incarnation (E03, v2 only) is the acknowledged set's
	// restore_incarnation; an acknowledgment naming another recovery
	// history is stale.
	Incarnation string `json:"restore_incarnation,omitempty" schema:"maxLength=64"`
}

// Validate requires the v2 fields in v2 and forbids them in v1.
func (a *ExecutorAck) Validate() error {
	v2 := a.Instance != nil || a.MembershipGeneration != 0 || a.TrustRule != "" || a.TrustRevision != 0 || a.Incarnation != ""
	switch {
	case a.Format == FormatExecutorAckV2 && (a.Instance == nil || a.TrustRule == "" || a.TrustRevision == 0):
		return errors.New("executor-ack v2 names the executor instance and its trust rule and revision")
	case a.Format != FormatExecutorAckV2 && v2:
		return errors.New("executor-ack v1 carries none of the v2 fields")
	}
	return nil
}

// ActionList is a bounded list of actions.
type ActionList struct {
	Actions []Action `json:"actions" schema:"maxItems=200"`
}

// ActionEventList is the ledger of one action.
type ActionEventList struct {
	Events []ActionEvent `json:"events" schema:"maxItems=256"`
}
