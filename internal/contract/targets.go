package contract

import (
	"encoding/base64"
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"time"
)

// FormatTargetConfig identifies platform-owned target configuration. v2
// (E02) adds the client-identity trust rule and body inspection limits; v1
// documents are accepted and mean direct identity and no body policies.
const (
	FormatTargetConfig   = "drost.sentry.target-config.v1"
	FormatTargetConfigV2 = "drost.sentry.target-config.v2"
)

// RouteDef is an operator-approved route selector. Approved routes may be
// disclosed to clients by ID and used in policies; other paths are only
// reachable through opaque path handles.
type RouteDef struct {
	ID   string `json:"id" schema:"pattern=^[a-z0-9][a-z0-9-]{0,62}$"`
	Op   string `json:"match" schema:"enum=exact|prefix"`
	Path string `json:"path" schema:"pattern=^/[A-Za-z0-9._~!$&'()*+,=:@/-]{0,255}$"`
}

// Validate checks the selector is itself canonical.
func (r RouteDef) Validate() error {
	result := CanonicalPath(r.Path)
	if !result.Determinate || result.Canonical != r.Path {
		return fmt.Errorf("route %s path must already be canonical", r.ID)
	}
	if r.Op == "prefix" && !strings.HasSuffix(r.Path, "/") {
		return fmt.Errorf("prefix route %s must end with '/'", r.ID)
	}
	return nil
}

// TargetLimits are platform-owned, target-wide budgets shared by every
// client. They bound combined effect across concurrent agents.
//
// An enforce deny whose impact baseline is insufficient or stale has unknown
// impact, which is not zero impact: it cannot be charged against
// max_total_impact_fraction. Such a control is admitted only under an
// explicit target waiver, MaxUnknownImpactControls (default 0: none), in
// addition to the grant's on_insufficient_baseline: allow, and it is counted
// and reported separately as unknown exposure.
type TargetLimits struct {
	MaxActiveControls        int     `json:"max_active_controls" schema:"min=0;max=256"`
	MaxActionsPerHour        int     `json:"max_actions_per_hour" schema:"min=0;max=10000"`
	MaxTotalImpactFraction   float64 `json:"max_total_impact_fraction"`
	MaxUnknownImpactControls int     `json:"max_unknown_impact_controls" schema:"min=0;max=256"`
	MinBaselineSamples       int     `json:"min_baseline_samples" schema:"min=0;max=100000"`
	MaxBaselineAgeSeconds    int     `json:"max_baseline_age_seconds" schema:"min=1;max=604800"`
	BaselineWindowSeconds    int     `json:"baseline_window_seconds" schema:"min=1;max=604800"`
	MaxBaselineSamples       int     `json:"max_baseline_samples" schema:"min=1;max=20000"`
}

// CanarySample is a platform-owned labeled request shape that must keep
// working. Impact previews evaluate every proposed predicate against these.
type CanarySample struct {
	ID      string              `json:"id" schema:"pattern=^[a-z0-9][a-z0-9-]{0,62}$"`
	Label   string              `json:"label" schema:"enum=benign|canary"`
	Method  string              `json:"method" schema:"pattern=^[A-Z]{1,16}$"`
	Path    string              `json:"path" schema:"pattern=^/[^?#]*$;maxLength=1024"`
	Query   string              `json:"query,omitempty" schema:"maxLength=2048"`
	Headers map[string][]string `json:"headers,omitempty" schema:"maxProperties=32"`
	Probe   bool                `json:"probe_after_apply"`
	// ClientIP and BodyBase64 (target-config v2) let labeled samples cover
	// source and body predicates.
	ClientIP   string `json:"client_ip,omitempty" schema:"maxLength=45"`
	BodyBase64 string `json:"body_base64,omitempty" schema:"maxLength=87384"`
}

// Trust profiles of the client-identity rule.
const (
	TrustDirect   = "direct"
	TrustProxyV2  = "proxy_v2"
	TrustL7Append = "l7_append"
)

// TrustPolicy is the target's declared client-identity rule. The gateway
// configuration must name the same rule and revision; source predicates are
// bound to it, and a new revision revalidates them.
type TrustPolicy struct {
	RuleID         string   `json:"rule_id" schema:"pattern=^[a-z0-9][a-z0-9-]{0,62}$"`
	Revision       int      `json:"revision" schema:"min=1"`
	Profile        string   `json:"profile" schema:"enum=direct|proxy_v2|l7_append"`
	TrustedSenders []string `json:"trusted_senders,omitempty" schema:"maxItems=16;itemMaxLength=43"`
	Note           string   `json:"note,omitempty" schema:"maxLength=256"`
}

// BodyInspectionPolicy bounds body predicates on the target.
type BodyInspectionPolicy struct {
	MaxInspectBytes        int64 `json:"max_inspect_bytes" schema:"min=1;max=1048576"`
	AllowIndeterminatePass bool  `json:"allow_indeterminate_pass"`
	AllowBodyProbes        bool  `json:"allow_body_probes"`
	MaxBodyPreviewsPerHour int   `json:"max_body_previews_per_hour" schema:"min=0;max=10000"`
}

// TargetConfig is administered separately from grants: agents cannot change
// routes, protected targets, limits or labels.
type TargetConfig struct {
	Format           string                `json:"format" schema:"enum=drost.sentry.target-config.v1|drost.sentry.target-config.v2"`
	Target           string                `json:"target" schema:"pattern=^[a-z0-9][a-z0-9-]{0,62}$"`
	Revision         int                   `json:"revision" schema:"min=0"`
	Routes           []RouteDef            `json:"routes" schema:"maxItems=64"`
	ProtectedRoutes  []RouteDef            `json:"protected_routes" schema:"maxItems=64"`
	ProtectedMethods []string              `json:"protected_methods,omitempty" schema:"maxItems=8;itemPattern=^[A-Z]{1,16}$"`
	SafeValueHeaders []string              `json:"safe_value_headers,omitempty" schema:"maxItems=16;itemPattern=^[a-z0-9-]{1,64}$"`
	Limits           TargetLimits          `json:"limits"`
	Samples          []CanarySample        `json:"samples" schema:"maxItems=64"`
	ProbeBaseURL     string                `json:"probe_base_url,omitempty" schema:"pattern=^https?://(127\\.0\\.0\\.1|localhost|\\[::1\\]|[a-z0-9.-]+):[0-9]{2,5}$"`
	CaptureFailure   string                `json:"capture_failure_policy" schema:"enum=availability_preferred|evidence_required"`
	UpdatedAt        time.Time             `json:"updated_at"`
	UpdatedBy        string                `json:"updated_by,omitempty" schema:"pattern=^pr_[a-z2-7]{26}$"`
	ClientIdentity   *TrustPolicy          `json:"client_identity,omitempty"`
	BodyInspection   *BodyInspectionPolicy `json:"body_inspection,omitempty"`
}

// Trust returns the target's client-identity rule (direct-edge-v1 revision
// 1 when none is configured, as in E01).
func (t *TargetConfig) Trust() TrustPolicy {
	if t.ClientIdentity != nil {
		return *t.ClientIdentity
	}
	return TrustPolicy{RuleID: DirectTrustRule, Revision: 1, Profile: TrustDirect}
}

// Inspection returns the target's body inspection bounds, or nil when body
// predicates are not configured.
func (t *TargetConfig) Inspection() *BodyInspectionPolicy { return t.BodyInspection }

// Validate performs semantic checks.
func (t *TargetConfig) Validate() error {
	if t.Format != FormatTargetConfigV2 {
		if t.ClientIdentity != nil || t.BodyInspection != nil {
			return errors.New("client_identity and body_inspection require target-config v2")
		}
		for _, s := range t.Samples {
			if s.ClientIP != "" || s.BodyBase64 != "" {
				return errors.New("sample client_ip and body_base64 require target-config v2")
			}
		}
	}
	if ti := t.ClientIdentity; ti != nil {
		if (ti.Profile == TrustDirect) != (len(ti.TrustedSenders) == 0) {
			return errors.New("client_identity.trusted_senders is required for proxy profiles and empty for direct")
		}
		for _, c := range ti.TrustedSenders {
			if _, err := netip.ParsePrefix(c); err != nil {
				return fmt.Errorf("trusted sender %q is not a CIDR prefix", c)
			}
		}
	}
	for _, s := range t.Samples {
		if s.ClientIP != "" {
			if a, err := netip.ParseAddr(s.ClientIP); err != nil || !a.Is4() {
				return fmt.Errorf("sample %s client_ip must be an IPv4 address", s.ID)
			}
		}
		if s.BodyBase64 != "" {
			if _, err := base64.StdEncoding.DecodeString(s.BodyBase64); err != nil {
				return fmt.Errorf("sample %s body_base64 is invalid", s.ID)
			}
		}
	}
	if t.Limits.MaxTotalImpactFraction < 0 || t.Limits.MaxTotalImpactFraction > 1 {
		return errors.New("max_total_impact_fraction must be within [0, 1]")
	}
	ids := map[string]bool{}
	for _, r := range append(append([]RouteDef{}, t.Routes...), t.ProtectedRoutes...) {
		if err := r.Validate(); err != nil {
			return err
		}
		if ids[r.ID] {
			return fmt.Errorf("route id %s is duplicated", r.ID)
		}
		ids[r.ID] = true
	}
	sampleIDs := map[string]bool{}
	for _, s := range t.Samples {
		if sampleIDs[s.ID] {
			return fmt.Errorf("sample id %s is duplicated", s.ID)
		}
		sampleIDs[s.ID] = true
		if r := CanonicalPath(s.Path); !r.Determinate {
			return fmt.Errorf("sample %s path is indeterminate (%s)", s.ID, r.Reason)
		}
	}
	return nil
}

// Route returns the approved (non-protected) route with id.
func (t *TargetConfig) Route(id string) (RouteDef, bool) {
	for _, r := range t.Routes {
		if r.ID == id {
			return r, true
		}
	}
	return RouteDef{}, false
}

// MatchingRouteIDs lists approved and protected route IDs matching a
// determinate canonical path, in configuration order.
func (t *TargetConfig) MatchingRouteIDs(canonical string) []string {
	ids := []string{}
	for _, r := range t.Routes {
		if PathMatches(r.Op, r.Path, canonical) {
			ids = append(ids, r.ID)
		}
	}
	return ids
}

// ProtectedRouteFor returns the protected route a canonical path falls in.
func (t *TargetConfig) ProtectedRouteFor(canonical string) (RouteDef, bool) {
	for _, r := range t.ProtectedRoutes {
		if PathMatches(r.Op, r.Path, canonical) {
			return r, true
		}
	}
	return RouteDef{}, false
}
