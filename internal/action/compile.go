// Package action implements typed defender actions: predicate compilation,
// platform-computed impact previews, the authorization path that enforces a
// standing grant and the platform's own safety limits, the append-only
// action ledger, expiry, revocation, and the desired policy set distributed
// to executors.
//
// Authorization checks delegated authority mechanically; it never judges
// whether an incident is real. A client's reason and citations are recorded
// as its claim, and nothing the client says can certify its own predicate as
// low impact.
package action

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"strings"

	"github.com/drost-ai/sentry/internal/contract"
	"github.com/drost-ai/sentry/internal/features"
	"github.com/drost-ai/sentry/internal/policy"
	"github.com/drost-ai/sentry/internal/store"
)

// PredicateDigest identifies a (type, target, predicate) proposal so a cited
// preview can be matched to the action request. It is keyed by the
// installation, so a stored digest cannot confirm a guessed literal.
func PredicateDigest(st *store.Store, actionType, target string, deny *contract.RequestPredicate, exemption *contract.ExemptionSpec) string {
	data, _ := json.Marshal(map[string]any{"type": actionType, "target": target, "deny": deny, "exemption": exemption})
	return st.MAC([]byte("action-predicate"), data)
}

func newSalt() string {
	var b [16]byte
	rand.Read(b[:])
	return hex.EncodeToString(b[:])
}

// Compile resolves route IDs and match handles against platform-owned state
// and returns the gateway-evaluable predicate. Every equality value becomes a
// salted SHA-256 digest; body literals and patterns stay as values, sealed
// with the policy revision. Anything that cannot be resolved exactly fails
// closed with policy_invalid. Callers have already refused clauses this
// build does not implement (clausesImplemented).
func Compile(tx *store.Tx, cfg contract.TargetConfig, p *contract.RequestPredicate, kind string) (contract.CompiledMatch, error) {
	m := contract.CompiledMatch{Language: contract.PolicyLanguageVersion, Methods: append([]string(nil), p.Methods...), OnIndeterminate: "match"}
	if kind == "exemption" {
		// An exception never widens access on ambiguous input.
		m.OnIndeterminate = "no_match"
	}
	if p.Route != nil {
		switch {
		case p.Route.RouteID != "":
			route, ok := cfg.Route(p.Route.RouteID)
			if !ok {
				return m, contract.Errorf(contract.ErrPolicyInvalid, "route_id %q is not an approved route for this target", p.Route.RouteID)
			}
			m.Path = &contract.PathMatch{Op: route.Op, Value: route.Path}
		case p.Route.Path != nil:
			m.Path = &contract.PathMatch{Op: p.Route.Path.Op, Value: p.Route.Path.Value, ASCIICaseInsensitive: p.Route.Path.ASCIICaseInsensitive}
		default:
			r, found, err := features.Resolve(tx, cfg.Target, p.Route.PathHandle)
			if err != nil {
				return m, err
			}
			if !found {
				return m, contract.Errorf(contract.ErrPolicyInvalid, "path_handle is not known for this target")
			}
			if r.Kind != features.KindPath {
				return m, contract.Errorf(contract.ErrPredicateUnsupported, "path_handle refers to an indeterminate path; it cannot be matched exactly")
			}
			m.Path = &contract.PathMatch{Op: "exact", Value: r.Value}
		}
	}
	if p.Source != nil {
		// Bound to the trust rule in force now: a gateway applying another
		// rule rejects it, and a new rule revision revalidates it.
		trust := cfg.Trust()
		m.Language = contract.PolicyLanguageV2
		m.Source = &contract.CompiledSource{TrustRule: trust.RuleID, TrustRevision: trust.Revision}
		for _, c := range p.Source.CIDRs {
			pfx, err := contract.ParseSourcePrefix(c)
			if err != nil {
				return m, contract.Errorf(contract.ErrPolicyInvalid, "%s", err.Error())
			}
			m.Source.Prefixes = append(m.Source.Prefixes, pfx.String())
		}
	}
	var err error
	if p.Body != nil {
		m.Language = contract.PolicyLanguageV2
		if m.Body, err = compileBody(tx, cfg, p.Body, kind); err != nil {
			return m, err
		}
	}
	var extH, extQ bool
	if m.Headers, extH, err = compileConditions(tx, cfg.Target, p.Headers, features.KindHeaderValue); err != nil {
		return m, err
	}
	if m.Query, extQ, err = compileConditions(tx, cfg.Target, p.Query, features.KindQueryValue); err != nil {
		return m, err
	}
	if extH || extQ {
		m.Language = contract.PolicyLanguageV2
	}
	if m.Path != nil && m.Path.ASCIICaseInsensitive {
		// Whatever else the predicate holds: a gateway must know this to enforce it.
		m.Language = contract.PolicyLanguageV3
	}
	if err := m.Validate(); err != nil {
		return m, contract.Errorf(contract.ErrPolicyInvalid, "%s", err.Error())
	}
	return m, nil
}

func compileConditions(tx *store.Tx, target string, conds []contract.FieldCondition, handleKind string) ([]contract.CompiledCondition, bool, error) {
	var out []contract.CompiledCondition
	extended := false
	for _, c := range conds {
		name := c.Name
		if handleKind == features.KindHeaderValue {
			name = strings.ToLower(name)
		}
		cc := contract.CompiledCondition{Name: name, Op: "present"}
		switch c.Op {
		case "absent":
			cc.Op = "absent"
			extended = true
		case "equals", "not_equals":
			value := c.Value
			if c.ValueHandle != "" {
				r, found, err := features.Resolve(tx, target, c.ValueHandle)
				if err != nil {
					return nil, false, err
				}
				if !found {
					return nil, false, contract.Errorf(contract.ErrPolicyInvalid, "value_handle is not known for this target")
				}
				if r.Kind != handleKind || r.Name != name {
					return nil, false, contract.Errorf(contract.ErrPolicyInvalid, "value_handle belongs to a different field")
				}
				value = r.Value
			}
			if c.Op == "not_equals" {
				cc.Op = "not_equals_digest"
				extended = true
			} else {
				cc.Op = "equals_digest"
			}
			cc.Salt = newSalt()
			cc.Digest = policy.Digest(cc.Salt, value)
		case "longer_than":
			cc.Op = c.Op
			cc.Value = c.Value
			extended = true
		case "contains", "regex", "not_regex":
			cc.Op = c.Op
			cc.Value = c.Value
			cc.CaseInsensitive = c.CaseInsensitive
			extended = true
		}
		out = append(out, cc)
	}
	return out, extended, nil
}

// compileBody checks a body clause against the target's inspection bounds
// and resolves fragment and form value handles to their bytes. A handle
// from another target, of another kind, or unknown is refused with the
// same message, so compilation is not an oracle for other targets' values.
func compileBody(tx *store.Tx, cfg contract.TargetConfig, b *contract.BodyClause, kind string) (*contract.CompiledBody, error) {
	if err := b.Validate(); err != nil {
		return nil, contract.Errorf(contract.ErrPolicyInvalid, "%s", err.Error())
	}
	insp := cfg.Inspection()
	if insp == nil {
		return nil, contract.Errorf(contract.ErrPredicateUnsupported, "target %s has no body_inspection configuration; body clauses cannot be installed on it", cfg.Target)
	}
	if b.MaxInspectBytes > insp.MaxInspectBytes {
		return nil, contract.Errorf(contract.ErrPolicyInvalid, "max_inspect_bytes %d exceeds the target's body_inspection.max_inspect_bytes %d", b.MaxInspectBytes, insp.MaxInspectBytes)
	}
	matcher := contract.BodyMatcherVersion
	if len(b.Multipart)+len(b.JSON)+len(b.Form) > 0 {
		matcher = contract.BodyMatcherVersionV2 // a gateway from before field conditions must refuse the clause
	}
	out := &contract.CompiledBody{Representation: b.Representation, Matcher: matcher, Mode: contract.InspectModePreForward,
		Pattern: b.Pattern, PatternCaseInsensitive: b.PatternCaseInsensitive,
		Multipart:       append([]contract.MultipartCondition(nil), b.Multipart...),
		JSON:            append([]contract.JSONCondition(nil), b.JSON...),
		Form:            append([]contract.FormCondition(nil), b.Form...),
		MaxInspectBytes: b.MaxInspectBytes, OnIndeterminate: b.IndeterminateAction()}
	if out.OnIndeterminate == contract.BodyIndeterminatePass {
		if kind == "exemption" {
			return nil, contract.Errorf(contract.ErrPolicyInvalid, "an exemption never applies on indeterminate body input; on_indeterminate pass is not allowed")
		}
		if !insp.AllowIndeterminatePass {
			return nil, contract.Errorf(contract.ErrPolicyInvalid, "the target does not allow on_indeterminate pass (body_inspection.allow_indeterminate_pass)")
		}
	}
	for i, l := range b.Literals {
		raw, _ := l.Bytes()
		if l.Handle != "" {
			r, found, err := features.Resolve(tx, cfg.Target, l.Handle)
			if err != nil {
				return nil, err
			}
			if !found || (r.Kind != features.KindBodyFragment && r.Kind != features.KindBodyFormValue) {
				return nil, contract.Errorf(contract.ErrPolicyInvalid, "literal %d: fragment_handle is not a body fragment or form value handle of this target", i)
			}
			raw = []byte(r.Value)
			if len(raw) < contract.MinBodyLiteralBytes || len(raw) > contract.MaxBodyLiteralBytes {
				return nil, contract.Errorf(contract.ErrPolicyInvalid, "literal %d: the bytes behind fragment_handle are %d long; body literals are %d to %d bytes", i, len(raw), contract.MinBodyLiteralBytes, contract.MaxBodyLiteralBytes)
			}
		}
		out.Literals = append(out.Literals, contract.CompiledLiteral{Base64: base64.StdEncoding.EncodeToString(raw), CaseInsensitive: l.CaseInsensitive})
	}
	if err := out.Validate(); err != nil {
		return nil, contract.Errorf(contract.ErrPolicyInvalid, "%s", err.Error())
	}
	return out, nil
}

// ProtectedScope converts target configuration to the gateway carve-out.
func ProtectedScope(cfg contract.TargetConfig) contract.ProtectedScope {
	scope := contract.ProtectedScope{Routes: []contract.PathMatch{}, Methods: append([]string{}, cfg.ProtectedMethods...)}
	for _, r := range cfg.ProtectedRoutes {
		scope.Routes = append(scope.Routes, contract.PathMatch{Op: r.Op, Value: r.Path})
	}
	return scope
}

// protectedViolations reports protected routes or methods a compiled deny
// predicate explicitly targets: an exact path inside the protected scope, a
// prefix entirely inside a protected prefix, or a protected method. A broader
// selector that merely contains protected routes is not a violation: the
// gateway carves the protected scope out of every agent deny policy at
// evaluation time, and carvedOut lists those routes for the preview.
func protectedViolations(cfg contract.TargetConfig, m contract.CompiledMatch) (violations []contract.ProtectedViolation, carvedOut []string) {
	if m.Path != nil {
		for _, r := range cfg.ProtectedRoutes {
			inside := false
			// A path compared without regard to case targets a protected route in
			// whatever case the route is written.
			value, protected := m.Path.Value, r.Path
			if m.Path.ASCIICaseInsensitive {
				value, protected = contract.ASCIILower(value), contract.ASCIILower(protected)
			}
			switch {
			case m.Path.Op == "exact":
				inside = contract.PathMatches(r.Op, protected, value)
			case r.Op == "prefix":
				inside = strings.HasPrefix(value, protected)
			}
			if inside {
				violations = append(violations, contract.ProtectedViolation{Kind: "route", ID: r.ID})
			} else if policy.SelectorOverlaps(*m.Path, contract.PathMatch{Op: r.Op, Value: r.Path}) {
				carvedOut = append(carvedOut, r.ID)
			}
		}
	} else {
		for _, r := range cfg.ProtectedRoutes {
			carvedOut = append(carvedOut, r.ID)
		}
	}
	for _, method := range m.Methods {
		for _, pm := range cfg.ProtectedMethods {
			if method == pm {
				violations = append(violations, contract.ProtectedViolation{Kind: "method", ID: method})
			}
		}
	}
	return violations, carvedOut
}
