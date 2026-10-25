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
// salted SHA-256 digest. Anything that cannot be resolved exactly fails
// closed with policy_invalid.
func Compile(tx *store.Tx, cfg contract.TargetConfig, p *contract.RequestPredicate, kind string) (contract.CompiledMatch, error) {
	if p.Source != nil {
		if err := contract.RequireCapability("actions.source_predicate"); err != nil {
			return contract.CompiledMatch{}, err
		}
	}
	if p.Body != nil {
		if err := contract.RequireCapability("actions.body_content_patch"); err != nil {
			return contract.CompiledMatch{}, err
		}
	}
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
	if m.Headers, err = compileConditions(tx, cfg.Target, p.Headers, features.KindHeaderValue); err != nil {
		return m, err
	}
	if m.Query, err = compileConditions(tx, cfg.Target, p.Query, features.KindQueryValue); err != nil {
		return m, err
	}
	if err := m.Validate(); err != nil {
		return m, contract.Errorf(contract.ErrPolicyInvalid, "%s", err.Error())
	}
	return m, nil
}

func compileConditions(tx *store.Tx, target string, conds []contract.FieldCondition, handleKind string) ([]contract.CompiledCondition, error) {
	var out []contract.CompiledCondition
	for _, c := range conds {
		name := c.Name
		if handleKind == features.KindHeaderValue {
			name = strings.ToLower(name)
		}
		cc := contract.CompiledCondition{Name: name, Op: "present"}
		if c.Op == "equals" {
			value := c.Value
			if c.ValueHandle != "" {
				r, found, err := features.Resolve(tx, target, c.ValueHandle)
				if err != nil {
					return nil, err
				}
				if !found {
					return nil, contract.Errorf(contract.ErrPolicyInvalid, "value_handle is not known for this target")
				}
				if r.Kind != handleKind || r.Name != name {
					return nil, contract.Errorf(contract.ErrPolicyInvalid, "value_handle belongs to a different field")
				}
				value = r.Value
			}
			cc.Op = "equals_digest"
			cc.Salt = newSalt()
			cc.Digest = policy.Digest(cc.Salt, value)
		}
		out = append(out, cc)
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
			switch {
			case m.Path.Op == "exact":
				inside = contract.PathMatches(r.Op, r.Path, m.Path.Value)
			case r.Op == "prefix":
				inside = strings.HasPrefix(m.Path.Value, r.Path)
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
