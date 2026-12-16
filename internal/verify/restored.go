package verify

import (
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"

	"github.com/drost-ai/sentry/internal/action"
	"github.com/drost-ai/sentry/internal/bodymatch"
	"github.com/drost-ai/sentry/internal/contract"
	"github.com/drost-ai/sentry/internal/policy"
	"github.com/drost-ai/sentry/internal/probe"
	"github.com/drost-ai/sentry/internal/store"
)

// Restoring a set copies the original compiled predicate. It deliberately
// does not revive the agent request or its matching-literal ownership.
func planRestoredControl(tx *store.Tx, cfg contract.TargetConfig, a contract.Action, pol contract.GatewayPolicy, release bool) ([]probeRequest, error) {
	if a.Origin != "operator_restore" || a.RestoredFrom == "" || pol.ActionID != a.ActionID || pol.Target != a.Target ||
		pol.PolicyID != a.PolicyID || pol.Revision != a.PolicyRevision {
		return nil, errors.New("restored policy reference is invalid")
	}
	if a.Type == contract.ActionPolicyExemption && pol.Kind == "exemption" {
		return nil, errNotProbeable{"an operator-restored exemption has no original deny request for this verifier"}
	}
	if a.Type != contract.ActionRequestDeny || pol.Kind != "deny" {
		return nil, errors.New("restored policy kind does not match its action")
	}
	if err := pol.Match.Validate(); err != nil {
		return nil, errors.New("restored compiled predicate is invalid")
	}
	p := &contract.RequestPredicate{Methods: pol.Match.Methods}
	for _, group := range []struct {
		conditions []contract.CompiledCondition
		fields     *[]contract.FieldCondition
	}{
		{pol.Match.Headers, &p.Headers}, {pol.Match.Query, &p.Query},
	} {
		for _, field := range group.conditions {
			if field.Op != "present" {
				return nil, errNotProbeable{"the restored predicate retains only an equality digest, without a probe value"}
			}
			*group.fields = append(*group.fields, contract.FieldCondition{Name: field.Name, Op: field.Op})
		}
	}
	if slices.ContainsFunc(p.Headers, func(field contract.FieldCondition) bool { return strings.EqualFold(field.Name, probe.Header) }) {
		return nil, errNotProbeable{"the restored predicate matches the reserved probe header"}
	}
	if src := pol.Match.Source; src != nil {
		p.Source = &contract.SourceClause{CIDRs: src.Prefixes}
	}
	match, err := build(tx, cfg, p, nil)
	if err != nil {
		return nil, err
	}
	if path := pol.Match.Path; path != nil {
		match.path = path.Value
		if path.Op == "prefix" {
			match.path += marker
		}
	}
	if match.body, err = probeBody(cfg, match.headers, pol.Match.Body); err != nil {
		return nil, err
	}
	if restoredProbeOutcome(cfg, &pol.Match, match) != policy.Match {
		return nil, errNotProbeable{"no compatible probe matches the original restored predicate on this target"}
	}
	match.kind, match.expected, match.expect = "match", "deny", fmt.Sprintf("policy=%s; revision=%d", pol.PolicyID, pol.Revision)
	if release {
		match.expected = "pass"
		return []probeRequest{match}, nil
	}
	control, ok := breakOne(match, p, pol.Match.Body)
	if !ok || restoredProbeOutcome(cfg, &pol.Match, control) != policy.NoMatch {
		return nil, errNotProbeable{"no nonmatching control probe can be generated for the original restored predicate"}
	}
	return []probeRequest{match, control}, nil
}

// restoredProbeOutcome is what the gateway is expected to do with a candidate
// probe of a restored control: the predicate's own outcome, except that a
// probe the protected scope covers decides nothing, because the gateway never
// denies there.
func restoredProbeOutcome(cfg contract.TargetConfig, match *contract.CompiledMatch, candidate probeRequest) policy.Outcome {
	r := policy.FromHTTP(candidate.method, candidate.uri(), candidate.headers)
	// As the gateway carves it out: for a path compared without regard to case, in every case.
	scope := action.ProtectedScope(cfg)
	if (policy.Protected{Routes: scope.Routes, Methods: scope.Methods}).CarvedOut(match, &r) {
		return policy.Indeterminate
	}
	return predicateOutcome(cfg, match, candidate)
}

// predicateOutcome evaluates the compiled predicate alone over a candidate
// probe. It says whether the probe was built right, and nothing about the
// protected scope: a probe the protected scope now covers must still be sent,
// so that the gateway's answer, not the plan, records that the control has no
// effect there.
func predicateOutcome(cfg contract.TargetConfig, match *contract.CompiledMatch, candidate probeRequest) policy.Outcome {
	r := policy.FromHTTP(candidate.method, candidate.uri(), candidate.headers)
	if candidate.source != "" {
		addr, err := netip.ParseAddr(candidate.source)
		trust := cfg.Trust()
		r.Client = policy.Client{Resolved: err == nil, Addr: addr, TrustRule: trust.RuleID, TrustRevision: trust.Revision}
	}
	if match.Body != nil {
		r.Body = &bodymatch.Body{Prefix: candidate.body, Complete: true, ContentType: candidate.headers.Get("Content-Type")}
	}
	return policy.Evaluate(match, &r)
}
