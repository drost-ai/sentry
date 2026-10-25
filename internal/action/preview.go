package action

import (
	"net/http"
	"net/netip"
	"sort"
	"time"

	"github.com/drost-ai/sentry/internal/contract"
	"github.com/drost-ai/sentry/internal/policy"
	"github.com/drost-ai/sentry/internal/store"
)

// PreviewValidity is how long a preview may be cited.
const PreviewValidity = 5 * time.Minute

// impactInput is a compiled proposal to evaluate.
type impactInput struct {
	actionType string
	match      contract.CompiledMatch
	exempts    *contract.CompiledMatch // for exemptions: the deny it carves from
	digest     string
}

// computeImpact evaluates a proposal over the target's recent observed
// traffic and its platform-owned labeled samples, using the gateway's own
// matcher and protected-scope carve-out. Recent traffic is not assumed
// benign; the result estimates how much traffic the predicate touches.
func computeImpact(tx *store.Tx, cfg contract.TargetConfig, in impactInput, now time.Time) (contract.ImpactPreview, error) {
	limits := cfg.Limits
	window := time.Duration(limits.BaselineWindowSeconds) * time.Second
	prev := contract.ImpactPreview{
		Format: contract.FormatImpactPreview, Target: cfg.Target, Type: in.actionType, PredicateDigest: in.digest,
		ComputedAt: now, ValidUntil: now.Add(PreviewValidity), Reasons: []string{}, Protected: []contract.ProtectedViolation{},
		Inspection: "metadata_only", Method: "recent_observations+labeled_samples",
		Baseline: contract.BaselineImpact{WindowStart: now.Add(-window), WindowEnd: now, Routes: []contract.RouteImpact{}},
		Labeled:  contract.LabeledImpact{ConfigRevision: cfg.Revision, BenignMatched: []string{}, CanaryMatched: []string{}},
	}
	protected := protectedOf(cfg)
	routeTotals := map[string]*contract.RouteImpact{}
	sources := map[string]bool{}
	var newest time.Time
	err := tx.RecentObservations(cfg.Target, now.Add(-window), limits.MaxBaselineSamples+1, func(obs contract.Observation) error {
		if obs.Kind != contract.KindHTTPTransaction {
			return nil
		}
		if obs.Probe {
			prev.Baseline.ExcludedProbes++
			return nil
		}
		if prev.Baseline.Considered == limits.MaxBaselineSamples {
			prev.Baseline.Truncated = true
			return store.ErrStop
		}
		rec, _, err := tx.RawRecord(obs.EvidenceID)
		if err != nil {
			return err
		}
		prev.Baseline.Considered++
		if obs.ObservedAt.After(newest) {
			newest = obs.ObservedAt
		}
		req := policy.FromRecord(rec.HTTP)
		matched, indeterminate := applies(in, &req, protected)
		for _, id := range obs.HTTP.RouteIDs {
			ri := routeTotals[id]
			if ri == nil {
				ri = &contract.RouteImpact{RouteID: id}
				routeTotals[id] = ri
			}
			ri.Total++
			if matched {
				ri.Matched++
			}
		}
		if indeterminate {
			prev.Baseline.Indeterminate++
		}
		if matched {
			prev.Baseline.Matched++
			if obs.Source != nil {
				sources[obs.Source.Key] = true
			}
		}
		return nil
	})
	if err != nil {
		return prev, err
	}
	prev.Baseline.DistinctSources = len(sources)
	if prev.Baseline.Considered > 0 {
		prev.Baseline.MatchedFraction = float64(prev.Baseline.Matched) / float64(prev.Baseline.Considered)
		prev.Baseline.NewestSampleAgeS = int64(now.Sub(newest).Seconds())
	}
	ids := make([]string, 0, len(routeTotals))
	for id := range routeTotals {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	for _, id := range ids {
		prev.Baseline.Routes = append(prev.Baseline.Routes, *routeTotals[id])
	}

	var carved []string
	prev.Labeled, prev.Protected, carved = labeledAndProtected(cfg, in)
	if len(carved) > 0 {
		prev.Reasons = append(prev.Reasons, "protected routes carved out at the gateway: "+joinIDs(carved))
	}

	prev.State = "sufficient"
	switch {
	case prev.Baseline.Considered < limits.MinBaselineSamples:
		prev.State = "insufficient"
		prev.Reasons = append(prev.Reasons, "fewer recent observations than the target's min_baseline_samples")
	case prev.Baseline.NewestSampleAgeS > int64(limits.MaxBaselineAgeSeconds):
		prev.State = "stale"
		prev.Reasons = append(prev.Reasons, "newest observation is older than max_baseline_age_seconds")
	}
	if prev.Baseline.Indeterminate > 0 {
		prev.Reasons = append(prev.Reasons, "some observations were indeterminate under canonicalization and counted per on_indeterminate")
	}
	if prev.Baseline.Truncated {
		prev.Reasons = append(prev.Reasons, "baseline truncated at max_baseline_samples")
	}
	return prev, nil
}

// labeledAndProtected evaluates a proposal against the target's labeled
// samples and protected scope. It reads no traffic, so revalidation repeats
// it against the configuration in force now.
func labeledAndProtected(cfg contract.TargetConfig, in impactInput) (labeled contract.LabeledImpact, violations []contract.ProtectedViolation, carved []string) {
	labeled = contract.LabeledImpact{ConfigRevision: cfg.Revision, BenignMatched: []string{}, CanaryMatched: []string{}}
	violations = []contract.ProtectedViolation{}
	protected := protectedOf(cfg)
	for _, sample := range cfg.Samples {
		uri := sample.Path
		if sample.Query != "" {
			uri += "?" + sample.Query
		}
		req := policy.FromHTTP(sample.Method, uri, http.Header(sample.Headers))
		if a, err := netip.ParseAddr(sample.ClientIP); err == nil {
			// A labeled sample's source is a direct client under the
			// target's current trust rule.
			trust := cfg.Trust()
			req.Client = policy.Client{Resolved: true, Addr: a, TrustRule: trust.RuleID, TrustRevision: trust.Revision}
		}
		matched, _ := applies(in, &req, protected)
		switch sample.Label {
		case "benign":
			labeled.BenignSamples++
			if matched {
				labeled.BenignMatched = append(labeled.BenignMatched, sample.ID)
			}
		case "canary":
			labeled.CanarySamples++
			if matched {
				labeled.CanaryMatched = append(labeled.CanaryMatched, sample.ID)
				violations = append(violations, contract.ProtectedViolation{Kind: "sample", ID: sample.ID})
			}
		}
	}
	if in.actionType == contract.ActionRequestDeny {
		v, c := protectedViolations(cfg, in.match)
		violations, carved = append(violations, v...), c
	}
	return labeled, violations, carved
}

// applies reports whether the proposal would affect req at the gateway.
func applies(in impactInput, req *policy.Request, protected policy.Protected) (matched, indeterminate bool) {
	if in.actionType == contract.ActionPolicyExemption {
		// An exemption only matters for traffic its deny would block.
		denied, _ := policy.Matches(in.exempts, req)
		if !denied || protected.Covers(req) {
			return false, false
		}
		return policy.Matches(&in.match, req)
	}
	if protected.Covers(req) {
		return false, false
	}
	return policy.Matches(&in.match, req)
}

func protectedOf(cfg contract.TargetConfig) policy.Protected {
	scope := ProtectedScope(cfg)
	return policy.Protected{Routes: scope.Routes, Methods: scope.Methods}
}

func joinIDs(ids []string) string {
	out := ""
	for i, id := range ids {
		if i > 0 {
			out += ","
		}
		out += id
	}
	return out
}
