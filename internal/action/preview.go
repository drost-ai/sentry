package action

import (
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"sort"
	"time"

	"github.com/drost-ai/sentry/internal/bodymatch"
	"github.com/drost-ai/sentry/internal/contract"
	"github.com/drost-ai/sentry/internal/policy"
	"github.com/drost-ai/sentry/internal/store"
)

// PreviewValidity is how long a preview may be cited.
const PreviewValidity = 5 * time.Minute

// Bounds on the body work of one preview: recorded bytes read, and
// matching cost in instruction-bytes (bodymatch.Matcher.Cost; about 0.7 s
// worst case on the development host). Records beyond either are not
// inspected: indeterminate, never a non-match.
const (
	previewBodyBytes = 64 << 20
	previewBodyCost  = 1 << 27
)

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
	bodyMax := inspectBound(in)
	if bodyMax > 0 {
		prev.Inspection = contract.RepresentationPayloadBytes
		prev.Method = "recent_observations+recorded_body_prefixes+labeled_samples (" + bodymatch.Version + ")"
	}
	bodyBytes, bodyCost := int64(previewBodyBytes), int64(previewBodyCost)
	matchers := bodyMatchers(in)
	selective := 0 // observations recorded in hit_only capture
	err := tx.RecentObservations(cfg.Target, now.Add(-window), limits.MaxBaselineSamples+1, func(obs contract.Observation) error {
		if obs.Kind != contract.KindHTTPTransaction {
			return nil
		}
		if obs.Probe {
			prev.Baseline.ExcludedProbes++
			return nil
		}
		if obs.CapturePolicy.Profile == contract.CaptureProfileHitOnly {
			// A gateway in hit_only capture records a request only when a
			// policy or a detector matched it. Those records are not a
			// sample of the target's traffic. Over them the matched
			// fraction would say how much of what was already matched the
			// predicate matches: high for a well-aimed deny of an attack
			// that was just recorded, and near zero for a broad deny of a
			// route nothing has matched yet. They are left out, as probes
			// are, and a baseline without enough other observations is
			// insufficient: the grant's on_insufficient_baseline decides.
			selective++
			return nil
		}
		if obs.Stage == contract.StageOpen && obs.HTTP != nil && obs.HTTP.RequestID != "" {
			// A live transaction counts once: through its final record
			// when it has one, otherwise through this open record.
			e, err := tx.Transaction(cfg.Target, obs.HTTP.RequestID)
			if err != nil {
				return err
			}
			if e != nil && e.State != contract.StageOpen {
				return nil
			}
			prev.Baseline.OpenTransactions++
		}
		if prev.Baseline.Considered == limits.MaxBaselineSamples {
			prev.Baseline.Truncated = true
			return store.ErrStop
		}
		rec, _, err := tx.RawRecord(obs.EvidenceID)
		if errors.Is(err, store.ErrEvicted) || errors.Is(err, store.ErrExpired) {
			// The record's bytes were evicted to the archive, which a
			// transaction cannot read, or its raw period ended while its
			// derived data is still inside the baseline window: its
			// outcome is unknown, so it counts as matched and
			// indeterminate (a wider impact estimate, never a narrower
			// one). A preview never fails because a sample aged.
			prev.Baseline.Considered++
			prev.Baseline.Indeterminate++
			prev.Baseline.Matched++
			if obs.ObservedAt.After(newest) {
				newest = obs.ObservedAt
			}
			for _, id := range obs.HTTP.RouteIDs {
				ri := routeTotals[id]
				if ri == nil {
					ri = &contract.RouteImpact{RouteID: id}
					routeTotals[id] = ri
				}
				ri.Total++
				ri.Matched++
			}
			if obs.Source != nil {
				sources[obs.Source.Key] = true
			}
			return nil
		}
		if err != nil {
			return err
		}
		prev.Baseline.Considered++
		if obs.ObservedAt.After(newest) {
			newest = obs.ObservedAt
		}
		req := policy.FromRecord(rec.HTTP)
		// unknownBody: the evidence cannot show the body the gateway would
		// inspect (a gap, a transaction still open, or past this preview's
		// budget). Its outcome at the gateway is unknown, so a deny counts
		// it as matched whatever its on_indeterminate.
		unknownBody := false
		if bodyMax > 0 && bodyRelevant(in, &req) {
			if bodyBytes > 0 && bodyCost > 0 {
				if req.Body, err = recordedBody(tx, obs.EvidenceID, rec, bodyMax); err != nil {
					return err
				}
				bodyBytes -= int64(len(req.Body.Prefix))
				for _, m := range matchers {
					bodyCost -= m.Cost(len(req.Body.Prefix))
				}
				prev.Baseline.BodiesInspected++
				unknownBody = req.Body.Stop == contract.InspectStopNotRead || obs.Stage == contract.StageOpen
			} else {
				unknownBody = true
			}
		}
		matched, indeterminate, bodyIndeterminate := applies(in, &req, protected)
		if bodyIndeterminate {
			prev.Baseline.BodiesIndeterminate++
		}
		if unknownBody {
			prev.Baseline.BodiesUnknown++
			if in.actionType == contract.ActionRequestDeny && !protected.CarvedOut(&in.match, &req) {
				matched, indeterminate = true, true
			}
		}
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
	if selective > 0 {
		prev.Reasons = append(prev.Reasons, fmt.Sprintf("%d observations recorded in hit_only capture were left out: they are matched requests, not a traffic sample", selective))
	}
	if prev.Baseline.Indeterminate > 0 {
		prev.Reasons = append(prev.Reasons, "some observations were indeterminate and counted per on_indeterminate")
	}
	if prev.Baseline.BodiesIndeterminate > 0 {
		prev.Reasons = append(prev.Reasons, fmt.Sprintf("%d recorded bodies were indeterminate for the body clause; counted per on_indeterminate, not as non-matches", prev.Baseline.BodiesIndeterminate))
	}
	if prev.Baseline.BodiesUnknown > 0 {
		prev.Reasons = append(prev.Reasons, fmt.Sprintf("%d recorded bodies are not fully in evidence (gap, still open, preview budget); a deny counts them as matched", prev.Baseline.BodiesUnknown))
	}
	if prev.Baseline.OpenTransactions > 0 {
		prev.Reasons = append(prev.Reasons, fmt.Sprintf("%d observations are transactions still open; only what had arrived was evaluated", prev.Baseline.OpenTransactions))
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
		// A labeled sample is the whole request: without body_base64 it has
		// no body.
		body, _ := base64.StdEncoding.DecodeString(sample.BodyBase64)
		req.Body = &bodymatch.Body{Prefix: body, Complete: true, Stop: contract.InspectStopEnd, ContentEncoding: req.Headers.Values("Content-Encoding"), ContentType: req.Headers.Get("Content-Type"), ContentTypes: req.Headers.Values("Content-Type")}
		if a, err := netip.ParseAddr(sample.ClientIP); err == nil {
			// A labeled sample's source is a direct client under the
			// target's current trust rule.
			trust := cfg.Trust()
			req.Client = policy.Client{Resolved: true, Addr: a, TrustRule: trust.RuleID, TrustRevision: trust.Revision}
		}
		matched, _, _ := applies(in, &req, protected)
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

// applies reports whether the proposal would affect req at the gateway,
// whether that was decided on indeterminate input, and whether a body
// clause it reached was indeterminate.
func applies(in impactInput, req *policy.Request, protected policy.Protected) (matched, indeterminate, bodyIndeterminate bool) {
	if in.actionType == contract.ActionPolicyExemption {
		// An exemption only matters for traffic its deny would block.
		denied, _, denyBody := matchDetail(in.exempts, req)
		if !denied || protected.CarvedOut(in.exempts, req) {
			return false, false, denyBody
		}
		matched, indeterminate, bodyIndeterminate = matchDetail(&in.match, req)
		return matched, indeterminate, bodyIndeterminate || denyBody
	}
	// What the gateway carves out of the policy, the preview does not count as
	// touched by it: for a path compared without regard to case, in every case.
	if protected.CarvedOut(&in.match, req) {
		return false, false, false
	}
	return matchDetail(&in.match, req)
}

// matchDetail is policy.Matches with the body clause's indeterminacy.
func matchDetail(m *contract.CompiledMatch, req *policy.Request) (matched, indeterminate, bodyIndeterminate bool) {
	d := policy.EvaluateDetail(m, req)
	bodyIndeterminate = d.Body != nil && d.Body.Outcome == contract.InspectIndeterminate
	switch d.Outcome {
	case policy.Match:
		return true, false, bodyIndeterminate
	case policy.Indeterminate:
		return m.OnIndeterminate == "match", true, bodyIndeterminate
	}
	return false, d.BodyPassed, bodyIndeterminate
}

// inspectBound is the largest body inspection bound the proposal needs
// (0 when neither it nor the deny it carves from has a body clause).
func inspectBound(in impactInput) int {
	n := int64(0)
	if in.match.Body != nil {
		n = in.match.Body.MaxInspectBytes
	}
	if in.exempts != nil && in.exempts.Body != nil {
		n = max(n, in.exempts.Body.MaxInspectBytes)
	}
	return int(n)
}

// bodyRelevant: some body clause in the proposal is reached for req.
func bodyRelevant(in impactInput, req *policy.Request) bool {
	if in.match.Body != nil && policy.MetadataOutcome(&in.match, req) != policy.NoMatch {
		return true
	}
	return in.exempts != nil && in.exempts.Body != nil && policy.MetadataOutcome(in.exempts, req) != policy.NoMatch
}

// bodyMatchers are the prepared matchers of the proposal's body clauses.
func bodyMatchers(in impactInput) []*bodymatch.Matcher {
	var out []*bodymatch.Matcher
	for _, m := range []*contract.CompiledMatch{&in.match, in.exempts} {
		if m != nil && m.Body != nil {
			if bm, err := bodymatch.For(m.Body); err == nil {
				out = append(out, bm)
			}
		}
	}
	return out
}

// recordedBody is the inspected view of a recorded request body: its first
// max bytes, and why it is not complete when it is not.
func recordedBody(tx *store.Tx, evidenceID string, rec *contract.ProducerRecord, max int) (*bodymatch.Body, error) {
	acct := rec.HTTP.Request.Body
	hdrs := http.Header(rec.HTTP.Request.Headers)
	b := &bodymatch.Body{ContentEncoding: hdrs.Values("Content-Encoding"), ContentType: hdrs.Get("Content-Type"), ContentTypes: hdrs.Values("Content-Type"), Stop: contract.InspectStopEnd}
	if acct.Retained > 0 {
		prefix, err := tx.RecordBodyPrefix(evidenceID, rec, contract.PartRequestBody, max)
		if err != nil {
			return nil, err
		}
		b.Prefix = prefix
	}
	b.Complete = acct.Complete && acct.Retained == acct.Received && int64(len(b.Prefix)) == acct.Retained
	switch {
	case b.Complete:
	case acct.Retained > int64(len(b.Prefix)) && len(b.Prefix) == max:
		b.Stop = contract.InspectStopLimit
	case !acct.Complete:
		b.Stop = contract.InspectStopAborted
	default:
		// The evidence does not hold every received byte.
		b.Stop = contract.InspectStopNotRead
	}
	return b, nil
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
