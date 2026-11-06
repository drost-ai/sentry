package detect

import "github.com/drost-ai/sentry/internal/contract"

// preparedRules contains pure results only. It carries no current ownership,
// checkpoint, burst state, deduplication or incident authority.
type preparedRules struct {
	findings []Finding
	ruleSet  string
}

func evaluatePrepared(in *Input) preparedRules {
	if in.Sensor != nil {
		return preparedRules{EvaluateSensor(in.Sensor), SensorRuleSetVersion}
	}
	return preparedRules{Evaluate(in), RuleSetVersion}
}

// apply filters and augments findings. Every transaction attempt owns fresh
// slices, including facts; an aborted attempt cannot rewrite prepared input.
func (p preparedRules) forAttempt() []Finding {
	out := make([]Finding, len(p.findings), len(p.findings)+1)
	copy(out, p.findings)
	for i := range out {
		out[i].Facts = append([]contract.Fact(nil), out[i].Facts...)
	}
	return out
}
