package capture

import (
	"sync"

	"github.com/drost-ai/sentry/internal/contract"
)

// bodyGuard decides, while a request body is forwarded, the body clauses
// that the inspected prefix left undecided because the body is longer
// (Decision.Deferred). It is given every byte of the body before the byte
// may be forwarded, and says how much of the body may be: an enforced deny
// holds back the parts its conditions are on until they are judged, and the
// end of the body until all of it is. When one decides to deny, nothing
// more is forwarded, so the request never completes at the upstream.
//
// The transport reads the body on its own goroutine; the handler asks for
// the outcome on another.
type bodyGuard struct {
	mu      sync.Mutex
	pending []*DeferredBody
	settled []*DeferredBody
	total   int64 // the bytes of the body given so far
	hold    int64 // where forwarding stopped, once denied
	denied  *DeferredBody
	// passed and matched are parallel to settled: what each came to.
	results []guardResult
}

type guardResult struct {
	outcome, reason string
	matched         bool
}

// newBodyGuard takes over the decision's deferred clauses, whose streams
// have read the first prefix bytes of the body.
func newBodyGuard(deferred []*DeferredBody, prefix int64) *bodyGuard {
	g := &bodyGuard{pending: append([]*DeferredBody(nil), deferred...), total: prefix}
	g.collect()
	return g
}

// write gives the guard the next bytes of the body.
func (g *bodyGuard) write(p []byte) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.denied != nil {
		return
	}
	g.total += int64(len(p))
	for _, d := range g.pending {
		d.Stream.Write(p)
	}
	g.collect()
}

// end tells the guard that the body has ended: every clause is decided.
func (g *bodyGuard) end() {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.denied != nil {
		return
	}
	for _, d := range g.pending {
		d.Stream.End()
	}
	g.collect()
}

// collect settles the clauses that have been decided. Locked by the caller.
func (g *bodyGuard) collect() {
	keep := g.pending[:0]
	for _, d := range g.pending {
		res, decided := d.Stream.Result()
		if !decided {
			keep = append(keep, d)
			continue
		}
		matched := res.Outcome == contract.InspectMatch || res.Outcome == contract.InspectIndeterminate && d.IndeterminateMatches
		g.settled = append(g.settled, d)
		g.results = append(g.results, guardResult{outcome: res.Outcome, reason: res.Reason, matched: matched})
		if matched && d.Kind == "denied" && g.denied == nil {
			g.denied = d
		}
	}
	g.pending = keep
	if g.denied != nil {
		// Forwarding stops where it is: at most what every clause had let go, the denying one included.
		g.hold = g.denied.Stream.Safe()
		for _, d := range g.pending {
			if d.Kind == "denied" {
				g.hold = min(g.hold, d.Stream.Safe())
			}
		}
	}
}

// safe is how many bytes of the body, from its start, may be forwarded.
func (g *bodyGuard) safe() int64 {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.denied != nil {
		return g.hold
	}
	safe := g.total
	for _, d := range g.pending {
		if d.Kind == "denied" { // what stops nothing holds nothing back
			safe = min(safe, d.Stream.Safe())
		}
	}
	return safe
}

// deny is the denial the guard decided on, nil if it has not.
func (g *bodyGuard) deny() *Deny {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.denied == nil {
		return nil
	}
	return &g.denied.Deny
}

// finish completes the decision with what the guard decided, when the
// request is over: the denial, the policies and rules that matched, and each
// clause's result in the inspection record. A clause the request ended
// before deciding (the client left, the upstream answered first, another
// policy denied) is recorded as not decided. It reports whether anything
// matched.
func (g *bodyGuard) finish(decision *Decision) (hit bool) {
	g.mu.Lock()
	defer g.mu.Unlock()
	result := func(d *DeferredBody, outcome, reason, applied string) {
		if d.Result == nil {
			return
		}
		d.Result.Outcome, d.Result.Reason, d.Result.Applied, d.Result.Streamed = outcome, reason, applied, true
		if decision.Inspection == nil {
			return
		}
		for i := range decision.Inspection.Results {
			if r := &decision.Inspection.Results[i]; r.PolicyID == d.Result.PolicyID && r.Revision == d.Result.Revision {
				*r = *d.Result
			}
		}
	}
	for i, d := range g.settled {
		res := g.results[i]
		indeterminate := res.outcome == contract.InspectIndeterminate
		switch {
		case !res.matched && indeterminate:
			result(d, res.outcome, res.reason, "indeterminate_passed")
			continue
		case !res.matched:
			result(d, res.outcome, res.reason, "passed")
			continue
		}
		hit = true
		switch d.Kind {
		case "detected":
			detection := d.Detection
			detection.Indeterminate = indeterminate
			decision.Detections = append(decision.Detections, detection)
		case "would_deny":
			result(d, res.outcome, res.reason, "would_deny")
			decision.Matches = append(decision.Matches, contract.PolicyMatch{PolicyID: d.Deny.PolicyID, Revision: d.Deny.Revision, ActionID: d.Deny.ActionID,
				Kind: "deny", Mode: contract.ModeSimulate, Effect: "would_deny", Indeterminate: indeterminate})
		default:
			applied := "denied"
			if indeterminate {
				applied = "indeterminate_denied"
			}
			result(d, res.outcome, res.reason, applied)
			decision.Matches = append(decision.Matches, contract.PolicyMatch{PolicyID: d.Deny.PolicyID, Revision: d.Deny.Revision, ActionID: d.Deny.ActionID,
				Kind: "deny", Mode: contract.ModeEnforce, Effect: "denied", Indeterminate: indeterminate})
			if decision.Deny == nil && d == g.denied {
				deny := d.Deny
				decision.Deny = &deny
			}
		}
	}
	for _, d := range g.pending {
		result(d, contract.InspectIndeterminate, contract.InspectBodyIncomplete, "not_decided")
	}
	return hit
}
