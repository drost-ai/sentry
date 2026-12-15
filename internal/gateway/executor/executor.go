// Package executor is the gateway side of the action boundary. It holds the
// executor credential (never a defender or admin credential), long-polls the
// platform for the target's desired policy set, validates and installs it
// atomically in a local table that the capture middleware consults for every
// request, and acknowledges what it installed.
//
// Enforcement is local: policies are evaluated in the request path without
// contacting the platform, and each policy stops applying at its lease end on
// the gateway's own clock even if the platform or the issuing agent is
// unreachable. The local deadline is the earlier of the absolute expiry and
// the remaining lease measured from the platform's clock at fetch time, so
// clock skew can shorten but never extend a control. The installed set is
// cached so enforcement survives a gateway restart while the platform is
// down. Policies can carry evidence-derived values (the path behind an
// opaque handle), so the cache is sealed with authenticated encryption under
// the spool key and bound to the target; a cache that fails authentication
// is discarded and reported, never trusted.
package executor

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"sync/atomic"
	"time"

	"github.com/drost-ai/sentry/internal/apiclient"
	"github.com/drost-ai/sentry/internal/bodymatch"
	"github.com/drost-ai/sentry/internal/contract"
	"github.com/drost-ai/sentry/internal/gateway/capture"
	"github.com/drost-ai/sentry/internal/policy"
	"github.com/drost-ai/sentry/internal/seal"
)

const cacheFormat = "drost.sentry.policy-cache.v2"

type activePolicy struct {
	pol         contract.GatewayPolicy
	notBefore   time.Time
	localExpiry time.Time
}

type table struct {
	revision    uint64
	incarnation string
	protected   policy.Protected
	denies      []activePolicy
	exempts     []activePolicy
	detections  []contract.CompiledDetectionRule
}

// Stats are executor counters.
type Stats struct {
	SetsApplied    atomic.Int64
	Rejected       atomic.Int64
	Connected      atomic.Bool
	LastAppliedRev atomic.Uint64
	LastAckNanos   atomic.Int64
	CacheLoaded    atomic.Bool
	CacheRejected  atomic.Bool
	SkewMillis     atomic.Int64
}

// Executor syncs and enforces policies for one target.
type Executor struct {
	target     string
	trustRule  string
	trustRev   int
	client     *apiclient.Client
	cachePath  string
	key        *seal.Key
	log        *slog.Logger
	now        func() time.Time
	current    atomic.Pointer[table]
	pendingAck atomic.Bool
	lastSet    atomic.Pointer[contract.PolicySet]
	Stats      Stats
	// instance identifies this process to the platform (executor-ack v2).
	instance contract.ExecutorInstance
}

// New creates an executor. key is the gateway spool key (it seals the
// policy cache).
func New(target string, client *apiclient.Client, stateDir string, key *seal.Key, log *slog.Logger) *Executor {
	e := &Executor{target: target, client: client, cachePath: filepath.Join(stateDir, "policy-cache.sealed"), key: key, log: log, now: time.Now, trustRule: contract.DirectTrustRule, trustRev: 1}
	e.current.Store(&table{})
	return e
}

// instanceFile holds the executor's lineage and start counter.
const instanceFile = "executor-instance.json"

// StartInstance gives this process its instance identity: the state
// directory's lineage (random, created once) and a start counter one above
// the last, persisted before the process acknowledges anything. A
// replacement process with a fresh state directory gets a new lineage.
func (e *Executor) StartInstance() error {
	path := filepath.Join(filepath.Dir(e.cachePath), instanceFile)
	var inst contract.ExecutorInstance
	if data, err := os.ReadFile(path); err == nil {
		if err := json.Unmarshal(data, &inst); err != nil || inst.Lineage == "" {
			return fmt.Errorf("executor instance file %s is unreadable", path)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	} else {
		inst.Lineage = contract.NewEpoch() // 26 random base32 characters
	}
	inst.Counter++
	data, _ := json.Marshal(inst)
	if err := writeAtomic(path, data); err != nil {
		return err
	}
	e.instance = inst
	return nil
}

// Instance returns this process's executor instance.
func (e *Executor) Instance() contract.ExecutorInstance { return e.instance }

// SetTrust sets the client-identity trust rule this gateway applies. A
// policy with a source clause bound to another rule or revision is rejected
// at installation.
func (e *Executor) SetTrust(rule string, revision int) { e.trustRule, e.trustRev = rule, revision }

type cacheFile struct {
	Format    string                  `json:"format"`
	Target    string                  `json:"target"`
	Set       contract.PolicySet      `json:"set"`
	Deadlines map[string][2]time.Time `json:"deadlines"`
}

func (e *Executor) cacheContext() string { return cacheFormat + "/" + e.target }

// maxCache bounds the opened cache (256 policies of bounded size).
const maxCache = 8 << 20

// LoadCache installs the cached set from a previous run, minus anything
// already expired, so enforcement continues while the platform is
// unreachable. The cached set is acknowledged on the next connection.
func (e *Executor) LoadCache() error {
	// The v1 cache (policy-cache.json) was MAC-protected plaintext. It is
	// never read; it is removed so the policies it held do not stay on disk.
	if err := os.Remove(filepath.Join(filepath.Dir(e.cachePath), "policy-cache.json")); err == nil {
		e.log.Warn("removed the legacy plaintext policy cache; the sealed cache replaces it")
	}
	data, err := os.ReadFile(e.cachePath)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	var c cacheFile
	plain, err := seal.OpenBytes(e.key, e.cacheContext(), data, maxCache)
	if err == nil {
		err = json.Unmarshal(plain, &c)
	}
	if err != nil || c.Format != cacheFormat || c.Target != e.target {
		e.Stats.CacheRejected.Store(true)
		e.log.Error("policy cache failed authentication; discarded until the platform is reachable")
		return nil
	}
	t, _ := e.build(c.Set, c.Deadlines)
	e.current.Store(t)
	e.lastSet.Store(&c.Set)
	e.Stats.CacheLoaded.Store(true)
	e.Stats.LastAppliedRev.Store(c.Set.SetRevision)
	e.pendingAck.Store(true)
	e.log.Info("policy cache loaded", "set_revision", c.Set.SetRevision, "policies", len(t.denies)+len(t.exempts))
	return nil
}

// build validates a set and produces the evaluation table plus per-policy
// results. deadlines, when given (from the cache), pin previously computed
// local windows so a restart cannot extend them.
func (e *Executor) build(set contract.PolicySet, deadlines map[string][2]time.Time) (*table, []contract.PolicyApplyResult) {
	now := e.now()
	t := &table{revision: set.SetRevision, incarnation: set.Incarnation, protected: policy.Protected{Routes: set.Protected.Routes, Methods: set.Protected.Methods}}
	var results []contract.PolicyApplyResult
	for _, p := range set.Policies {
		res := contract.PolicyApplyResult{PolicyID: p.PolicyID, Revision: p.Revision, ActionID: p.ActionID, Result: "applied"}
		err := p.Validate()
		if err == nil && (p.Format != contract.FormatGatewayPolicy || p.Target != e.target) {
			err = errors.New("policy is for another target or format")
		}
		if err == nil && p.Match.Source != nil && (p.Match.Source.TrustRule != e.trustRule || p.Match.Source.TrustRevision != e.trustRev) {
			err = fmt.Errorf("source clause is bound to trust rule %s revision %d; this gateway applies %s revision %d",
				p.Match.Source.TrustRule, p.Match.Source.TrustRevision, e.trustRule, e.trustRev)
		}
		if err != nil {
			res.Result, res.Error = "rejected", truncate(err.Error(), 200)
			results = append(results, res)
			continue
		}
		var nb, exp time.Time
		if d, ok := deadlines[p.PolicyID]; ok {
			nb, exp = d[0], d[1]
		} else {
			nb, exp = localWindow(p, set.ServerTime, now)
		}
		if !now.Before(exp) {
			res.Result = "expired_locally"
			results = append(results, res)
			continue
		}
		ap := activePolicy{pol: p, notBefore: nb, localExpiry: exp}
		if p.Kind == "exemption" {
			t.exempts = append(t.exempts, ap)
		} else {
			t.denies = append(t.denies, ap)
		}
		results = append(results, res)
	}
	sort.Slice(t.denies, func(i, j int) bool { return t.denies[i].pol.PolicyID < t.denies[j].pol.PolicyID })
	for _, dr := range set.DetectionRules {
		if err := dr.Validate(); err != nil {
			continue
		}
		if dr.Target != e.target {
			continue
		}
		if dr.Match.Source != nil && (dr.Match.Source.TrustRule != e.trustRule || dr.Match.Source.TrustRevision != e.trustRev) {
			continue
		}
		t.detections = append(t.detections, dr)
	}
	sort.Slice(t.detections, func(i, j int) bool { return t.detections[i].RuleID < t.detections[j].RuleID })
	return t, results
}

// localWindow converts a policy's validity to the local clock without ever
// lengthening it.
func localWindow(p contract.GatewayPolicy, serverTime, localNow time.Time) (time.Time, time.Time) {
	exp := p.ExpiresAt
	if !serverTime.IsZero() {
		if rel := localNow.Add(p.ExpiresAt.Sub(serverTime)); rel.Before(exp) {
			exp = rel
		}
	}
	nb := p.NotBefore
	if !serverTime.IsZero() {
		nb = localNow.Add(p.NotBefore.Sub(serverTime))
	}
	return nb, exp
}

func truncate(s string, n int) string {
	if len(s) > n {
		return s[:n]
	}
	return s
}

// Apply installs a set atomically, persists the cache and returns results.
func (e *Executor) Apply(set contract.PolicySet) ([]contract.PolicyApplyResult, error) {
	if set.Target != e.target || set.Format != contract.FormatPolicySet {
		return nil, errors.New("policy set is for another target or format")
	}
	now := e.now()
	e.Stats.SkewMillis.Store(now.Sub(set.ServerTime).Milliseconds())
	t, results := e.build(set, nil)
	deadlines := map[string][2]time.Time{}
	for _, ap := range append(append([]activePolicy{}, t.denies...), t.exempts...) {
		deadlines[ap.pol.PolicyID] = [2]time.Time{ap.notBefore, ap.localExpiry}
	}
	if err := e.writeCache(cacheFile{Format: cacheFormat, Target: e.target, Set: set, Deadlines: deadlines}); err != nil {
		// Enforce anyway; a missing cache only matters after a restart
		// while the platform is down.
		e.log.Error("policy cache write failed", "error_class", fmt.Sprintf("%T", err))
	}
	e.current.Store(t)
	e.lastSet.Store(&set)
	e.Stats.SetsApplied.Add(1)
	e.Stats.LastAppliedRev.Store(set.SetRevision)
	for _, r := range results {
		if r.Result == "rejected" {
			e.Stats.Rejected.Add(1)
		}
	}
	return results, nil
}

func (e *Executor) writeCache(c cacheFile) error {
	plain, err := json.Marshal(c)
	if err != nil {
		return err
	}
	sealed, err := seal.SealBytes(e.key, e.cacheContext(), plain)
	if err != nil {
		return err
	}
	return writeAtomic(e.cachePath, sealed)
}

func writeAtomic(path string, data []byte) error {
	tmp := path + ".tmp"
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	_, werr := f.Write(data)
	serr := f.Sync()
	cerr := f.Close()
	if err := errors.Join(werr, serr, cerr); err != nil {
		os.Remove(tmp)
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		return err
	}
	d, err := os.Open(filepath.Dir(path))
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}

// Decide implements capture.Decider. It runs in the request path, never
// blocks and never contacts the platform. body is the inspected request
// body, or nil before inspection: active body policies whose other clauses
// do not rule the request out then set NeedsBody, and the caller inspects
// the body and decides again. Without a body such a policy is
// indeterminate (not_inspected).
func (e *Executor) Decide(r *http.Request, path contract.PathResult, query contract.QueryResult, client policy.Client, body *bodymatch.Body) capture.Decision {
	t := e.current.Load()
	now := e.now()
	d := capture.Decision{Evaluated: true, SetRevision: t.revision}
	req := policy.Request{Method: r.Method, Path: path, Query: query, Headers: r.Header, Client: client, Body: body}
	protected := t.protected.Covers(&req)
	// deferred is the stream that goes on deciding a body clause the
	// inspected prefix left undecided because the body is longer: nil when
	// the clause cannot be decided that way, or when anything else about
	// the request is undecided too.
	deferred := func(m *contract.CompiledMatch, outcome, reason string) *bodymatch.Stream {
		if body == nil || outcome != contract.InspectIndeterminate || reason != contract.InspectOverBudget || policy.MetadataOutcome(m, &req) != policy.Match {
			return nil
		}
		bm, err := bodymatch.For(m.Body)
		if err != nil {
			return nil
		}
		return bm.Stream(body)
	}
	// streamed is what a stream that is already decided says of a policy.
	streamed := func(m *contract.CompiledMatch, st *bodymatch.Stream) (res bodymatch.Result, matched, indeterminate bool) {
		res, _ = st.Result()
		indeterminate = res.Outcome == contract.InspectIndeterminate
		matched = res.Outcome == contract.InspectMatch || indeterminate && indeterminateMatches(m)
		return res, matched, indeterminate
	}
	// decidedWith notes the matcher a body clause that was evaluated is compiled for.
	decidedWith := func(b *contract.CompiledBody) {
		if body != nil && (d.BodyMatcher == "" || b.Matcher == contract.BodyMatcherVersionV2) {
			d.BodyMatcher = b.Matcher
		}
	}
	// evaluate applies a policy and notes its body clause's outcome.
	evaluate := func(ap activePolicy) (matched, indeterminate bool, res *contract.BodyInspectionMatch) {
		det := policy.EvaluateDetail(&ap.pol.Match, &req)
		switch det.Outcome {
		case policy.Match:
			matched = true
		case policy.Indeterminate:
			matched, indeterminate = ap.pol.Match.OnIndeterminate == "match", true
		}
		if det.Body != nil {
			decidedWith(ap.pol.Match.Body)
			if body == nil {
				d.NeedsBody = max(d.NeedsBody, ap.pol.Match.Body.MaxInspectBytes)
			} else if !protected || ap.pol.Kind == "exemption" {
				res = &contract.BodyInspectionMatch{PolicyID: ap.pol.PolicyID, Revision: ap.pol.Revision, Outcome: det.Body.Outcome, Reason: det.Body.Reason}
				d.BodyResults = append(d.BodyResults, res)
			}
			indeterminate = indeterminate || det.BodyPassed
		}
		return matched, indeterminate, res
	}
	exempted := map[string]bool{}
	for _, ap := range t.exempts {
		if now.Before(ap.notBefore) || !now.Before(ap.localExpiry) {
			continue
		}
		matched, ind, res := evaluate(ap)
		if res != nil {
			res.Applied = "not_exempted"
		}
		if matched {
			effect := "exempted"
			if ap.pol.Mode == contract.ModeSimulate {
				effect = "would_exempt"
			} else {
				exempted[ap.pol.ExemptsPolicy] = true
			}
			if res != nil {
				res.Applied = effect
			}
			d.Matches = append(d.Matches, contract.PolicyMatch{PolicyID: ap.pol.PolicyID, Revision: ap.pol.Revision, ActionID: ap.pol.ActionID, Kind: "exemption", Mode: ap.pol.Mode, Effect: effect, Indeterminate: ind})
		}
	}
	if !protected {
		for _, ap := range t.denies {
			if now.Before(ap.notBefore) || !now.Before(ap.localExpiry) {
				continue
			}
			// A policy whose path is compared without regard to case is for an
			// application that routes that way. The protected scope is carved
			// out of it in every case, as it is carved out of every policy in
			// the case it is written in.
			if p := ap.pol.Match.Path; p != nil && p.ASCIICaseInsensitive && t.protected.CoversFolded(&req) {
				continue
			}
			matched, ind, res := evaluate(ap)
			if res != nil && !exempted[ap.pol.PolicyID] {
				// A clause on the parts of an upload longer than the inspected prefix is
				// decided on the rest of it as it arrives, and not by the limit.
				if st := deferred(&ap.pol.Match, res.Outcome, res.Reason); st != nil {
					if _, decided := st.Result(); !decided {
						kind := "denied"
						if ap.pol.Mode == contract.ModeSimulate {
							kind = "would_deny"
						}
						res.Applied, res.Streamed = "not_decided", true
						d.Deferred = append(d.Deferred, &capture.DeferredBody{Stream: st, Kind: kind, IndeterminateMatches: indeterminateMatches(&ap.pol.Match), Result: res,
							Deny: capture.Deny{Status: ap.pol.DenyStatus, PolicyID: ap.pol.PolicyID, Revision: ap.pol.Revision, ActionID: ap.pol.ActionID}})
						continue
					}
					var sres bodymatch.Result
					sres, matched, ind = streamed(&ap.pol.Match, st)
					res.Outcome, res.Reason = sres.Outcome, sres.Reason
				}
			}
			if res != nil {
				res.Applied = bodyApplied(res, matched, exempted[ap.pol.PolicyID], ap.pol.Mode)
			}
			if !matched || exempted[ap.pol.PolicyID] {
				continue
			}
			if ap.pol.Mode == contract.ModeSimulate {
				d.Matches = append(d.Matches, contract.PolicyMatch{PolicyID: ap.pol.PolicyID, Revision: ap.pol.Revision, ActionID: ap.pol.ActionID, Kind: "deny", Mode: ap.pol.Mode, Effect: "would_deny", Indeterminate: ind})
				continue
			}
			d.Matches = append(d.Matches, contract.PolicyMatch{PolicyID: ap.pol.PolicyID, Revision: ap.pol.Revision, ActionID: ap.pol.ActionID, Kind: "deny", Mode: ap.pol.Mode, Effect: "denied", Indeterminate: ind})
			if d.Deny == nil {
				d.Deny = &capture.Deny{Status: ap.pol.DenyStatus, PolicyID: ap.pol.PolicyID, Revision: ap.pol.Revision, ActionID: ap.pol.ActionID}
			}
		}
	}
	// Custom detection rules evaluate even on protected routes; they never
	// deny traffic and only signal capture + incident escalation.
	for _, dr := range t.detections {
		det := policy.EvaluateDetail(&dr.Match, &req)
		if det.Body != nil && body == nil {
			d.NeedsBody = max(d.NeedsBody, dr.Match.Body.MaxInspectBytes)
		}
		if det.Body != nil {
			decidedWith(dr.Match.Body)
		}
		matched, ind := false, det.BodyPassed
		switch det.Outcome {
		case policy.Match:
			matched = true
		case policy.Indeterminate:
			matched, ind = dr.Match.OnIndeterminate == "match", true
		}
		detection := contract.DetectionMatch{
			RuleID:             dr.RuleID,
			RuleName:           dr.RuleName,
			ExternalFindingID:  dr.ExternalFindingID,
			ExternalFindingIDs: append([]string(nil), dr.ExternalFindingIDs...),
			Severity:           dr.Severity,
			Class:              dr.Class,
		}
		if det.Body == nil {
			det.Body = &bodymatch.Result{}
		}
		if st := deferred(&dr.Match, det.Body.Outcome, det.Body.Reason); st != nil {
			if _, decided := st.Result(); !decided {
				d.Deferred = append(d.Deferred, &capture.DeferredBody{Stream: st, Kind: "detected", IndeterminateMatches: indeterminateMatches(&dr.Match), Detection: detection})
				continue
			}
			_, matched, ind = streamed(&dr.Match, st)
		}
		if matched {
			detection.Indeterminate = ind
			d.Detections = append(d.Detections, detection)
		}
	}
	return d
}

// indeterminateMatches reports whether a body the clause cannot decide
// counts as matched: the clause does not pass what it cannot decide, and the
// policy treats what is undecided as a match.
func indeterminateMatches(m *contract.CompiledMatch) bool {
	return m.Body != nil && m.Body.OnIndeterminate != contract.BodyIndeterminatePass && m.OnIndeterminate == "match"
}

// bodyApplied is what a deny policy's body outcome led to.
func bodyApplied(res *contract.BodyInspectionMatch, matched, exempted bool, mode string) string {
	switch {
	case !matched && res.Outcome == contract.InspectIndeterminate:
		return "indeterminate_passed"
	case !matched:
		return "passed"
	case exempted:
		return "exempted"
	case mode == contract.ModeSimulate:
		return "would_deny"
	case res.Outcome == contract.InspectIndeterminate:
		return "indeterminate_denied"
	}
	return "denied"
}

// Installed returns the installed set revision and active policy count.
func (e *Executor) Installed() (uint64, int) {
	t := e.current.Load()
	now := e.now()
	n := 0
	for _, ap := range append(append([]activePolicy{}, t.denies...), t.exempts...) {
		if now.Before(ap.localExpiry) {
			n++
		}
	}
	return t.revision, n
}

// Incarnation returns the recovery history (restore incarnation) of the
// installed set ("" before any restore).
func (e *Executor) Incarnation() string { return e.current.Load().incarnation }

// Run syncs with the platform until ctx ends.
func (e *Executor) Run(ctx context.Context) {
	backoff := 200 * time.Millisecond
	for ctx.Err() == nil {
		if e.pendingAck.Load() {
			if set := e.lastSet.Load(); set != nil {
				_, results := e.build(*set, nil)
				// A stale_revision refusal means the platform already holds
				// a newer receipt; this one is obsolete.
				if err := e.ack(ctx, *set, results); err == nil || apiclient.Code(err) == contract.ErrStaleRevision {
					e.pendingAck.Store(false)
				}
			}
		}
		cur := e.current.Load()
		after := cur.revision
		set, err := e.client.PolicySet(ctx, after, cur.incarnation, 25*time.Second)
		if err != nil {
			e.Stats.Connected.Store(false)
			if ctx.Err() == nil {
				e.log.Warn("policy sync failed; continuing to enforce the installed set until leases end", "error", errClass(err))
			}
			select {
			case <-ctx.Done():
				return
			case <-time.After(backoff):
			}
			if backoff < 5*time.Second {
				backoff *= 2
			}
			continue
		}
		backoff = 200 * time.Millisecond
		e.Stats.Connected.Store(true)
		// A set of another recovery history replaces the installed one
		// whatever its revision.
		if set.SetRevision == after && set.Incarnation == cur.incarnation && !e.pendingAck.Load() && e.lastSet.Load() != nil {
			continue
		}
		results, err := e.Apply(set)
		if err != nil {
			e.log.Error("policy set rejected", "error", err.Error())
			continue
		}
		e.pendingAck.Store(e.ack(ctx, set, results) != nil)
	}
}

func (e *Executor) ack(ctx context.Context, set contract.PolicySet, results []contract.PolicyApplyResult) error {
	if results == nil {
		results = []contract.PolicyApplyResult{}
	}
	now := e.now()
	ack := contract.ExecutorAck{Format: contract.FormatExecutorAck, Target: e.target, SetRevision: set.SetRevision, AppliedAt: now, GatewayClock: now, Results: results}
	if set.MembershipGeneration > 0 || set.Incarnation != "" {
		// A target with gateway membership counts this executor's
		// acknowledgment per instance and generation, and a restored
		// platform accepts only acknowledgments that name the set's
		// recovery history (executor-ack v2).
		inst := e.instance
		ack.Format, ack.Instance, ack.MembershipGeneration = contract.FormatExecutorAckV2, &inst, set.MembershipGeneration
		ack.TrustRule, ack.TrustRevision = e.trustRule, e.trustRev
		ack.Incarnation = set.Incarnation
	}
	err := e.client.Ack(ctx, ack)
	if err == nil {
		e.Stats.LastAckNanos.Store(now.UnixNano())
	}
	return err
}

// ReportRouteShapes uploads sanitized in-memory route metadata shapes to the platform.
func (e *Executor) ReportRouteShapes(ctx context.Context, snap contract.RouteShapeSnapshot) error {
	if e.client == nil {
		return nil
	}
	return e.client.ReportRouteShapes(ctx, snap)
}

func errClass(err error) string {
	if code := apiclient.Code(err); code != "" {
		return string(code)
	}
	return fmt.Sprintf("%T", err)
}
