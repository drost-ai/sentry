// Package verify independently observes the effect of applied controls. It
// sends signed probe requests through the real gateway listener (the same
// path client traffic takes) and records what came back. A probe is never
// forwarded upstream, so verification cannot deliver attack-shaped requests
// to the application.
//
// An applied deny is verified only if a request built to match its predicate
// is denied by that exact policy revision and a control request that breaks
// one predicate clause passes. After release or expiry, the matching probe
// must no longer be denied by the policy. The executor's acknowledgment is
// never treated as verification.
package verify

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"time"

	"github.com/drost-ai/sentry/internal/action"
	"github.com/drost-ai/sentry/internal/contract"
	"github.com/drost-ai/sentry/internal/features"
	"github.com/drost-ai/sentry/internal/probe"
	"github.com/drost-ai/sentry/internal/seal"
	"github.com/drost-ai/sentry/internal/store"
	"github.com/drost-ai/sentry/internal/targets"
)

type job struct {
	actionID string
	release  bool
}

// Verifier runs probes.
type Verifier struct {
	store   *store.Store
	actions *action.Service
	key     *seal.Key
	client  *http.Client
	log     *slog.Logger
	queue   chan job
}

// New creates a verifier. key is the shared probe key; client may be nil.
func New(st *store.Store, actions *action.Service, key *seal.Key, client *http.Client, log *slog.Logger) *Verifier {
	if client == nil {
		client = &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{Proxy: nil, DisableKeepAlives: true}}
	}
	return &Verifier{store: st, actions: actions, key: key, client: client, log: log, queue: make(chan job, 1024)}
}

// Enqueue schedules verification of an applied control (or of its release).
func (v *Verifier) Enqueue(actionID string, release bool) {
	select {
	case v.queue <- job{actionID: actionID, release: release}:
	default:
		v.log.Warn("verification queue full; action left unverified", "action_id", actionID)
	}
}

// Run processes the queue until ctx ends.
func (v *Verifier) Run(ctx context.Context) {
	for {
		select {
		case <-ctx.Done():
			return
		case j := <-v.queue:
			if _, err := v.Verify(ctx, j.actionID, j.release); err != nil {
				v.log.Warn("verification error", "action_id", j.actionID, "error", err.Error())
			}
		}
	}
}

// probeRequest is a request to send through the gateway.
type probeRequest struct {
	kind     string // match | control
	expected string // deny | pass
	method   string
	path     string
	query    url.Values
	headers  http.Header
	expect   string // policy expected to deny (for deny expectations)
	// source, when set, is the client address the gateway evaluates the
	// probe as (a signed v2 probe), for source clauses.
	source string
}

// Verify probes now and records the result.
func (v *Verifier) Verify(ctx context.Context, actionID string, release bool) (contract.Verification, error) {
	result := contract.Verification{Format: contract.FormatVerification, State: "failed", Method: "gateway_http_probe", Probes: []contract.ProbeObservation{}}
	// Everything the probes need is read in this one transaction; nothing
	// below opens another while it is held (see store.Update).
	var a contract.Action
	var found bool
	var cfg contract.TargetConfig
	var probes []probeRequest
	var planErr error
	err := v.store.View(func(tx *store.Tx) error {
		var err error
		if a, found, err = action.LookupTx(tx, actionID); err != nil || !found || a.Mode == contract.ModeSimulate {
			return err
		}
		if cfg, err = targets.Get(tx, a.Target); err != nil {
			return err
		}
		probes, planErr = v.plan(tx, cfg, a, release)
		return nil
	})
	if err != nil || !found {
		return result, fmt.Errorf("action %s not found", actionID)
	}
	if a.Mode == contract.ModeSimulate {
		result.State, result.Method, result.Note = "not_applicable", "simulate_no_traffic_effect", "simulate mode changes no traffic"
		return result, v.actions.RecordVerification(actionID, result, release)
	}
	if err = planErr; err != nil {
		result.Note = truncate("cannot construct probes: "+err.Error(), 256)
		return result, v.actions.RecordVerification(actionID, result, release)
	}
	if cfg.ProbeBaseURL == "" {
		result.State, result.Note = "pending", "target configuration has no probe_base_url; effect not verified"
		return result, v.actions.RecordVerification(actionID, result, release)
	}
	passed := true
	for _, p := range probes {
		obs := v.send(ctx, cfg, p)
		if !obs.Passed {
			passed = false
		}
		result.Probes = append(result.Probes, obs)
	}
	now := time.Now().UTC()
	if passed && len(probes) > 0 {
		result.State, result.VerifiedAt = "verified", &now
		if release {
			result.Note = "policy no longer denies a matching request"
		}
	} else if len(probes) == 0 {
		result.State, result.Note = "pending", "no probe could be constructed for this predicate"
	} else {
		result.Note = "probe results did not match the expected effect"
	}
	return result, v.actions.RecordVerification(actionID, result, release)
}

// plan builds matching and control probes from the action's own predicate.
func (v *Verifier) plan(tx *store.Tx, cfg contract.TargetConfig, a contract.Action, release bool) ([]probeRequest, error) {
	if a.Request == nil {
		return nil, fmt.Errorf("operator-restored controls are verified through their original predicate only")
	}
	pol, found, err := action.PolicyOfTx(tx, a)
	if err != nil || !found {
		return nil, fmt.Errorf("policy revision missing")
	}
	switch a.Type {
	case contract.ActionRequestDeny:
		match, err := build(tx, cfg, a.Request.Deny, nil)
		if err != nil {
			return nil, err
		}
		match.kind, match.expected, match.expect = "match", "deny", fmt.Sprintf("policy=%s; revision=%d", pol.PolicyID, pol.Revision)
		if release {
			match.expected = "pass"
			return []probeRequest{match}, nil
		}
		out := []probeRequest{match}
		if control, ok := breakOne(match, a.Request.Deny); ok {
			out = append(out, control)
		}
		return out, nil
	case contract.ActionPolicyExemption:
		deny, found, err := action.LookupTx(tx, a.Request.Exemption.DenyActionID)
		if err != nil || !found || deny.Request == nil {
			return nil, fmt.Errorf("exempted deny action unavailable")
		}
		denyPol, _, err := action.PolicyOfTx(tx, deny)
		if err != nil {
			return nil, err
		}
		both, err := build(tx, cfg, deny.Request.Deny, &a.Request.Exemption.Predicate)
		if err != nil {
			return nil, err
		}
		both.kind, both.expected = "match", "pass"
		if release {
			both.expected, both.expect = "deny", fmt.Sprintf("policy=%s; revision=%d", denyPol.PolicyID, denyPol.Revision)
			return []probeRequest{both}, nil
		}
		denyOnly, err := build(tx, cfg, deny.Request.Deny, nil)
		if err != nil {
			return nil, err
		}
		denyOnly.kind, denyOnly.expected, denyOnly.expect = "control", "deny", fmt.Sprintf("policy=%s; revision=%d", denyPol.PolicyID, denyPol.Revision)
		return []probeRequest{both, denyOnly}, nil
	}
	return nil, fmt.Errorf("unsupported action type")
}

const marker = "sentry-probe"

// build constructs a request that satisfies every clause of the predicates.
func build(tx *store.Tx, cfg contract.TargetConfig, p *contract.RequestPredicate, extra *contract.RequestPredicate) (probeRequest, error) {
	r := probeRequest{method: "GET", path: "/" + marker, query: url.Values{}, headers: http.Header{}}
	for _, pred := range []*contract.RequestPredicate{p, extra} {
		if pred == nil {
			continue
		}
		if len(pred.Methods) > 0 {
			r.method = pred.Methods[0]
		}
		if pred.Source != nil {
			if r.source = inside(pred.Source.CIDRs[0]); r.source == "" {
				return r, fmt.Errorf("source prefix has no probe address")
			}
		}
		if pred.Route != nil {
			switch {
			case pred.Route.RouteID != "":
				route, ok := cfg.Route(pred.Route.RouteID)
				if !ok {
					return r, fmt.Errorf("route %s no longer configured", pred.Route.RouteID)
				}
				r.path = route.Path
				if route.Op == "prefix" {
					r.path += marker
				}
			default:
				res, found, err := features.Resolve(tx, cfg.Target, pred.Route.PathHandle)
				if err != nil || !found {
					return r, fmt.Errorf("path handle unresolvable")
				}
				r.path = res.Value
			}
		}
		for _, c := range pred.Headers {
			val, err := value(tx, cfg.Target, c)
			if err != nil {
				return r, err
			}
			r.headers.Add(c.Name, val)
		}
		for _, c := range pred.Query {
			val, err := value(tx, cfg.Target, c)
			if err != nil {
				return r, err
			}
			r.query.Add(c.Name, val)
		}
	}
	return r, nil
}

func value(tx *store.Tx, target string, c contract.FieldCondition) (string, error) {
	switch {
	case c.Op == "present":
		return marker, nil
	case c.ValueHandle != "":
		res, found, err := features.Resolve(tx, target, c.ValueHandle)
		if err != nil || !found {
			return "", fmt.Errorf("value handle unresolvable")
		}
		return res.Value, nil
	}
	return c.Value, nil
}

// breakOne derives a control request that keeps the route but violates one
// non-route clause, so it shows same-route traffic still passes. A
// route-only predicate gets a control outside the route.
func breakOne(match probeRequest, p *contract.RequestPredicate) (probeRequest, bool) {
	c := match
	c.kind, c.expected, c.expect = "control", "pass", ""
	c.headers = match.headers.Clone()
	c.query = url.Values{}
	for k, vs := range match.query {
		c.query[k] = append([]string(nil), vs...)
	}
	switch {
	case p.Source != nil:
		// Same request shape from a source outside every prefix.
		if c.source = outside(p.Source.CIDRs); c.source == "" {
			return c, false
		}
	case len(p.Headers) > 0:
		c.headers.Del(p.Headers[0].Name)
	case len(p.Query) > 0:
		c.query.Del(p.Query[0].Name)
	case len(p.Methods) > 0:
		for _, m := range []string{"GET", "POST", "PUT", "PATCH", "DELETE"} {
			if !contains(p.Methods, m) {
				c.method = m
				return c, true
			}
		}
		return c, false
	default:
		c.path = "/" + marker + "-control"
		if match.path == c.path {
			return c, false
		}
	}
	return c, true
}

// inside returns an address within prefix (the address itself for a /32).
func inside(prefix string) string {
	p, err := contract.ParseSourcePrefix(prefix)
	if err != nil {
		return ""
	}
	if p.Bits() == 32 {
		return p.Addr().String()
	}
	return p.Addr().Next().String()
}

// outside returns a documentation-range address in none of the prefixes.
func outside(prefixes []string) string {
	for _, cand := range []string{"203.0.113.250", "198.51.100.250", "192.0.2.250", "203.0.113.251"} {
		a := netip.MustParseAddr(cand)
		in := false
		for _, s := range prefixes {
			if p, err := contract.ParseSourcePrefix(s); err == nil && p.Contains(a) {
				in = true
			}
		}
		if !in {
			return cand
		}
	}
	return ""
}

func contains(list []string, v string) bool {
	for _, x := range list {
		if x == v {
			return true
		}
	}
	return false
}

func (v *Verifier) send(ctx context.Context, cfg contract.TargetConfig, p probeRequest) contract.ProbeObservation {
	id := contract.NewID("pb")
	obs := contract.ProbeObservation{ProbeID: id, Kind: p.kind, Expected: p.expected}
	uri := p.path
	if len(p.query) > 0 {
		uri += "?" + p.query.Encode()
	}
	req, err := http.NewRequestWithContext(ctx, p.method, strings.TrimRight(cfg.ProbeBaseURL, "/")+uri, nil)
	if err != nil {
		obs.Error = "probe request could not be built"
		return obs
	}
	req.Header = p.headers.Clone()
	if p.source != "" {
		req.Header.Set(probe.Header, probe.SignWithSource(v.key, id, p.expected, p.method, uri, cfg.Target, p.source, time.Now()))
	} else {
		req.Header.Set(probe.Header, probe.Sign(v.key, id, p.expected, p.method, uri, cfg.Target, time.Now()))
	}
	resp, err := v.client.Do(req)
	if err != nil {
		obs.Error = probeError(err)
		return obs
	}
	io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<16))
	resp.Body.Close()
	obs.Status = resp.StatusCode
	obs.SentryDecision = truncate(resp.Header.Get("Sentry-Decision"), 128)
	if i := strings.Index(obs.SentryDecision, "policy="); i >= 0 {
		obs.PolicyID = truncate(strings.SplitN(obs.SentryDecision[i+7:], ";", 2)[0], 64)
	}
	switch p.expected {
	case "deny":
		obs.Passed = resp.StatusCode >= 400 && resp.StatusCode < 500 && resp.Header.Get("Sentry-Origin") == "sentry" && strings.Contains(obs.SentryDecision, p.expect)
	default:
		obs.Passed = resp.StatusCode == http.StatusNoContent && obs.SentryDecision == "probe_pass_not_forwarded"
	}
	return obs
}

// probeError describes a transport failure without the request URL, which
// carries the probe's path and query: values resolved from evidence or
// predicate literals that must not be stored in the action record.
func probeError(err error) string {
	var uerr *url.Error
	if errors.As(err, &uerr) {
		err = uerr.Err
	}
	return truncate(err.Error(), 200)
}

func truncate(s string, n int) string {
	if len(s) > n {
		return s[:n]
	}
	return s
}
