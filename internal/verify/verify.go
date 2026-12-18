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
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"mime"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"regexp/syntax"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/drost-ai/sentry/internal/action"
	"github.com/drost-ai/sentry/internal/bodymatch"
	"github.com/drost-ai/sentry/internal/contract"
	"github.com/drost-ai/sentry/internal/features"
	"github.com/drost-ai/sentry/internal/policy"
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
	mu      sync.Mutex
	queued  map[job]bool
}

// SweepEvery is how often a running verifier asks the catalog which
// verifications are due (action.Service.Due), besides once at start: a
// queue entry lost to a full queue or a platform restart is found again.
var SweepEvery = 30 * time.Second

// New creates a verifier. key is the shared probe key; client may be nil.
func New(st *store.Store, actions *action.Service, key *seal.Key, client *http.Client, log *slog.Logger) *Verifier {
	if client == nil {
		client = &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{Proxy: nil, DisableKeepAlives: true}}
	}
	return &Verifier{store: st, actions: actions, key: key, client: client, log: log, queue: make(chan job, 1024), queued: map[job]bool{}}
}

// Enqueue schedules verification of an applied control (or of its release).
// A job already waiting in the queue is not added twice.
func (v *Verifier) Enqueue(actionID string, release bool) {
	j := job{actionID: actionID, release: release}
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.queued[j] {
		return
	}
	select {
	case v.queue <- j:
		v.queued[j] = true
	default:
		v.log.Warn("verification queue full; the next sweep finds the action again", "action_id", actionID)
	}
}

// sweep queues every verification the catalog reports due.
func (v *Verifier) sweep() {
	verify, release, err := v.actions.Due()
	if err != nil {
		v.log.Warn("verification sweep failed", "error", err.Error())
		return
	}
	for _, id := range verify {
		v.Enqueue(id, false)
	}
	for _, id := range release {
		v.Enqueue(id, true)
	}
}

// Run processes the queue until ctx ends.
func (v *Verifier) Run(ctx context.Context) {
	v.sweep()
	t := time.NewTicker(SweepEvery)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			v.sweep()
		case j := <-v.queue:
			v.mu.Lock()
			delete(v.queued, j)
			v.mu.Unlock()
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
	// policy and revision are the policy the probe asks about: the one
	// expected to deny it, or, where it is expected to pass, the one expected
	// not to. Another policy may deny the same request and be reached first.
	policy   string
	revision int
	// source, when set, is the client address the gateway evaluates the
	// probe as (a signed v2 probe), for source clauses.
	source string
	// body is the request body, for body clauses.
	body []byte
}

// errNotProbeable: the effect cannot be verified with an allowed probe; the
// verification stays pending rather than failed.
type errNotProbeable struct{ reason string }

func (e errNotProbeable) Error() string { return e.reason }

// Verify probes now and records the result.
func (v *Verifier) Verify(ctx context.Context, actionID string, release bool) (contract.Verification, error) {
	result := contract.Verification{Format: contract.FormatVerification, State: "failed", Method: "gateway_http_probe", Probes: []contract.ProbeObservation{}}
	// Everything the probes need is read in this one transaction; nothing
	// below opens another while it is held (see store.Update).
	var a contract.Action
	var found bool
	var cfg contract.TargetConfig
	var members []contract.GatewayMember
	var scope *contract.VerificationScope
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
		m, err := action.Membership(tx, a.Target)
		if err != nil {
			return err
		}
		members = m.Gateways
		// The scope is read with the membership the probes use, so the
		// result can be fenced against the rollout current when it is
		// recorded (EC-14 EL-03).
		sc, err := action.VerificationScope(tx, a)
		if err != nil {
			return err
		}
		scope = &sc
		probes, planErr = v.plan(tx, cfg, a, release)
		return nil
	})
	if err != nil || !found {
		return result, fmt.Errorf("action %s not found", actionID)
	}
	result.Scope = scope
	record := func() (contract.Verification, error) {
		requeue, err := v.actions.RecordVerification(actionID, result, release)
		if err == nil && requeue {
			v.Enqueue(actionID, release)
		}
		return result, err
	}
	if a.Mode == contract.ModeSimulate {
		result.State, result.Method, result.Note = "not_applicable", "simulate_no_traffic_effect", "simulate mode changes no traffic"
		return record()
	}
	var np errNotProbeable
	if errors.As(planErr, &np) {
		result.State, result.Note = "pending", truncate(np.reason+"; effect not verified", 256)
		return record()
	}
	if err = planErr; err != nil {
		result.Note = truncate("cannot construct probes: "+err.Error(), 256)
		return record()
	}
	// Under gateway membership the effect is verified through every
	// eligible gateway; otherwise through the target's probe URL.
	bases := []contract.GatewayMember{{ProbeBaseURL: cfg.ProbeBaseURL}}
	if len(members) > 0 {
		bases = members
	}
	for _, g := range bases {
		if g.ProbeBaseURL == "" {
			result.State, result.Note = "pending", "target configuration has no probe_base_url; effect not verified"
			if g.Name != "" {
				result.Note = "gateway " + g.Name + " has no probe_base_url; effect not verified through every eligible gateway"
			}
			return record()
		}
	}
	passed, rejected := true, false
	// others are the policies that answered a probe in place of the one it
	// asks about: they deny the same request.
	var others []string
	for _, g := range bases {
		for _, p := range probes {
			obs := v.send(ctx, g.ProbeBaseURL, cfg, p)
			obs.Gateway = g.Name
			if !obs.Passed {
				passed = false
			} else if obs.PolicyID != "" && obs.PolicyID != p.policy && !slices.Contains(others, obs.PolicyID) {
				others = append(others, obs.PolicyID)
			}
			rejected = rejected || obs.SentryDecision == "probe_rejected"
			result.Probes = append(result.Probes, obs)
		}
	}
	now := time.Now().UTC()
	if passed && len(probes) > 0 {
		result.State, result.VerifiedAt = "verified", &now
		if release {
			result.Note = "policy no longer denies a matching request"
		}
		if len(others) > 0 {
			// The observations name the policy that answered. Say why a probe
			// another policy answered still shows this policy's effect.
			also := "another policy denies some of these probes too and answers first (" + strings.Join(others, ", ") + "): judged by the policies the gateway names for each"
			if result.Note != "" {
				also = result.Note + "; " + also
			}
			result.Note = truncate(also, 256)
		}
	} else if len(probes) == 0 {
		result.State, result.Note = "pending", "no probe could be constructed for this predicate"
	} else if rejected {
		result.Note = "a gateway rejected the probe credential (probe key, clock or target mismatch); effect not verified"
	} else {
		result.Note = "probe results did not match the expected effect"
	}
	return record()
}

// plan builds matching and control probes from the action's own predicate.
func (v *Verifier) plan(tx *store.Tx, cfg contract.TargetConfig, a contract.Action, release bool) ([]probeRequest, error) {
	pol, found, err := action.PolicyOfTx(tx, a)
	if err != nil || !found {
		return nil, fmt.Errorf("policy revision missing")
	}
	if a.Request == nil {
		return planRestoredControl(tx, cfg, a, pol, release)
	}
	switch a.Type {
	case contract.ActionRequestDeny:
		match, err := build(tx, cfg, a.Request.Deny, nil)
		if err != nil {
			return nil, err
		}
		if match.body, err = probeBody(cfg, match.headers, pol.Match.Body); err != nil {
			return nil, err
		}
		// The probe must be one the predicate matches, or its answer says
		// nothing. Only the predicate is asked: where the protected scope
		// covers the probe point the probe still goes out, and the gateway
		// letting it through is the failed verification to record.
		if predicateOutcome(cfg, &pol.Match, match) != policy.Match {
			return nil, errNotProbeable{"no generated probe satisfies every clause of this predicate"}
		}
		match.kind, match.expected, match.expect = "match", "deny", fmt.Sprintf("policy=%s; revision=%d", pol.PolicyID, pol.Revision)
		match.policy, match.revision = pol.PolicyID, pol.Revision
		if release {
			match.expected = "pass"
			return []probeRequest{match}, nil
		}
		out := []probeRequest{match}
		if control, ok := breakOne(match, a.Request.Deny, pol.Match.Body); ok && predicateOutcome(cfg, &pol.Match, control) == policy.NoMatch {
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
		if both.body, err = probeBody(cfg, both.headers, denyPol.Match.Body, pol.Match.Body); err != nil {
			return nil, err
		}
		both.kind, both.expected = "match", "pass"
		both.policy, both.revision = denyPol.PolicyID, denyPol.Revision
		if release {
			both.expected, both.expect = "deny", fmt.Sprintf("policy=%s; revision=%d", denyPol.PolicyID, denyPol.Revision)
			return []probeRequest{both}, nil
		}
		denyOnly, err := build(tx, cfg, deny.Request.Deny, nil)
		if err != nil {
			return nil, err
		}
		if denyOnly.body, err = probeBody(cfg, denyOnly.headers, denyPol.Match.Body); err != nil {
			return nil, err
		}
		denyOnly.kind, denyOnly.expected, denyOnly.expect = "control", "deny", fmt.Sprintf("policy=%s; revision=%d", denyPol.PolicyID, denyPol.Revision)
		denyOnly.policy, denyOnly.revision = denyPol.PolicyID, denyPol.Revision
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
			case pred.Route.Path != nil:
				r.path = pred.Route.Path.Value
				if pred.Route.Path.Op == "prefix" {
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
			if c.Op == "absent" {
				r.headers.Del(c.Name)
				continue
			}
			val, err := value(tx, cfg.Target, c)
			if err != nil {
				return r, err
			}
			if !sendableHeaderValue(val) {
				// Not a failure of the policy: there is no probe to send. The verification stays pending.
				return r, errNotProbeable{"no generated probe value for the " + c.Name + " header condition is a valid header value"}
			}
			r.headers.Add(c.Name, val)
		}
		for _, c := range pred.Query {
			if c.Op == "absent" {
				r.query.Del(c.Name)
				continue
			}
			val, err := value(tx, cfg.Target, c)
			if err != nil {
				return r, err
			}
			r.query.Add(c.Name, val)
		}
	}
	return r, nil
}

func nonMatchingRegexExample(pattern string, ci bool) (string, error) {
	expr := `\A(?:` + pattern + `)\z`
	if ci {
		expr = "(?i)" + expr
	}
	re, err := regexp.Compile(expr)
	if err != nil {
		return "", err
	}
	for _, cand := range []string{
		marker + " !'<>@#",
		"___SENTRY_NONCONFORMING___~",
		"!@#$%^&*()",
		"0",
		"a",
		"",
	} {
		if !re.MatchString(cand) {
			return cand, nil
		}
	}
	return "", errNotProbeable{"no generated probe value violates the not_regex allowlist condition"}
}

// maxProbeFieldBytes bounds the value a probe carries to satisfy a
// longer_than condition: beyond it the condition is not probed.
const maxProbeFieldBytes = 4096

func longerThan(bound string) (string, error) {
	n, err := contract.ParseLengthBound(bound)
	if err != nil {
		return "", err
	}
	if n+1 > maxProbeFieldBytes {
		return "", errNotProbeable{fmt.Sprintf("no probe carries a value longer than %d bytes", maxProbeFieldBytes)}
	}
	return strings.Repeat("a", n+1), nil
}

func value(tx *store.Tx, target string, c contract.FieldCondition) (string, error) {
	switch {
	case c.Op == "present":
		return marker, nil
	case c.Op == "not_equals":
		targetVal := c.Value
		if c.ValueHandle != "" {
			res, found, err := features.Resolve(tx, target, c.ValueHandle)
			if err != nil || !found {
				return "", fmt.Errorf("value handle unresolvable")
			}
			targetVal = res.Value
		}
		if targetVal == marker+"-ne" {
			return marker + "-ne2", nil
		}
		return marker + "-ne", nil
	case c.Op == "not_regex":
		return nonMatchingRegexExample(c.Value, c.CaseInsensitive)
	case c.Op == "longer_than":
		return longerThan(c.Value)
	case c.Op == "regex":
		flags := syntax.Perl
		if c.CaseInsensitive {
			flags |= syntax.FoldCase
		}
		re, err := syntax.Parse(c.Value, flags)
		if err != nil {
			return "", err
		}
		var out []byte
		example(re.Simplify(), &out)
		if len(out) == 0 {
			return "", errNotProbeable{"no generated probe value matches the regex field condition"}
		}
		return string(out), nil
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
func breakOne(match probeRequest, p *contract.RequestPredicate, body *contract.CompiledBody) (probeRequest, bool) {
	c := match
	c.kind, c.expected, c.expect = "control", "pass", ""
	c.headers = match.headers.Clone()
	c.query = url.Values{}
	for k, vs := range match.query {
		c.query[k] = append([]string(nil), vs...)
	}
	switch {
	case body != nil:
		m, err := bodymatch.For(body)
		if err != nil {
			return c, false
		}
		boundary := probeBoundaryOf(c.headers.Get("Content-Type"))
		mpControl := []byte("--" + boundary + "\r\nContent-Disposition: form-data; name=\"_sentry_probe\"\r\n\r\ncontrol\r\n--" + boundary + "--\r\n")
		for _, cand := range [][]byte{
			[]byte(marker + "-control"),
			[]byte(`{"_sentry_probe":"control"}`),
			[]byte("_sentry_probe=control"),
			mpControl,
		} {
			if m.Match(&bodymatch.Body{Prefix: cand, Complete: true, ContentType: c.headers.Get("Content-Type")}).Outcome == contract.InspectNoMatch {
				c.body = cand
				return c, true
			}
		}
		return c, false
	case p.Source != nil:
		// Same request shape from a source outside every prefix.
		if c.source = outside(p.Source.CIDRs); c.source == "" {
			return c, false
		}
	case len(p.Headers) > 0:
		if p.Headers[0].Op == "absent" {
			c.headers.Set(p.Headers[0].Name, marker)
		} else {
			c.headers.Del(p.Headers[0].Name)
		}
	case len(p.Query) > 0:
		if p.Query[0].Op == "absent" {
			c.query.Set(p.Query[0].Name, marker)
		} else {
			c.query.Del(p.Query[0].Name)
		}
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

func probeBoundaryOf(ct string) string {
	if _, params, err := mime.ParseMediaType(ct); err == nil && params["boundary"] != "" {
		return params["boundary"]
	}
	return "SentryProbeBoundary77"
}

func generateBodyOpValue(op, val string, ci bool) (string, bool, error) {
	switch op {
	case "absent":
		return "", false, nil
	case "present":
		return marker, true, nil
	case "equals", "contains":
		return val, true, nil
	case "not_equals":
		if val == marker+"-ne" {
			return marker + "-ne2", true, nil
		}
		return marker + "-ne", true, nil
	case "regex":
		flags := syntax.Perl
		if ci {
			flags |= syntax.FoldCase
		}
		re, err := syntax.Parse(val, flags)
		if err != nil {
			return "", false, err
		}
		var out []byte
		example(re.Simplify(), &out)
		if len(out) == 0 {
			return "", false, errNotProbeable{"no generated probe value matches the body regex"}
		}
		return string(out), true, nil
	case "not_regex":
		s, err := nonMatchingRegexExample(val, ci)
		if err != nil {
			return "", false, err
		}
		return s, true, nil
	case "longer_than":
		s, err := longerThan(val)
		if err != nil {
			return "", false, err
		}
		return s, true, nil
	default:
		return "", false, errNotProbeable{"unsupported body field operator"}
	}
}

func buildMultipartProbeBody(conds []contract.MultipartCondition, boundary string) ([]byte, error) {
	var buf bytes.Buffer
	wrote := 0
	for _, c := range conds {
		val, include, err := generateBodyOpValue(c.Op, c.Value, c.CaseInsensitive)
		if err != nil {
			return nil, err
		}
		if !include {
			continue
		}
		wrote++
		field := c.Field
		if field == "" {
			field = "value"
		}
		filename := ""
		partCT := ""
		partVal := marker
		switch field {
		case "filename":
			filename = val
		case "content_type":
			partCT = val
			filename = "probe.bin"
		default:
			partVal = val
		}
		buf.WriteString("--" + boundary + "\r\n")
		buf.WriteString(fmt.Sprintf("Content-Disposition: form-data; name=%q", c.Name))
		if filename != "" {
			buf.WriteString(fmt.Sprintf("; filename=%q", filename))
		}
		buf.WriteString("\r\n")
		if partCT != "" {
			buf.WriteString("Content-Type: " + partCT + "\r\n")
		}
		buf.WriteString("\r\n" + partVal + "\r\n")
	}
	if wrote == 0 {
		buf.WriteString("--" + boundary + "\r\nContent-Disposition: form-data; name=\"_sentry_probe\"\r\n\r\n" + marker + "\r\n")
	}
	buf.WriteString("--" + boundary + "--\r\n")
	return buf.Bytes(), nil
}

// buildFormProbeBody is a form-encoded body every condition matches. Several
// conditions on one field are each given their own occurrence of it, which a
// positive condition accepts and a negated one may not: the result is checked
// with the gateway's matcher before it is used.
func buildFormProbeBody(conds []contract.FormCondition) ([]byte, error) {
	var fields []string
	for _, c := range conds {
		val, include, err := generateBodyOpValue(c.Op, c.Value, c.CaseInsensitive)
		if err != nil {
			return nil, err
		}
		if include {
			fields = append(fields, url.QueryEscape(c.Name)+"="+url.QueryEscape(val))
		}
	}
	if len(fields) == 0 {
		fields = append(fields, "_sentry_probe="+marker)
	}
	return []byte(strings.Join(fields, "&")), nil
}

func buildJSONProbeBody(conds []contract.JSONCondition) ([]byte, error) {
	root := map[string]any{}
	for _, c := range conds {
		val, include, err := generateBodyOpValue(c.Op, c.Value, c.CaseInsensitive)
		if err != nil {
			return nil, err
		}
		if !include {
			continue
		}
		segs, err := contract.SplitJSONPath(c.Path)
		if err != nil {
			return nil, err
		}
		cur := root
		for i := 0; i < len(segs)-1; i++ {
			next, ok := cur[segs[i]].(map[string]any)
			if !ok {
				next = map[string]any{}
				cur[segs[i]] = next
			}
			cur = next
		}
		cur[segs[len(segs)-1]] = val
	}
	if len(root) == 0 {
		root["_sentry_probe"] = marker
	}
	return json.Marshal(root)
}

// probeBody returns a body every given clause matches (nil without body
// clauses): the clause's first literal, a string generated from its pattern,
// or a structured multipart/JSON payload, checked with the gateway's own
// matcher. Probes are answered by the gateway and never forwarded, so these
// bytes never reach the application; the target must still allow body probes.
func probeBody(cfg contract.TargetConfig, hdrs http.Header, clauses ...*contract.CompiledBody) ([]byte, error) {
	var parts [][]byte
	limit := int64(contract.CeilingMaxInspectBytes)
	var structured []byte
	for _, b := range clauses {
		if b == nil {
			continue
		}
		if insp := cfg.Inspection(); insp == nil || !insp.AllowBodyProbes {
			return nil, errNotProbeable{"the target does not allow body probes (body_inspection.allow_body_probes)"}
		}
		limit = min(limit, b.MaxInspectBytes)
		if len(b.Multipart) > 0 {
			if structured != nil {
				return nil, errNotProbeable{"multiple structured body clauses cannot be probed together"}
			}
			boundary := probeBoundaryOf(hdrs.Get("Content-Type"))
			if hdrs.Get("Content-Type") == "" {
				hdrs.Set("Content-Type", "multipart/form-data; boundary="+boundary)
			}
			raw, err := buildMultipartProbeBody(b.Multipart, boundary)
			if err != nil {
				return nil, err
			}
			structured = raw
			continue
		}
		if len(b.JSON) > 0 {
			if structured != nil {
				return nil, errNotProbeable{"multiple structured body clauses cannot be probed together"}
			}
			if hdrs.Get("Content-Type") == "" {
				hdrs.Set("Content-Type", "application/json")
			}
			raw, err := buildJSONProbeBody(b.JSON)
			if err != nil {
				return nil, err
			}
			structured = raw
			continue
		}
		if len(b.Form) > 0 {
			if structured != nil {
				return nil, errNotProbeable{"multiple structured body clauses cannot be probed together"}
			}
			if hdrs.Get("Content-Type") == "" {
				hdrs.Set("Content-Type", "application/x-www-form-urlencoded")
			}
			raw, err := buildFormProbeBody(b.Form)
			if err != nil {
				return nil, err
			}
			structured = raw
			continue
		}
		if len(b.Literals) > 0 {
			raw, err := base64.StdEncoding.DecodeString(b.Literals[0].Base64)
			if err != nil {
				return nil, err
			}
			parts = append(parts, raw)
			continue
		}
		flags := syntax.Perl
		if b.PatternCaseInsensitive {
			flags |= syntax.FoldCase
		}
		re, err := syntax.Parse(b.Pattern, flags)
		if err != nil {
			return nil, err
		}
		var out []byte
		example(re.Simplify(), &out)
		parts = append(parts, out)
	}
	var body []byte
	switch {
	case structured != nil && len(parts) > 0:
		return nil, errNotProbeable{"mixed structured and raw body clauses cannot be probed together"}
	case structured != nil:
		body = structured
	case len(parts) > 0:
		body = bytes.Join(parts, []byte(" "))
	default:
		return nil, nil
	}
	for _, b := range clauses {
		if b == nil {
			continue
		}
		m, err := bodymatch.For(b)
		if err != nil {
			return nil, err
		}
		if int64(len(body)) > limit || m.Match(&bodymatch.Body{Prefix: body, Complete: true, ContentType: hdrs.Get("Content-Type")}).Outcome != contract.InspectMatch {
			return nil, errNotProbeable{"no generated probe body matches the body clause"}
		}
	}
	return body, nil
}

// example appends a short string matching re where it can; anchors and
// word boundaries are not satisfied deliberately, so callers check the
// result with the matcher.
// probeRune picks, of a character class, a character that can be sent
// wherever a probe carries a value: a letter or a digit where the class holds
// one, else another printable ASCII character, else a space, and only then
// the first of the class. A class written as what it leaves out, such as
// [^/;,], begins at NUL: a header cannot carry that, and a probe that cannot
// be sent says nothing of the policy it was made for.
func probeRune(class []rune) rune {
	in := func(r rune) bool {
		for i := 0; i+1 < len(class); i += 2 {
			if class[i] <= r && r <= class[i+1] {
				return true
			}
		}
		return false
	}
	for _, span := range [][2]rune{{'a', 'z'}, {'A', 'Z'}, {'0', '9'}, {0x21, 0x7e}, {' ', ' '}} {
		for r := span[0]; r <= span[1]; r++ {
			if in(r) {
				return r
			}
		}
	}
	return class[0]
}

// sendableHeaderValue reports whether an HTTP client will send v as a header
// value: no control character but a tab, and no DEL.
func sendableHeaderValue(v string) bool {
	for i := 0; i < len(v); i++ {
		if c := v[i]; c == 0x7f || c < 0x20 && c != '\t' {
			return false
		}
	}
	return true
}

func example(re *syntax.Regexp, out *[]byte) {
	switch re.Op {
	case syntax.OpLiteral:
		for _, r := range re.Rune {
			*out = utf8.AppendRune(*out, r)
		}
	case syntax.OpCharClass:
		if len(re.Rune) > 0 {
			*out = utf8.AppendRune(*out, probeRune(re.Rune))
		}
	case syntax.OpAnyChar, syntax.OpAnyCharNotNL:
		*out = append(*out, 'x')
	case syntax.OpCapture, syntax.OpPlus:
		example(re.Sub[0], out)
	case syntax.OpRepeat:
		for i := 0; i < re.Min; i++ {
			example(re.Sub[0], out)
		}
	case syntax.OpConcat:
		for _, sub := range re.Sub {
			example(sub, out)
		}
	case syntax.OpAlternate:
		example(re.Sub[0], out)
	}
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

func (v *Verifier) send(ctx context.Context, base string, cfg contract.TargetConfig, p probeRequest) contract.ProbeObservation {
	id := contract.NewID("pb")
	obs := contract.ProbeObservation{ProbeID: id, Kind: p.kind, Expected: p.expected}
	uri := p.uri()
	var body io.Reader
	if p.body != nil {
		body = bytes.NewReader(p.body)
	}
	req, err := http.NewRequestWithContext(ctx, p.method, strings.TrimRight(base, "/")+uri, body)
	if err != nil {
		obs.Error = "probe request could not be built"
		return obs
	}
	wireURI := req.URL.RequestURI()
	req.Header = p.headers.Clone()
	if p.source != "" {
		req.Header.Set(probe.Header, probe.SignWithSource(v.key, id, p.expected, p.method, wireURI, cfg.Target, p.source, time.Now()))
	} else {
		req.Header.Set(probe.Header, probe.Sign(v.key, id, p.expected, p.method, wireURI, cfg.Target, time.Now()))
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
	obs.Passed = p.answered(resp.StatusCode, resp.Header.Get("Sentry-Origin"), obs.SentryDecision, resp.Header.Values(probe.DeniedByHeader))
	return obs
}

// answered reports whether a gateway's answer to the probe is the expected
// effect of the policy the probe asks about.
//
// The gateway answers a denied request with the first policy that denies
// it. Two policies may deny the same request, so that policy need not be the
// one asked about: a gateway that says which policies deny a probe (the
// Sentry-Probe-Denied-By header) is taken at its word on each of them. A probe
// expected to be denied is, when its policy is among them at its revision. A
// probe expected to pass does, when it is denied and its policy is not among
// them: it is another policy that denies it. A gateway that does not say is
// judged by the policy that answered, as before.
func (p probeRequest) answered(status int, origin, decision string, deniedBy []string) bool {
	denied := status >= 400 && status < 500 && origin == "sentry" && strings.HasPrefix(decision, "deny; ")
	by := map[string]bool{}
	for _, value := range deniedBy {
		for _, entry := range strings.Split(value, ",") {
			if entry = strings.TrimSpace(entry); entry != "" {
				by[entry] = true
			}
		}
	}
	if p.expected == "deny" {
		return denied && (decision == "deny; "+p.expect || p.policy != "" && by[fmt.Sprintf("%s@%d", p.policy, p.revision)])
	}
	if status == http.StatusNoContent && decision == "probe_pass_not_forwarded" {
		return true
	}
	if !denied || len(by) == 0 || p.policy == "" {
		return false
	}
	for entry := range by {
		if id, _, _ := strings.Cut(entry, "@"); id == p.policy {
			return false
		}
	}
	return true
}

func (p probeRequest) uri() string {
	escaped := p.path
	if escaped != "*" {
		escaped = strings.ReplaceAll((&url.URL{Path: p.path}).EscapedPath(), ";", "%3B")
	}
	if len(p.query) > 0 {
		return escaped + "?" + p.query.Encode()
	}
	return escaped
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
