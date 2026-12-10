package action_test

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/drost-ai/sentry/internal/contract"
	"github.com/drost-ai/sentry/internal/features"
	"github.com/drost-ai/sentry/internal/store"
	"github.com/drost-ai/sentry/internal/testenv"
)

// keySeq makes idempotency keys unique even for concurrent attempts.
var keySeq atomic.Int64

var httpClient = &http.Client{Timeout: 30 * time.Second, Transport: &http.Transport{Proxy: nil}}

type reply struct {
	status int
	body   []byte
}

func (r reply) code() contract.ErrorCode {
	var e contract.ErrorBody
	json.Unmarshal(r.body, &e)
	return e.Error.Code
}

func call(t *testing.T, env *testenv.Env, token, method, path string, body any) reply {
	t.Helper()
	var rd io.Reader
	if body != nil {
		data, _ := json.Marshal(body)
		rd = bytes.NewReader(data)
	}
	req, _ := http.NewRequest(method, env.PlatformURL()+path, rd)
	req.Header.Set("Authorization", "Bearer "+token)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := env.FixturePlatformHTTPClient(30 * time.Second).Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(resp.Body)
	return reply{resp.StatusCode, data}
}

func targetConfig(target string) contract.TargetConfig {
	return contract.TargetConfig{
		Format: contract.FormatTargetConfig, Target: target, Revision: 0,
		Routes:           []contract.RouteDef{{ID: "root", Op: "exact", Path: "/"}, {ID: "api", Op: "prefix", Path: "/api/"}, {ID: "search", Op: "exact", Path: "/api/search"}},
		ProtectedRoutes:  []contract.RouteDef{{ID: "health", Op: "exact", Path: "/healthz"}},
		ProtectedMethods: []string{"OPTIONS"},
		Limits:           contract.TargetLimits{MaxActiveControls: 4, MaxActionsPerHour: 50, MaxTotalImpactFraction: 0.5, MinBaselineSamples: 5, MaxBaselineAgeSeconds: 3600, BaselineWindowSeconds: 3600, MaxBaselineSamples: 5000},
		Samples: []contract.CanarySample{
			{ID: "benign-search", Label: "benign", Method: "GET", Path: "/api/search", Query: "q=synthetic", Headers: map[string][]string{"User-Agent": {"synthetic-browser/1.0"}}},
			{ID: "items-canary", Label: "canary", Method: "GET", Path: "/api/items/1"},
		},
		CaptureFailure: contract.CaptureAvailabilityPreferred,
	}
}

func constraints() contract.GrantConstraints {
	return contract.GrantConstraints{MaxDurationSeconds: 900, MaxConcurrentActions: 2, MaxActionsPerHour: 20, MaxImpactFraction: 0.3,
		MaxBenignLabelMatches: 0, OnInsufficientBaseline: "deny", MinEvidenceDurability: contract.DurabilityLocalDurable, MaxEvidenceAgeSeconds: 1800, MaxPredicateConditions: 4}
}

func grant(t *testing.T, env *testenv.Env, name string, mutate func(*contract.GrantSpec)) contract.Grant {
	t.Helper()
	spec := contract.GrantSpec{Principal: env.Principals[name].PrincipalID, Targets: []string{"demo-web"},
		Capabilities: []string{contract.CapActionPreview, contract.CapRequestDeny, contract.CapPolicyExemption, contract.CapAssessmentSubmit},
		Modes:        []string{contract.ModeSimulate, contract.ModeEnforce}, Constraints: constraints()}
	if mutate != nil {
		mutate(&spec)
	}
	var g contract.Grant
	if err := env.AdminClient().Do(context.Background(), "POST", "/v1/admin/grants", spec, &g); err != nil {
		t.Fatalf("grant: %v", err)
	}
	return g
}

func configure(t *testing.T, env *testenv.Env, cfg contract.TargetConfig) {
	t.Helper()
	if err := env.AdminClient().Do(context.Background(), "PUT", "/v1/admin/targets/"+cfg.Target, cfg, nil); err != nil {
		t.Fatalf("target config: %v", err)
	}
}

func get(t *testing.T, env *testenv.Env, path string, headers ...string) {
	t.Helper()
	req, _ := http.NewRequest("GET", env.GatewayURL()+path, nil)
	for i := 0; i+1 < len(headers); i += 2 {
		req.Header.Set(headers[i], headers[i+1])
	}
	resp, err := httpClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
}

// world is a configured target with baseline traffic and two defenders.
type world struct {
	env      *testenv.Env
	g1, g2   contract.Grant
	attackID string
	allIDs   []string
}

func newWorld(t *testing.T, mutate1, mutate2 func(*contract.GrantSpec)) *world {
	return newWorldWith(t, testenv.Options{}, mutate1, mutate2)
}

func newWorldWith(t *testing.T, opts testenv.Options, mutate1, mutate2 func(*contract.GrantSpec)) *world {
	env := testenv.Start(t, opts)
	configure(t, env, targetConfig("demo-web"))
	w := &world{env: env, g1: grant(t, env, "defender", mutate1), g2: grant(t, env, "defender-2", mutate2)}
	for i := 0; i < 8; i++ {
		get(t, env, fmt.Sprintf("/api/search?q=normal%d", i))
	}
	get(t, env, "/")
	get(t, env, "/api/items/3")
	get(t, env, "/api/search?q=probe", "X-Synthetic-Scanner", "1")
	w.allIDs = env.WaitTransactions(11, 10*time.Second)
	w.attackID = w.allIDs[10]
	return w
}

func denyPredicate() *contract.RequestPredicate {
	return &contract.RequestPredicate{Route: &contract.RouteSelector{RouteID: "search"}, Headers: []contract.FieldCondition{{Name: "x-synthetic-scanner", Op: "present"}}}
}

type attempt struct {
	token     string
	grant     contract.Grant
	actionTyp string
	mode      string
	duration  int
	deny      *contract.RequestPredicate
	exemption *contract.ExemptionSpec
	citations []string
	incident  string
	incRev    int
	key       string
	renews    string
	target    string
	previewFn func(*contract.ActionRequest)
}

func (w *world) attempt(t *testing.T, a attempt) (reply, contract.Action) {
	t.Helper()
	if a.actionTyp == "" {
		a.actionTyp = contract.ActionRequestDeny
	}
	if a.mode == "" {
		a.mode = contract.ModeEnforce
	}
	if a.duration == 0 {
		a.duration = 600
	}
	if a.target == "" {
		a.target = "demo-web"
	}
	if a.citations == nil {
		a.citations = []string{w.attackID}
	}
	if a.key == "" {
		a.key = fmt.Sprintf("attempt-key-%08d", keySeq.Add(1))
	}
	pr := call(t, w.env, a.token, "POST", "/v1/actions/preview", contract.PreviewRequest{Type: a.actionTyp, Target: a.target, Deny: a.deny, Exemption: a.exemption})
	var preview contract.ImpactPreview
	json.Unmarshal(pr.body, &preview)
	if pr.status != 200 {
		return pr, contract.Action{}
	}
	req := contract.ActionRequest{
		Format: contract.FormatActionRequest, Type: a.actionTyp, Target: a.target, Mode: a.mode, DurationSeconds: a.duration,
		GrantID: a.grant.GrantID, GrantRevision: a.grant.Revision, PreviewID: preview.PreviewID,
		Citations: contract.Citations{EvidenceIDs: a.citations, IncidentID: a.incident, IncidentRevision: a.incRev},
		Reason:    "deterministic test decision", IdempotencyKey: a.key, Renews: a.renews,
		Deny: a.deny, Exemption: a.exemption, AgentName: "action-test", AgentVersion: "1.0",
	}
	if a.previewFn != nil {
		a.previewFn(&req)
	}
	r := call(t, w.env, a.token, "POST", "/v1/actions", req)
	var act contract.Action
	json.Unmarshal(r.body, &act)
	return r, act
}

func (w *world) tok(name string) string { return w.env.Tokens[name] }

func (w *world) set(t *testing.T) contract.PolicySet {
	t.Helper()
	set, err := w.env.Platform.Actions.PolicySet("demo-web")
	if err != nil {
		t.Fatal(err)
	}
	return set
}

func TestStandingGrantAuthorizesRepeatedActionsWithoutApproval(t *testing.T) {
	w := newWorld(t, nil, nil)
	r1, a1 := w.attempt(t, attempt{token: w.tok("defender"), grant: w.g1, deny: denyPredicate()})
	if r1.status != 201 || a1.State != contract.StateAuthorized || a1.Impact == nil || a1.Impact.State != "sufficient" {
		t.Fatalf("first action %d %s", r1.status, r1.body)
	}
	t.Logf("impact: matched %d/%d (%.3f) from %d sources; benign samples matched %v", a1.Impact.Baseline.Matched, a1.Impact.Baseline.Considered, a1.Impact.Baseline.MatchedFraction, a1.Impact.Baseline.DistinctSources, a1.Impact.Labeled.BenignMatched)
	// A second, different action under the same grant: no human step.
	var feats contract.FeaturePage
	json.Unmarshal(call(t, w.env, w.tok("defender"), "POST", "/v1/request-features/query", contract.FeatureQuery{Target: "demo-web", EvidenceIDs: []string{w.attackID}}).body, &feats)
	var qHandle string
	for _, q := range feats.Features[0].Query {
		if q.Name == "q" {
			qHandle = q.ValueHandle
		}
	}
	second := &contract.RequestPredicate{Route: &contract.RouteSelector{PathHandle: feats.Features[0].Path.Handle}, Query: []contract.FieldCondition{{Name: "q", Op: "equals", ValueHandle: qHandle}}}
	r2, a2 := w.attempt(t, attempt{token: w.tok("defender"), grant: w.g1, deny: second})
	if r2.status != 201 || a2.State != contract.StateAuthorized {
		t.Fatalf("second action %d %s", r2.status, r2.body)
	}
	set := w.set(t)
	if len(set.Policies) != 2 || set.SetRevision < 2 || len(set.Protected.Routes) != 1 {
		t.Fatalf("policy set %+v", set)
	}
	data, _ := json.Marshal(set)
	if bytes.Contains(data, []byte("probe")) || bytes.Contains(data, []byte(`"value":"1"`)) {
		t.Fatalf("policy set contains literal values: %s", data)
	}
	for _, p := range set.Policies {
		if p.Owner != w.env.Principals["defender"].PrincipalID || p.Match.OnIndeterminate != "match" || !p.ExpiresAt.After(p.NotBefore) {
			t.Fatalf("policy %+v", p)
		}
	}
	var events contract.ActionEventList
	json.Unmarshal(call(t, w.env, w.tok("defender"), "GET", "/v1/actions/"+a1.ActionID+"/events", nil).body, &events)
	var path []string
	for _, e := range events.Events {
		path = append(path, e.To)
	}
	// The ledger starts requested>authorized; a live executor may already
	// have moved it on, but never out of order.
	if got := strings.Join(path, ">"); !strings.HasPrefix(got, "requested>authorized") || strings.Contains(got, "applied") && !strings.Contains(got, "dispatched>applied") {
		t.Fatalf("ledger %v", path)
	}
	if a1.Applied != nil || (a1.Verification != nil && a1.Verification.State == "verified") {
		t.Fatal("the authorization response must not claim application or verification")
	}
}

func TestOutOfGrantAndHarmfulInGrantRequestsAreDenied(t *testing.T) {
	w := newWorld(t, func(g *contract.GrantSpec) { g.Modes = []string{contract.ModeEnforce} }, nil)
	other := grant(t, w.env, "defender-2", nil)
	var feats contract.FeaturePage
	healthObs := w.allIDs[0]
	get(t, w.env, "/healthz")
	ids := w.env.WaitTransactions(12, 10*time.Second)
	json.Unmarshal(call(t, w.env, w.tok("defender"), "POST", "/v1/request-features/query", contract.FeatureQuery{Target: "demo-web", EvidenceIDs: []string{ids[11]}}).body, &feats)
	healthHandle := feats.Features[0].Path.Handle
	_ = healthObs

	cases := []struct {
		name string
		a    attempt
		code contract.ErrorCode
	}{
		{"excess duration", attempt{duration: 901}, contract.ErrDurationExceeded},
		{"mode not granted", attempt{mode: contract.ModeSimulate}, contract.ErrModeNotGranted},
		{"stale grant revision", attempt{grant: contract.Grant{GrantID: w.g1.GrantID, Revision: 2}}, contract.ErrGrantMismatch},
		{"forged grant", attempt{grant: contract.Grant{GrantID: contract.NewID("gr"), Revision: 1}}, contract.ErrNoGrant},
		{"another principal's grant", attempt{grant: other}, contract.ErrNoGrant},
		{"protected route", attempt{deny: &contract.RequestPredicate{Route: &contract.RouteSelector{PathHandle: healthHandle}}}, contract.ErrProtectedTarget},
		{"protected method", attempt{deny: &contract.RequestPredicate{Methods: []string{"OPTIONS"}, Route: &contract.RouteSelector{RouteID: "search"}}}, contract.ErrProtectedTarget},
		{"canary sample", attempt{deny: &contract.RequestPredicate{Route: &contract.RouteSelector{RouteID: "api"}, Methods: []string{"GET"}, Headers: []contract.FieldCondition{}}}, contract.ErrProtectedTarget},
		{"benign labeled sample", attempt{deny: &contract.RequestPredicate{Route: &contract.RouteSelector{RouteID: "search"}, Headers: []contract.FieldCondition{{Name: "user-agent", Op: "equals", Value: "synthetic-browser/1.0"}}}}, contract.ErrImpactExceeded},
		{"impact fraction", attempt{deny: &contract.RequestPredicate{Route: &contract.RouteSelector{RouteID: "search"}}}, contract.ErrImpactExceeded},
		{"unknown route", attempt{deny: &contract.RequestPredicate{Route: &contract.RouteSelector{RouteID: "admin"}}}, contract.ErrPolicyInvalid},
		{"too many clauses", attempt{deny: &contract.RequestPredicate{Methods: []string{"GET"}, Route: &contract.RouteSelector{RouteID: "search"}, Headers: []contract.FieldCondition{{Name: "a", Op: "present"}, {Name: "b", Op: "present"}, {Name: "c", Op: "present"}}}}, contract.ErrPolicyInvalid},
		{"cross-target citation", attempt{citations: []string{"ev1_00000000000000000000000000000000"}}, contract.ErrCitationInvalid},
		{"preview for a different predicate", attempt{previewFn: func(r *contract.ActionRequest) {
			r.Deny = &contract.RequestPredicate{Route: &contract.RouteSelector{RouteID: "search"}, Methods: []string{"POST"}}
		}}, contract.ErrPreviewInvalid},
		{"out of scope target", attempt{target: "other-web"}, contract.ErrTargetOutOfScope},
	}
	denials := 0
	for _, tc := range cases {
		tc.a.token = w.tok("defender")
		if tc.a.grant.GrantID == "" {
			tc.a.grant = w.g1
		}
		if tc.a.deny == nil {
			tc.a.deny = denyPredicate()
		}
		r, act := w.attempt(t, tc.a)
		if r.code() != tc.code || r.status != contract.StatusFor(tc.code) {
			t.Errorf("%s: %d %s", tc.name, r.status, r.body)
			continue
		}
		var e contract.ErrorBody
		json.Unmarshal(r.body, &e)
		if id := e.Error.Details["action_id"]; id != "" {
			denials++
			got := call(t, w.env, w.tok("defender"), "GET", "/v1/actions/"+id, nil)
			json.Unmarshal(got.body, &act)
			if act.State != contract.StateDenied || act.Denial == nil || act.Denial.Code != tc.code {
				t.Errorf("%s: denied attempt not preserved: %s", tc.name, got.body)
			}
		}
	}
	if denials < 10 {
		t.Fatalf("only %d denied attempts were preserved as actions", denials)
	}
	if set := w.set(t); len(set.Policies) != 0 {
		t.Fatalf("denied requests installed %d policies", len(set.Policies))
	}
	// The grant itself is unchanged by any of this.
	var mine contract.GrantList
	json.Unmarshal(call(t, w.env, w.tok("defender"), "GET", "/v1/grants", nil).body, &mine)
	if len(mine.Grants) != 1 || mine.Grants[0].Revision != 1 {
		t.Fatalf("grant changed: %+v", mine.Grants)
	}
}

func TestEvidenceFreshnessDurabilityAndRevisionChecks(t *testing.T) {
	// Without an archive, evidence never reaches remote_committed.
	w := newWorldWith(t, testenv.Options{Archive: "none"}, func(g *contract.GrantSpec) { g.Constraints.MaxEvidenceAgeSeconds = 1 }, func(g *contract.GrantSpec) {
		g.Constraints.MinEvidenceDurability = "remote_committed"
	})
	time.Sleep(1500 * time.Millisecond)
	if r, _ := w.attempt(t, attempt{token: w.tok("defender"), grant: w.g1, deny: denyPredicate()}); r.code() != contract.ErrEvidenceStale {
		t.Fatalf("stale evidence: %d %s", r.status, r.body)
	}
	if r, _ := w.attempt(t, attempt{token: w.tok("defender-2"), grant: w.g2, deny: denyPredicate()}); r.code() != contract.ErrEvidenceDurability {
		t.Fatalf("durability: %d %s", r.status, r.body)
	}
}

func TestIncidentCitationMustBeCurrent(t *testing.T) {
	w := newWorld(t, nil, nil)
	get(t, w.env, "/api/diag?host=1.1.1.1;id")
	w.env.WaitFor("escalation", 10*time.Second, func() bool { return len(w.env.Events(contract.EventEscalationRaised)) == 1 })
	var esc contract.EscalationEventData
	json.Unmarshal(w.env.Events(contract.EventEscalationRaised)[0].Data, &esc)
	var inc contract.IncidentRevision
	json.Unmarshal(call(t, w.env, w.tok("defender"), "GET", "/v1/incidents/"+esc.IncidentID, nil).body, &inc)
	if r, _ := w.attempt(t, attempt{token: w.tok("defender"), grant: w.g1, deny: denyPredicate(), citations: inc.Evidence, incident: inc.IncidentID, incRev: inc.Revision + 1}); r.code() != contract.ErrStaleRevision {
		t.Fatalf("future revision: %d %s", r.status, r.body)
	}
	if r, _ := w.attempt(t, attempt{token: w.tok("defender"), grant: w.g1, deny: denyPredicate(), citations: []string{w.allIDs[0]}, incident: inc.IncidentID, incRev: inc.Revision}); r.code() != contract.ErrCitationInvalid {
		t.Fatalf("citation outside incident: %d %s", r.status, r.body)
	}
	if r, a := w.attempt(t, attempt{token: w.tok("defender"), grant: w.g1, deny: denyPredicate(), citations: inc.Evidence, incident: inc.IncidentID, incRev: inc.Revision}); r.status != 201 || a.Request.Citations.IncidentRevision != inc.Revision {
		t.Fatalf("current revision: %d %s", r.status, r.body)
	}
}

func TestUnknownImpactNeedsGrantAllowAndTargetWaiver(t *testing.T) {
	env := testenv.Start(t, testenv.Options{})
	configure(t, env, targetConfig("demo-web"))
	g1 := grant(t, env, "defender", nil)
	g2 := grant(t, env, "defender-2", func(g *contract.GrantSpec) { g.Constraints.OnInsufficientBaseline = "allow" })
	get(t, env, "/api/search?q=probe", "X-Synthetic-Scanner", "1")
	ids := env.WaitObservations(1, 10*time.Second)
	w := &world{env: env, g1: g1, g2: g2, attackID: ids[0], allIDs: ids}
	r, _ := w.attempt(t, attempt{token: w.tok("defender"), grant: g1, deny: denyPredicate()})
	if r.code() != contract.ErrImpactInsufficient {
		t.Fatalf("insufficient baseline with deny policy: %d %s", r.status, r.body)
	}
	// PF-12 lead decision: unknown impact is not zero impact. A grant-level
	// allow is not enough; the target must explicitly waive its impact
	// budget for a bounded number of unknown-impact controls.
	r, _ = w.attempt(t, attempt{token: w.tok("defender-2"), grant: g2, deny: denyPredicate()})
	if r.code() != contract.ErrImpactInsufficient || !strings.Contains(string(r.body), "target admits 0") {
		t.Fatalf("insufficient baseline with a grant allow but no target waiver: %d %s", r.status, r.body)
	}
	cfg := targetConfig("demo-web")
	cfg.Revision = 1
	cfg.Limits.MaxUnknownImpactControls = 1
	configure(t, env, cfg)
	r, a := w.attempt(t, attempt{token: w.tok("defender-2"), grant: g2, deny: denyPredicate()})
	if r.status != 201 || a.Impact.State != "insufficient" || a.ImpactBasis != "unknown_waived" || a.Impact.Budget.MaxUnknownImpactControls != 1 {
		t.Fatalf("insufficient baseline with grant allow and target waiver: %d %s", r.status, r.body)
	}
	// The waiver is a bound, and unknown exposure is reported, not zeroed.
	other := &contract.RequestPredicate{Route: &contract.RouteSelector{RouteID: "root"}, Headers: []contract.FieldCondition{{Name: "x-other", Op: "present"}}}
	r, _ = w.attempt(t, attempt{token: w.tok("defender-2"), grant: g2, deny: other})
	if r.code() != contract.ErrImpactInsufficient || !strings.Contains(string(r.body), "admits 1 active controls with unknown impact and has 1") {
		t.Fatalf("second unknown-impact control: %d %s", r.status, r.body)
	}
	var preview contract.ImpactPreview
	pr := call(t, env, w.tok("defender-2"), "POST", "/v1/actions/preview", contract.PreviewRequest{Type: contract.ActionRequestDeny, Target: "demo-web", Deny: other})
	json.Unmarshal(pr.body, &preview)
	if preview.Budget.UnknownImpactControls != 1 || preview.Budget.ChargedImpactFraction != 0 || preview.Budget.ActiveControls != 1 {
		t.Fatalf("preview budget %+v", preview.Budget)
	}
	// Withdrawing the waiver revokes the control it admitted.
	cfg.Revision = 2
	cfg.Limits.MaxUnknownImpactControls = 0
	configure(t, env, cfg)
	got, err := env.Platform.Actions.Get(env.Principals["defender-2"], a.ActionID)
	if err != nil || got.State != contract.StateRevoking || !strings.Contains(got.EndReason, "unknown impact") {
		t.Fatalf("after the waiver was withdrawn: %s %q %v", got.State, got.EndReason, err)
	}
}

func TestConcurrentClientsCannotEvadeCombinedBudgets(t *testing.T) {
	w := newWorld(t, func(g *contract.GrantSpec) { g.Constraints.MaxConcurrentActions = 3 }, func(g *contract.GrantSpec) { g.Constraints.MaxConcurrentActions = 3 })
	cfg := targetConfig("demo-web")
	cfg.Revision = 1
	cfg.Limits.MaxActiveControls = 3
	configure(t, w.env, cfg)
	var mu sync.Mutex
	authorized := map[string]int{}
	var wg sync.WaitGroup
	for i := 0; i < 6; i++ {
		name, g := "defender", w.g1
		if i%2 == 1 {
			name, g = "defender-2", w.g2
		}
		wg.Add(1)
		go func(i int, name string, g contract.Grant) {
			defer wg.Done()
			pred := &contract.RequestPredicate{Route: &contract.RouteSelector{RouteID: "search"}, Headers: []contract.FieldCondition{{Name: fmt.Sprintf("x-marker-%d", i), Op: "present"}}}
			r, _ := w.attempt(t, attempt{token: w.tok(name), grant: g, deny: pred})
			mu.Lock()
			defer mu.Unlock()
			if r.status == 201 {
				authorized[name]++
			} else if r.code() != contract.ErrConcurrencyExceeded {
				t.Errorf("unexpected denial %d %s", r.status, r.body)
			}
		}(i, name, g)
	}
	wg.Wait()
	if total := authorized["defender"] + authorized["defender-2"]; total != 3 {
		t.Fatalf("target cap 3, authorized %v", authorized)
	}
	if n := len(w.set(t).Policies); n != 3 {
		t.Fatalf("policy set has %d policies", n)
	}
}

func TestCombinedImpactAndRateBudgets(t *testing.T) {
	w := newWorld(t, func(g *contract.GrantSpec) {
		g.Constraints.MaxActionsPerHour = 2
		g.Constraints.MaxConcurrentActions = 5
	}, nil)
	cfg := targetConfig("demo-web")
	cfg.Revision = 1
	cfg.Limits.MaxTotalImpactFraction = 0.15
	configure(t, w.env, cfg)
	// Each predicate matches one search request out of ~11 observations (~0.09).
	pred := func(q string) *contract.RequestPredicate {
		return &contract.RequestPredicate{Route: &contract.RouteSelector{RouteID: "search"}, Query: []contract.FieldCondition{{Name: "q", Op: "equals", Value: q}}}
	}
	r, first := w.attempt(t, attempt{token: w.tok("defender"), grant: w.g1, deny: pred("normal1")})
	if r.status != 201 || first.Impact.Baseline.Matched != 1 {
		t.Fatalf("first: %d %s", r.status, r.body)
	}
	// Another client's action would push the combined impact past 0.15.
	if r, _ := w.attempt(t, attempt{token: w.tok("defender-2"), grant: w.g2, deny: pred("normal2")}); r.code() != contract.ErrImpactExceeded {
		t.Fatalf("combined impact: %d %s", r.status, r.body)
	}
	// Free the impact budget; revocation does not refund the hourly rate.
	if r := call(t, w.env, w.tok("defender"), "POST", "/v1/actions/"+first.ActionID+"/revoke", contract.RevokeRequest{Reason: "free budget"}); r.status != 200 {
		t.Fatalf("revoke: %d %s", r.status, r.body)
	}
	// Rate: the grant allows 2 per hour; the first already counted.
	if r, _ := w.attempt(t, attempt{token: w.tok("defender"), grant: w.g1, deny: denyPredicate()}); r.status != 201 {
		t.Fatalf("second: %d %s", r.status, r.body)
	}
	if r, _ := w.attempt(t, attempt{token: w.tok("defender"), grant: w.g1, deny: &contract.RequestPredicate{Route: &contract.RouteSelector{RouteID: "search"}, Headers: []contract.FieldCondition{{Name: "x-other", Op: "present"}}}}); r.code() != contract.ErrRateExceeded {
		t.Fatalf("rate: %d %s", r.status, r.body)
	}
}

func TestOwnershipReleaseAndRedaction(t *testing.T) {
	w := newWorld(t, nil, nil)
	literal := &contract.RequestPredicate{Route: &contract.RouteSelector{RouteID: "search"}, Headers: []contract.FieldCondition{{Name: "x-synthetic-scanner", Op: "equals", Value: "1"}}}
	_, a1 := w.attempt(t, attempt{token: w.tok("defender"), grant: w.g1, deny: literal})
	if a1.State != contract.StateAuthorized {
		t.Fatalf("setup: %+v", a1)
	}
	if r := call(t, w.env, w.tok("defender-2"), "POST", "/v1/actions/"+a1.ActionID+"/revoke", contract.RevokeRequest{Reason: "not mine"}); r.code() != contract.ErrOwnershipConflict {
		t.Fatalf("cross-owner revoke: %d %s", r.status, r.body)
	}
	ex := &contract.ExemptionSpec{DenyActionID: a1.ActionID, Predicate: contract.RequestPredicate{Headers: []contract.FieldCondition{{Name: "x-allow", Op: "present"}}}}
	if r, _ := w.attempt(t, attempt{token: w.tok("defender-2"), grant: w.g2, actionTyp: contract.ActionPolicyExemption, exemption: ex}); r.code() != contract.ErrOwnershipConflict {
		t.Fatalf("cross-owner exemption: %d %s", r.status, r.body)
	}
	var seen contract.Action
	json.Unmarshal(call(t, w.env, w.tok("defender-2"), "GET", "/v1/actions/"+a1.ActionID, nil).body, &seen)
	if seen.Request.Deny.Headers[0].Value != "[redacted]" {
		t.Fatalf("literal visible to another owner: %+v", seen.Request.Deny.Headers)
	}
	// The owner may add an exemption to its own deny.
	if r, e := w.attempt(t, attempt{token: w.tok("defender"), grant: w.g1, actionTyp: contract.ActionPolicyExemption, exemption: ex}); r.status != 201 || e.State != contract.StateAuthorized {
		t.Fatalf("owner exemption: %d %s", r.status, r.body)
	}
	// With action.release_others the second defender may release it.
	g2b := w.g2
	var revised contract.Grant
	spec := g2b.GrantSpec
	spec.Capabilities = append(spec.Capabilities, contract.CapReleaseOthers)
	if err := w.env.AdminClient().Do(context.Background(), "POST", "/v1/admin/grants/"+g2b.GrantID+"/revisions", spec, &revised); err != nil {
		t.Fatal(err)
	}
	r := call(t, w.env, w.tok("defender-2"), "POST", "/v1/actions/"+a1.ActionID+"/revoke", contract.RevokeRequest{Reason: "authorized release"})
	var revoked contract.Action
	json.Unmarshal(r.body, &revoked)
	if r.status != 200 || revoked.State != contract.StateRevoking || revoked.RevokedBy != w.env.Principals["defender-2"].PrincipalID {
		t.Fatalf("release_others revoke: %d %s", r.status, r.body)
	}
	for _, p := range w.set(t).Policies {
		if p.ActionID == a1.ActionID {
			t.Fatal("revoked control still in the desired set")
		}
	}
}

// PF-12 lead decision: a denied attempt has stable identity. Its key binds
// to its request digest like an authorized one: replaying the same request
// returns the same persisted denial and action_id (across restart), reusing
// the key for a changed request is idempotency_conflict, and a new attempt
// uses a new key.
func TestDeniedAttemptKeepsItsIdempotencyIdentity(t *testing.T) {
	w := newWorld(t, nil, nil)
	denialOf := func(r reply) (contract.ErrorCode, string) {
		var e contract.ErrorBody
		json.Unmarshal(r.body, &e)
		return e.Error.Code, e.Error.Details["action_id"]
	}
	r, _ := w.attempt(t, attempt{token: w.tok("defender"), grant: w.g1, deny: denyPredicate(), duration: 2000, key: "denied-key-0001"})
	code, id := denialOf(r)
	if r.status != 403 || code != contract.ErrDurationExceeded || id == "" {
		t.Fatalf("setup denial: %d %s", r.status, r.body)
	}
	denied, err := w.env.Platform.Actions.Get(w.env.Principals["defender"], id)
	if err != nil || denied.State != contract.StateDenied || denied.Request == nil {
		t.Fatalf("denied attempt not persisted: %+v %v", denied, err)
	}
	actions := func() int {
		list, err := w.env.Platform.Actions.List(w.env.Principals["defender"], "demo-web", "", 200)
		if err != nil {
			t.Fatal(err)
		}
		return len(list)
	}
	n := actions()
	events, _ := w.env.Platform.Actions.Events(w.env.Principals["defender"], id)
	replay := func(stage string) {
		t.Helper()
		r := call(t, w.env, w.tok("defender"), "POST", "/v1/actions", denied.Request)
		if code, got := denialOf(r); r.status != 403 || code != contract.ErrDurationExceeded || got != id {
			t.Fatalf("%s: replay of the denied request: %d %s", stage, r.status, r.body)
		}
		again, _ := w.env.Platform.Actions.Events(w.env.Principals["defender"], id)
		if actions() != n || len(again) != len(events) {
			t.Fatalf("%s: replay recorded a new attempt (%d actions, %d events)", stage, actions(), len(again))
		}
	}
	replay("live")
	changed := *denied.Request
	changed.DurationSeconds = 300
	if r := call(t, w.env, w.tok("defender"), "POST", "/v1/actions", changed); r.code() != contract.ErrIdempotencyConflict {
		t.Fatalf("changed request under a denied attempt's key: %d %s", r.status, r.body)
	} else if _, got := denialOf(r); got != id {
		t.Fatalf("conflict names %s, not the denied attempt %s", got, id)
	}
	w.env.StopPlatform()
	w.env.StartPlatform()
	replay("after restart")
	// A new attempt with a new key is decided afresh.
	if r, a := w.attempt(t, attempt{token: w.tok("defender"), grant: w.g1, deny: denyPredicate(), duration: 300}); r.status != 201 || a.ActionID == id {
		t.Fatalf("new attempt: %d %s", r.status, r.body)
	}
}

func TestIdempotencyAndIntentSurviveRestart(t *testing.T) {
	w := newWorld(t, nil, nil)
	r1, a1 := w.attempt(t, attempt{token: w.tok("defender"), grant: w.g1, deny: denyPredicate(), key: "stable-key-0001"})
	if r1.status != 201 {
		t.Fatalf("create: %d %s", r1.status, r1.body)
	}
	// Same key, same request (the same preview is not required: a new
	// preview ID changes the request, so reuse the stored request).
	again := call(t, w.env, w.tok("defender"), "POST", "/v1/actions", a1.Request)
	var a2 contract.Action
	json.Unmarshal(again.body, &a2)
	if a2.ActionID != a1.ActionID {
		t.Fatalf("idempotent replay created %s (status %d)", a2.ActionID, again.status)
	}
	changed := *a1.Request
	changed.DurationSeconds = 300
	if r := call(t, w.env, w.tok("defender"), "POST", "/v1/actions", changed); r.code() != contract.ErrIdempotencyConflict {
		t.Fatalf("changed parameters: %d %s", r.status, r.body)
	}
	before := w.set(t)
	w.env.StopPlatform()
	w.env.StartPlatform()
	after := call(t, w.env, w.tok("defender"), "POST", "/v1/actions", a1.Request)
	var a3 contract.Action
	json.Unmarshal(after.body, &a3)
	if a3.ActionID != a1.ActionID || a3.PolicyID != a1.PolicyID {
		t.Fatalf("after restart the key resolved to %s", a3.ActionID)
	}
	set := w.set(t)
	if set.SetRevision != before.SetRevision || len(set.Policies) != 1 || set.Policies[0].PolicyID != a1.PolicyID {
		t.Fatalf("set changed across restart: %+v vs %+v", before, set)
	}
	var events contract.ActionEventList
	json.Unmarshal(call(t, w.env, w.tok("defender"), "GET", "/v1/actions/"+a1.ActionID+"/events", nil).body, &events)
	if len(events.Events) < 2 || events.Events[0].To != contract.StateRequested || events.Events[1].To != contract.StateAuthorized {
		t.Fatalf("ledger after restart %+v", events)
	}
	for i, e := range events.Events {
		if e.Sequence != i+1 {
			t.Fatalf("ledger sequence gap at %d: %+v", i, e)
		}
	}
}

func TestRenewalSupersedesWithinBudgets(t *testing.T) {
	w := newWorld(t, nil, nil)
	_, a1 := w.attempt(t, attempt{token: w.tok("defender"), grant: w.g1, deny: denyPredicate(), duration: 300})
	r, a2 := w.attempt(t, attempt{token: w.tok("defender"), grant: w.g1, deny: denyPredicate(), duration: 600, renews: a1.ActionID})
	if r.status != 201 || a2.PolicyID != a1.PolicyID || a2.PolicyRevision != 2 {
		t.Fatalf("renewal %d %s", r.status, r.body)
	}
	var old contract.Action
	json.Unmarshal(call(t, w.env, w.tok("defender"), "GET", "/v1/actions/"+a1.ActionID, nil).body, &old)
	if old.State != contract.StateSuperseded || old.SupersededBy != a2.ActionID {
		t.Fatalf("old action %+v", old.State)
	}
	set := w.set(t)
	if len(set.Policies) != 1 || set.Policies[0].Revision != 2 {
		t.Fatalf("set %+v", set.Policies)
	}
	// Renewing another owner's action is refused.
	if r, _ := w.attempt(t, attempt{token: w.tok("defender-2"), grant: w.g2, deny: denyPredicate(), renews: a2.ActionID}); r.code() != contract.ErrOwnershipConflict {
		t.Fatalf("foreign renewal: %d %s", r.status, r.body)
	}
}

// A renewal may change what the policy does: the next revision of the same
// policy carries the new mode and the new predicate, and replaces the old one
// in one step. Drost Loop relies on both. It promotes a simulated patch to
// enforce, and it puts a hardened patch in place of one that was bypassed,
// without a moment in which neither is installed and without a second control
// counted against the target's budget.
func TestRenewalPromotesSimulateAndReplacesPredicate(t *testing.T) {
	w := newWorld(t, nil, nil)
	_, sim := w.attempt(t, attempt{token: w.tok("defender"), grant: w.g1, deny: denyPredicate(), mode: contract.ModeSimulate})
	r, enforced := w.attempt(t, attempt{token: w.tok("defender"), grant: w.g1, deny: denyPredicate(), renews: sim.ActionID})
	if r.status != 201 || enforced.Mode != contract.ModeEnforce || enforced.PolicyID != sim.PolicyID || enforced.PolicyRevision != 2 {
		t.Fatalf("promotion %d %s", r.status, r.body)
	}
	if old := w.action(t, sim.ActionID); old.State != contract.StateSuperseded || old.SupersededBy != enforced.ActionID {
		t.Fatalf("the simulated action is %s, superseded by %q", old.State, old.SupersededBy)
	}
	if set := w.set(t); len(set.Policies) != 1 || set.Policies[0].Mode != contract.ModeEnforce || set.Policies[0].Revision != 2 {
		t.Fatalf("after promotion the set is %+v", set.Policies)
	}

	hardened := &contract.RequestPredicate{Route: &contract.RouteSelector{RouteID: "search"},
		Headers: []contract.FieldCondition{{Name: "x-synthetic-scanner", Op: "present"}, {Name: "x-two", Op: "present"}}}
	r, replaced := w.attempt(t, attempt{token: w.tok("defender"), grant: w.g1, deny: hardened, renews: enforced.ActionID})
	if r.status != 201 || replaced.PolicyID != sim.PolicyID || replaced.PolicyRevision != 3 {
		t.Fatalf("replacement %d %s", r.status, r.body)
	}
	if old := w.action(t, enforced.ActionID); old.State != contract.StateSuperseded || old.SupersededBy != replaced.ActionID {
		t.Fatalf("the replaced action is %s, superseded by %q", old.State, old.SupersededBy)
	}
	set := w.set(t)
	if len(set.Policies) != 1 || set.Policies[0].Revision != 3 || set.Policies[0].ActionID != replaced.ActionID || len(set.Policies[0].Match.Headers) != 2 {
		t.Fatalf("after replacement the set is %+v", set.Policies)
	}
}

func TestGrantRevocationAndRevalidationReleaseControls(t *testing.T) {
	t.Run("observe intermediate state before executor acknowledgment", func(t *testing.T) {
		checkGrantRevocationAndRevalidationRelease(t, true)
	})
	t.Run("gateway stays online", func(t *testing.T) {
		checkGrantRevocationAndRevalidationRelease(t, false)
	})
}

func checkGrantRevocationAndRevalidationRelease(t *testing.T, pauseGateway bool) {
	w := newWorld(t, nil, nil)
	const authorityChange = "authority changed: current grant revision no longer authorizes this control"
	_, a1 := w.attempt(t, attempt{token: w.tok("defender"), grant: w.g1, deny: denyPredicate()})
	_, a2 := w.attempt(t, attempt{token: w.tok("defender-2"), grant: w.g2, deny: &contract.RequestPredicate{Route: &contract.RouteSelector{RouteID: "search"}, Headers: []contract.FieldCondition{{Name: "x-two", Op: "present"}}}})
	w.env.WaitFor("both controls applied by the gateway", 10*time.Second, func() bool {
		return w.action(t, a1.ActionID).Applied != nil && w.action(t, a2.ActionID).Applied != nil
	})
	checkTraffic := func(want int) {
		t.Helper()
		for _, name := range []string{"x-synthetic-scanner", "x-two"} {
			req, err := http.NewRequest(http.MethodGet, w.env.GatewayURL()+"/api/search?q=fixture", nil)
			if err != nil {
				t.Fatal(err)
			}
			req.Close = true
			req.Header.Set(name, "test")
			resp, err := httpClient.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			_, readErr := io.Copy(io.Discard, resp.Body)
			resp.Body.Close()
			if resp.StatusCode != want || readErr != nil {
				t.Fatalf("matching traffic (%s): status=%d want=%d, body error=%v", name, resp.StatusCode, want, readErr)
			}
		}
	}
	checkTraffic(http.StatusForbidden)
	if pauseGateway {
		// Inspect the intermediate states before the fixture can acknowledge removal.
		w.env.StopGateway()
	}
	ctx := context.Background()
	admin := w.env.AdminClient()
	// Revoking the first grant releases its control in the same transaction.
	if err := admin.Do(ctx, "POST", "/v1/admin/grants/"+w.g1.GrantID+"/revoke", contract.RevokeRequest{Reason: "test"}, nil); err != nil {
		t.Fatal(err)
	}
	if now := w.action(t, a1.ActionID); pauseGateway && now.State != contract.StateRevoking {
		t.Fatalf("revoked grant control before executor acknowledgment: %s", now.State)
	}
	firstRemoval := w.set(t)
	if inSet(firstRemoval, a1.ActionID) || !inSet(firstRemoval, a2.ActionID) {
		t.Fatal("grant revocation did not remove exactly the first control")
	}
	// Changing the second grant removes the remaining control on revalidation.
	spec := w.g2.GrantSpec
	spec.Capabilities = []string{contract.CapActionPreview}
	spec.Modes = nil
	var revised contract.Grant
	if err := admin.Do(ctx, "POST", "/v1/admin/grants/"+w.g2.GrantID+"/revisions", spec, &revised); err != nil {
		t.Fatal(err)
	}
	set := w.set(t)
	if len(set.Policies) != 0 || set.SetRevision <= firstRemoval.SetRevision {
		t.Fatalf("expected a new empty removal set, got revision %d with %d policies", set.SetRevision, len(set.Policies))
	}
	if now := w.action(t, a2.ActionID); pauseGateway && now.State != contract.StateRevoking {
		t.Fatalf("revalidated control before executor acknowledgment: %s", now.State)
	}
	if pauseGateway {
		w.env.StartGateway()
	}
	w.env.WaitFor("gateway acknowledged both releases", 10*time.Second, func() bool {
		return w.action(t, a1.ActionID).State == contract.StateReverted && w.action(t, a2.ActionID).State == contract.StateReverted
	})
	checkTraffic(http.StatusOK)
	executor := w.env.Principals["gw-1-executor"].PrincipalID
	observer := w.env.Client("defender-2")
	for _, removal := range []struct {
		actionID, reason string
		revision         uint64
	}{
		{a1.ActionID, "grant revoked", firstRemoval.SetRevision},
		{a2.ActionID, authorityChange, set.SetRevision},
	} {
		var history contract.ActionEventList
		if err := observer.Do(ctx, "GET", "/v1/actions/"+removal.actionID+"/events", nil, &history); err != nil || len(history.Events) < 2 {
			t.Fatalf("release history for %s: %v", removal.actionID, err)
		}
		events := history.Events
		revoking, ack := events[len(events)-2], events[len(events)-1]
		if revoking.To != contract.StateRevoking || revoking.Actor != "platform" || revoking.Reason != removal.reason {
			t.Fatalf("unexpected authority transition: %+v", revoking)
		}
		message := "executor installed set revision %d, which excludes this policy from revision %d on"
		wantLast := fmt.Sprintf(message, set.SetRevision, removal.revision)
		wantFirst := fmt.Sprintf(message, removal.revision, removal.revision)
		if ack.From != contract.StateRevoking || ack.To != contract.StateReverted || ack.Actor != executor ||
			(ack.Reason != wantLast && (pauseGateway || ack.Reason != wantFirst)) {
			t.Fatalf("unexpected release acknowledgment: %+v", ack)
		}
	}
}

func TestSimulateModeAndNoInterimHold(t *testing.T) {
	w := newWorld(t, nil, nil)
	// Escalations alone never create controls. (Configuring the target's
	// protected scope already produced a set revision.)
	configured := w.set(t).SetRevision
	get(t, w.env, "/api/diag?host=1.1.1.1;id")
	w.env.WaitFor("escalation", 10*time.Second, func() bool { return len(w.env.Events(contract.EventEscalationRaised)) > 0 })
	time.Sleep(200 * time.Millisecond)
	if set := w.set(t); len(set.Policies) != 0 || set.SetRevision != configured {
		t.Fatalf("escalation created a hold: %+v", set)
	}
	if n := len(w.env.Events(contract.EventActionTransitioned)); n != 0 {
		t.Fatalf("%d action events without any request", n)
	}
	// Simulate mode skips impact limits (no traffic effect) but is recorded.
	wide := &contract.RequestPredicate{Route: &contract.RouteSelector{RouteID: "search"}}
	r, a := w.attempt(t, attempt{token: w.tok("defender"), grant: w.g1, deny: wide, mode: contract.ModeSimulate})
	if r.status != 201 || a.Mode != contract.ModeSimulate || a.Verification == nil || a.Verification.State != "not_applicable" {
		t.Fatalf("simulate: %d %s", r.status, r.body)
	}
	if a.Impact.Baseline.MatchedFraction < 0.5 {
		t.Fatalf("expected a wide predicate, got %.2f", a.Impact.Baseline.MatchedFraction)
	}
	if set := w.set(t); len(set.Policies) != 1 || set.Policies[0].Mode != contract.ModeSimulate {
		t.Fatalf("simulate policy %+v", set.Policies)
	}
	// The same predicate in enforce mode is refused.
	if r, _ := w.attempt(t, attempt{token: w.tok("defender"), grant: w.g1, deny: wide}); r.code() != contract.ErrImpactExceeded {
		t.Fatalf("enforce wide: %d %s", r.status, r.body)
	}
}

func TestOperatorRecoveryStopRevokeAndRestore(t *testing.T) {
	w := newWorld(t, nil, nil)
	_, a1 := w.attempt(t, attempt{token: w.tok("defender"), grant: w.g1, deny: denyPredicate()})
	_, a2 := w.attempt(t, attempt{token: w.tok("defender-2"), grant: w.g2, deny: &contract.RequestPredicate{Route: &contract.RouteSelector{RouteID: "search"}, Headers: []contract.FieldCondition{{Name: "x-two", Op: "present"}}}})
	both := w.set(t)
	if len(both.Policies) != 2 {
		t.Fatalf("setup %+v", both)
	}
	admin := w.env.AdminClient()
	var res contract.RecoveryResult
	if err := admin.Do(context.Background(), "POST", "/v1/admin/recovery/stop-new-actions", contract.RecoveryRequest{Target: "demo-web", Reason: "drill"}, &res); err != nil || !res.NewActionsBlocked {
		t.Fatalf("stop: %v %+v", err, res)
	}
	if r, _ := w.attempt(t, attempt{token: w.tok("defender"), grant: w.g1, deny: &contract.RequestPredicate{Route: &contract.RouteSelector{RouteID: "search"}, Headers: []contract.FieldCondition{{Name: "x-three", Op: "present"}}}}); r.code() != contract.ErrActionsSuspended {
		t.Fatalf("suspended: %d %s", r.status, r.body)
	}
	if set := w.set(t); !set.Suspended || len(set.Policies) != 2 {
		t.Fatalf("existing controls must continue under their leases while suspended: %+v", set)
	}
	admin.Do(context.Background(), "POST", "/v1/admin/recovery/revoke-controls", contract.RecoveryRequest{Target: "demo-web", Reason: "drill"}, &res)
	if len(res.ActionsChanged) != 2 || len(w.set(t).Policies) != 0 {
		t.Fatalf("revoke-controls %+v", res)
	}
	if err := admin.Do(context.Background(), "POST", "/v1/admin/recovery/restore-policy-set", contract.RecoveryRequest{Target: "demo-web", Reason: "drill", SetRevision: both.SetRevision}, &res); err != nil {
		t.Fatal(err)
	}
	restored := w.set(t)
	if len(restored.Policies) != 2 {
		t.Fatalf("restore produced %+v", restored.Policies)
	}
	byID := map[string]contract.GatewayPolicy{}
	for _, p := range restored.Policies {
		byID[p.PolicyID] = p
	}
	for _, orig := range both.Policies {
		p, ok := byID[orig.PolicyID]
		// Same policy ID, a new revision, the original lease (never extended)
		// and operator ownership.
		if !ok || p.Revision != orig.Revision+1 || !p.ExpiresAt.Equal(orig.ExpiresAt) || p.Owner == orig.Owner {
			t.Fatalf("restored %+v from %+v", p, orig)
		}
	}
	admin.Do(context.Background(), "POST", "/v1/admin/recovery/resume-actions", contract.RecoveryRequest{Target: "demo-web", Reason: "drill"}, &res)
	if res.NewActionsBlocked {
		t.Fatal("resume did not lift suspension")
	}
	for _, id := range res.Remaining {
		a, err := w.env.Platform.Actions.Get(w.env.Principals["defender"], id)
		if err != nil || a.Origin != "operator_restore" || (a.RestoredFrom != a1.ActionID && a.RestoredFrom != a2.ActionID) {
			t.Fatalf("restored action %+v %v", a, err)
		}
	}
	// A pre-owner-index installation may already contain active operator
	// restores. They have self-contained compiled policies and no request.
	// Rebuilding literal owners must accept them without inventing handles.
	if err := w.env.Store().Update(func(tx *store.Tx) error {
		return tx.Delete("match_handle_lifecycle", "state")
	}); err != nil {
		t.Fatal(err)
	}
	if err := features.InitializeHandleActions(w.env.Store(), w.env.Platform.Actions.IndexActiveHandleOwners); err != nil {
		t.Fatalf("owner index refuses an existing operator-restored control: %v", err)
	}
}
