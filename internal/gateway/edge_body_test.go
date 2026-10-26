package gateway_test

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/drost-ai/sentry/internal/contract"
	"github.com/drost-ai/sentry/internal/gateway"
	"github.com/drost-ai/sentry/internal/testenv"
)

const sqlAttackBody = "q=1 UNION SELECT password FROM users"

// bodyEdge is a target with body inspection, a defender granted body
// clauses, baseline upload traffic and one SQL injection body whose
// features carry the fragment handle the controls use.
type bodyEdge struct {
	*enforcement
	base     string
	c        *http.Client
	fragment string
}

func newBodyEdge(t *testing.T, env *testenv.Env, base string, c *http.Client, mutate func(*contract.TargetConfig)) *bodyEdge {
	t.Helper()
	cfg := contract.TargetConfig{Format: contract.FormatTargetConfigV2, Target: "demo-web",
		Routes:          []contract.RouteDef{{ID: "upload", Op: "exact", Path: "/upload"}, {ID: "search", Op: "exact", Path: "/api/search"}},
		ProtectedRoutes: []contract.RouteDef{{ID: "status", Op: "exact", Path: "/api/status"}},
		Limits:          contract.TargetLimits{MaxActiveControls: 8, MaxActionsPerHour: 100, MaxTotalImpactFraction: 0.9, MinBaselineSamples: 3, MaxBaselineAgeSeconds: 3600, BaselineWindowSeconds: 3600, MaxBaselineSamples: 5000},
		Samples:         []contract.CanarySample{}, ProbeBaseURL: base, CaptureFailure: contract.CaptureAvailabilityPreferred,
		BodyInspection: &contract.BodyInspectionPolicy{MaxInspectBytes: 64 << 10, AllowBodyProbes: true, MaxBodyPreviewsPerHour: 50},
	}
	if mutate != nil {
		mutate(&cfg)
	}
	if err := env.AdminClient().Do(context.Background(), "PUT", "/v1/admin/targets/demo-web", cfg, nil); err != nil {
		t.Fatal(err)
	}
	// The grant allows at least 64 KiB, and the target's bound when larger.
	grantBound := max(int64(64<<10), cfg.BodyInspection.MaxInspectBytes)
	spec := contract.GrantSpec{Principal: env.Principals["defender"].PrincipalID, Targets: []string{"demo-web"},
		Capabilities: []string{contract.CapActionPreview, contract.CapRequestDeny, contract.CapPolicyExemption, contract.CapBodyPredicate},
		Modes:        []string{contract.ModeSimulate, contract.ModeEnforce},
		Constraints: contract.GrantConstraints{MaxDurationSeconds: 3600, MaxConcurrentActions: 5, MaxActionsPerHour: 50, MaxImpactFraction: 0.9,
			OnInsufficientBaseline: "deny", MinEvidenceDurability: contract.DurabilityLocalDurable, MaxEvidenceAgeSeconds: 3600, MaxPredicateConditions: 4,
			MaxBodyInspectBytes: grantBound}}
	b := &bodyEdge{enforcement: &enforcement{env: env}, base: base, c: c}
	if err := env.AdminClient().Do(context.Background(), "POST", "/v1/admin/grants", spec, &b.grant); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 6; i++ {
		b.post(t, "/upload", fmt.Sprintf("base-%d", i), []byte(fmt.Sprintf("name=benign%d&note=hello", i)))
	}
	b.post(t, "/upload", "attack-0", []byte(sqlAttackBody))
	ids := env.WaitObservations(7, 10*time.Second)
	b.cite = ids[6]
	var feats contract.FeaturePage
	b.defender(t, "POST", "/v1/request-features/query", contract.FeatureQuery{Target: "demo-web", EvidenceIDs: []string{b.cite}}, &feats)
	for _, f := range feats.Features {
		for _, fr := range f.Body.Fragments {
			if fr.Trait == "sql_metacharacters" {
				b.fragment = fr.Handle
			}
		}
	}
	if b.fragment == "" {
		t.Fatalf("attack body has no SQL fragment: %+v", feats)
	}
	return b
}

// post sends a body to the gateway and returns the response and its body.
func (b *bodyEdge) post(t *testing.T, path, marker string, body []byte, headers ...string) (*http.Response, []byte) {
	t.Helper()
	return b.postReader(t, path, marker, bytes.NewReader(body), headers...)
}

func (b *bodyEdge) postReader(t *testing.T, path, marker string, body io.Reader, headers ...string) (*http.Response, []byte) {
	t.Helper()
	req, _ := http.NewRequest("POST", b.base+path, body)
	req.Header.Set(markerHeader, marker)
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	for i := 0; i+1 < len(headers); i += 2 {
		req.Header.Set(headers[i], headers[i+1])
	}
	resp, err := b.c.Do(req)
	if err != nil {
		t.Fatalf("%s: %v", marker, err)
	}
	data, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	return resp, data
}

// bodyAct previews and requests a v2 control with a body clause.
func (b *bodyEdge) bodyAct(t *testing.T, mode string, deny *contract.RequestPredicate, ex *contract.ExemptionSpec) (contract.Action, contract.ImpactPreview) {
	t.Helper()
	typ := contract.ActionRequestDeny
	if ex != nil {
		typ = contract.ActionPolicyExemption
	}
	var preview contract.ImpactPreview
	if code := b.defender(t, "POST", "/v1/actions/preview", contract.PreviewRequest{Type: typ, Target: "demo-web", Deny: deny, Exemption: ex}, &preview); code != 200 {
		t.Fatalf("preview %d", code)
	}
	req := contract.ActionRequest{Format: contract.FormatActionRequestV2, Type: typ, Target: "demo-web", Mode: mode, DurationSeconds: 900,
		GrantID: b.grant.GrantID, GrantRevision: b.grant.Revision, PreviewID: preview.PreviewID, Citations: contract.Citations{EvidenceIDs: []string{b.cite}},
		Reason: "body control test", IdempotencyKey: fmt.Sprintf("body-key-%08d", keySeq.Add(1)), Deny: deny, Exemption: ex, AgentName: "body-test", AgentVersion: "1"}
	var a contract.Action
	if code := b.defender(t, "POST", "/v1/actions", req, &a); code != 201 {
		t.Fatalf("create body action %d", code)
	}
	return a, preview
}

func (b *bodyEdge) sqlDeny(maxInspect int64) *contract.RequestPredicate {
	return &contract.RequestPredicate{Methods: []string{"POST"}, Route: &contract.RouteSelector{RouteID: "upload"},
		Body: &contract.BodyClause{Representation: contract.RepresentationPayloadBytes, MaxInspectBytes: maxInspect,
			Literals: []contract.BodyLiteral{{Handle: b.fragment, CaseInsensitive: true}}}}
}

func gzipped(s string) []byte {
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	zw.Write([]byte(s))
	zw.Close()
	return buf.Bytes()
}

// inspectionOf waits for the final record of marker and returns it.
func inspectionOf(t *testing.T, env *testenv.Env, marker string) (*contract.ProducerRecord, *contract.BodyInspection) {
	t.Helper()
	rec := recordByMarker(t, env, marker)
	return rec, rec.HTTP.Decision.Inspection
}

// evidenceByMarker is the evidence ID of marker's final record.
func evidenceByMarker(t *testing.T, env *testenv.Env, marker string) string {
	t.Helper()
	recordByMarker(t, env, marker)
	for _, ev := range env.Events(contract.EventObservationRecorded) {
		rec := record(t, env, ev.Subject.ID)
		if rec.HTTP != nil && rec.Stage() != contract.StageOpen && len(rec.HTTP.Request.Headers[markerHeader]) > 0 && rec.HTTP.Request.Headers[markerHeader][0] == marker {
			return ev.Subject.ID
		}
	}
	t.Fatalf("no evidence for %s", marker)
	return ""
}

// EC-09: a body control built from a public fragment handle denies matching
// bodies before any byte reaches the upstream, lets benign same-route
// bodies through byte for byte, and records what was received, inspected,
// retained and forwarded. Inspection limits, encodings, split and slow
// bodies, Expect-Continue and empty bodies have declared outcomes.
func TestBodyControlDeniesBeforeUpstream(t *testing.T) {
	env := testenv.Start(t, testenv.Options{GatewayLimits: gateway.Limits{InspectWaitMS: 800}})
	b := newBodyEdge(t, env, env.GatewayURL(), client, nil)
	a, preview := b.bodyAct(t, contract.ModeEnforce, b.sqlDeny(4096), nil)
	if preview.Inspection != contract.RepresentationPayloadBytes || preview.Baseline.BodiesInspected < 7 || preview.Baseline.Matched != 1 || preview.State != "sufficient" {
		t.Fatalf("body impact preview %+v", preview.Baseline)
	}
	v := b.waitState(t, a.ActionID, contract.StateVerified)
	if len(v.Verification.Probes) != 2 {
		t.Fatalf("verification %+v", v.Verification)
	}

	// Matching bodies, whatever their case, never reach the upstream.
	match := []byte("x=1 union select 2")
	if resp, _ := b.post(t, "/upload", "m-1", match); resp.StatusCode != 403 || resp.Header.Get("Sentry-Origin") != "sentry" {
		t.Fatalf("matching body: %d", resp.StatusCode)
	}
	if len(env.Received("m-1")) != 0 {
		t.Fatal("a matching body reached the upstream")
	}
	// Benign same-route bodies arrive intact.
	benign := []byte("name=alice&note=hello+there")
	resp, data := b.post(t, "/upload", "b-1", benign)
	var echo struct {
		Bytes  int64  `json:"bytes"`
		SHA256 string `json:"sha256"`
	}
	json.Unmarshal(data, &echo)
	if resp.StatusCode != 200 || echo.SHA256 != sum(benign) || echo.Bytes != int64(len(benign)) {
		t.Fatalf("benign body: %d %s", resp.StatusCode, data)
	}
	// A literal split across network writes matches.
	pr, pw := io.Pipe()
	go func() {
		pw.Write([]byte("x=1 UNI"))
		time.Sleep(150 * time.Millisecond)
		pw.Write([]byte("ON SELECT 1"))
		pw.Close()
	}()
	if resp, _ := b.postReader(t, "/upload", "m-split", pr); resp.StatusCode != 403 || len(env.Received("m-split")) != 0 {
		t.Fatalf("split literal: %d", resp.StatusCode)
	}
	// Encoded bodies are indeterminate (payload_bytes.v1 has no decoder)
	// and denied: the encoded bytes could hide a match.
	if resp, _ := b.post(t, "/upload", "m-gzip", gzipped("name=alice"), "Content-Encoding", "gzip"); resp.StatusCode != 403 || len(env.Received("m-gzip")) != 0 {
		t.Fatalf("encoded body: %d", resp.StatusCode)
	}
	// A body longer than the inspection bound with no match in its prefix
	// is indeterminate (over_budget), not a silent pass.
	long := bytes.Repeat([]byte("name=benign&"), 1000)
	if resp, _ := b.post(t, "/upload", "m-long", long); resp.StatusCode != 403 || len(env.Received("m-long")) != 0 {
		t.Fatalf("over-budget body: %d", resp.StatusCode)
	}
	// Expect: 100-continue: the gateway asks for the body to inspect it.
	ec := &http.Client{Timeout: 30 * time.Second, Transport: &http.Transport{Proxy: nil, ExpectContinueTimeout: 5 * time.Second}}
	be := &bodyEdge{enforcement: b.enforcement, base: b.base, c: ec}
	if resp, _ := be.post(t, "/upload", "m-expect", match, "Expect", "100-continue"); resp.StatusCode != 403 || len(env.Received("m-expect")) != 0 {
		t.Fatalf("expect-continue matching: %d", resp.StatusCode)
	}
	if resp, _ := be.post(t, "/upload", "b-expect", benign, "Expect", "100-continue"); resp.StatusCode != 200 || len(env.Received("b-expect")) != 1 {
		t.Fatalf("expect-continue benign: %d", resp.StatusCode)
	}
	// A client that stalls past the inspection wait before the body ends
	// is decided on what arrived: incomplete, so indeterminate and denied.
	pr, pw = io.Pipe()
	go func() {
		pw.Write([]byte("name=slow"))
		time.Sleep(1500 * time.Millisecond)
		pw.Write([]byte("&rest=1"))
		pw.Close()
	}()
	start := time.Now()
	if resp, _ := b.postReader(t, "/upload", "m-stall", pr); resp.StatusCode != 403 || len(env.Received("m-stall")) != 0 {
		t.Fatalf("stalled body: %d", resp.StatusCode)
	}
	if took := time.Since(start); took > 5*time.Second {
		t.Fatalf("stalled body decided after %v", took)
	}
	// An empty body and other routes are unaffected.
	if resp, _ := b.post(t, "/upload", "b-empty", nil); resp.StatusCode != 200 {
		t.Fatalf("empty body: %d", resp.StatusCode)
	}
	if resp, _ := b.post(t, "/api/search", "b-other", match); resp.StatusCode != 200 || len(env.Received("b-other")) != 1 {
		t.Fatalf("other route: %d", resp.StatusCode)
	}

	// Evidence: the denial and the pass, with counters and outcomes.
	rec, insp := inspectionOf(t, env, "m-1")
	h := rec.HTTP
	if insp == nil || insp.Mode != contract.InspectModePreForward || insp.Matcher != contract.BodyMatcherVersion || insp.LimitBytes != 4096 ||
		insp.InspectedBytes != int64(len(match)) || !insp.BodyComplete || insp.StopReason != contract.InspectStopEnd || len(insp.Results) != 1 {
		t.Fatalf("inspection record %+v", insp)
	}
	if r := insp.Results[0]; r.PolicyID != a.PolicyID || r.Outcome != contract.InspectMatch || r.Applied != "denied" {
		t.Fatalf("inspection result %+v", r)
	}
	if h.Decision.Disposition != contract.DispositionDenied || h.Upstream.Attempted || h.Request.Body.Forwarded != 0 ||
		h.Request.Body.Received != int64(len(match)) || h.Request.Body.Retained != int64(len(match)) {
		t.Fatalf("denied body accounting %+v upstream %+v", h.Request.Body, h.Upstream)
	}
	if got := env.Body(evidenceByMarker(t, env, "m-1"), contract.PartRequestBody); !bytes.Equal(got, match) {
		t.Fatalf("captured denied body %q", got)
	}
	rec, insp = inspectionOf(t, env, "b-1")
	if insp == nil || len(insp.Results) != 1 || insp.Results[0].Outcome != contract.InspectNoMatch || insp.Results[0].Applied != "passed" ||
		rec.HTTP.Request.Body.Forwarded != int64(len(benign)) {
		t.Fatalf("benign inspection %+v body %+v", insp, rec.HTTP.Request.Body)
	}
	for marker, want := range map[string][2]string{
		"m-gzip":  {contract.InspectEncodingUnsupported, contract.InspectStopEnd},
		"m-long":  {contract.InspectOverBudget, ""},
		"m-stall": {contract.InspectBodyIncomplete, contract.InspectStopDeadline},
	} {
		rec, insp := inspectionOf(t, env, marker)
		if insp == nil || len(insp.Results) != 1 || insp.Results[0].Outcome != contract.InspectIndeterminate || insp.Results[0].Reason != want[0] ||
			insp.Results[0].Applied != "indeterminate_denied" || (want[1] != "" && insp.StopReason != want[1]) {
			t.Fatalf("%s inspection %+v", marker, insp)
		}
		if rec.HTTP.Request.Body.Forwarded != 0 || rec.HTTP.Upstream.Attempted {
			t.Fatalf("%s forwarded %+v", marker, rec.HTTP.Request.Body)
		}
	}
	// The over-budget body was received in full and fully captured, beyond
	// the inspected 4 KiB; the inspection record says what was inspected.
	rec, insp = inspectionOf(t, env, "m-long")
	if insp.InspectedBytes != 4096 || insp.BodyComplete || rec.HTTP.Request.Body.Received != int64(len(long)) || rec.HTTP.Request.Body.Retained != int64(len(long)) {
		t.Fatalf("over-budget accounting: inspected %d complete %v body %+v", insp.InspectedBytes, insp.BodyComplete, rec.HTTP.Request.Body)
	}
	if rec, insp := inspectionOf(t, env, "b-other"); insp != nil {
		t.Fatalf("a request outside the clause's route was inspected: %+v %+v", insp, rec.HTTP.Decision)
	}
}

// EC-09: per-stream body decisions on one HTTP/2 connection, with a
// pattern-only clause verified through a generated probe body.
func TestBodyControlOverHTTP2(t *testing.T) {
	e := newTLSEdge(t)
	c, tr := e.client(true)
	defer tr.CloseIdleConnections()
	b := newBodyEdge(t, e.env, e.url(""), c, nil)
	deny := &contract.RequestPredicate{Methods: []string{"POST"}, Route: &contract.RouteSelector{RouteID: "upload"},
		Body: &contract.BodyClause{Representation: contract.RepresentationPayloadBytes, MaxInspectBytes: 16 << 10, Pattern: `(?i)<script[^>]*>`}}
	a, _ := b.bodyAct(t, contract.ModeEnforce, deny, nil)
	if v := b.waitState(t, a.ActionID, contract.StateVerified); len(v.Verification.Probes) != 2 {
		t.Fatalf("verification %+v", v.Verification)
	}
	var wg sync.WaitGroup
	codes := make([]int, 40)
	for i := range codes {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			body := fmt.Sprintf("comment=%d+%s", i, strings.Repeat("x", i*100))
			if i%2 == 1 {
				body += "<SCRIPT src=//x>"
			}
			resp, _ := b.post(t, "/upload", fmt.Sprintf("h2-%02d", i), []byte(body))
			codes[i] = resp.StatusCode
		}(i)
	}
	wg.Wait()
	for i, code := range codes {
		want := 200
		if i%2 == 1 {
			want = 403
		}
		marker := fmt.Sprintf("h2-%02d", i)
		rec, insp := inspectionOf(t, e.env, marker)
		if code != want || rec.HTTP.Request.Proto != "HTTP/2.0" || insp == nil || (insp.Results[0].Outcome == contract.InspectMatch) != (want == 403) {
			t.Fatalf("stream %d: status %d proto %s inspection %+v", i, code, rec.HTTP.Request.Proto, insp)
		}
		if got := e.env.Received(marker); (len(got) == 1) != (want == 200) {
			t.Fatalf("stream %d: upstream received %d", i, len(got))
		}
	}
}

// EC-09: simulate mode changes no traffic; an exemption with its own body
// clause carves only the requests it matches out of an enforced deny, and
// never applies on indeterminate input.
func TestBodySimulateAndExemption(t *testing.T) {
	env := testenv.Start(t, testenv.Options{})
	b := newBodyEdge(t, env, env.GatewayURL(), client, nil)
	sim, _ := b.bodyAct(t, contract.ModeSimulate, b.sqlDeny(4096), nil)
	b.waitState(t, sim.ActionID, contract.StateApplied, contract.StateVerified)
	if resp, _ := b.post(t, "/upload", "sim-1", []byte(sqlAttackBody)); resp.StatusCode != 200 || len(env.Received("sim-1")) != 1 {
		t.Fatalf("simulate changed traffic: %d", resp.StatusCode)
	}
	if _, insp := inspectionOf(t, env, "sim-1"); insp == nil || insp.Results[0].Applied != "would_deny" {
		t.Fatalf("simulate inspection %+v", insp)
	}

	deny, _ := b.bodyAct(t, contract.ModeEnforce, b.sqlDeny(4096), nil)
	b.waitState(t, deny.ActionID, contract.StateVerified)
	ex := &contract.ExemptionSpec{DenyActionID: deny.ActionID, Predicate: contract.RequestPredicate{Route: &contract.RouteSelector{RouteID: "upload"},
		Body: &contract.BodyClause{Representation: contract.RepresentationPayloadBytes, MaxInspectBytes: 4096, Literals: []contract.BodyLiteral{{Text: "batch-job=nightly-report"}}}}}
	exAct, _ := b.bodyAct(t, contract.ModeEnforce, nil, ex)
	if v := b.waitState(t, exAct.ActionID, contract.StateVerified); len(v.Verification.Probes) != 2 {
		t.Fatalf("exemption verification %+v", v.Verification)
	}
	both := []byte("batch-job=nightly-report&" + sqlAttackBody)
	if resp, _ := b.post(t, "/upload", "ex-1", both); resp.StatusCode != 200 || len(env.Received("ex-1")) != 1 {
		t.Fatalf("exempted body: %d", resp.StatusCode)
	}
	if resp, _ := b.post(t, "/upload", "ex-2", []byte(sqlAttackBody)); resp.StatusCode != 403 {
		t.Fatalf("attack without the exemption literal: %d", resp.StatusCode)
	}
	// Encoded: the deny is indeterminate (denied) and the exemption cannot
	// apply on input it cannot inspect.
	if resp, _ := b.post(t, "/upload", "ex-3", gzipped(string(both)), "Content-Encoding", "gzip"); resp.StatusCode != 403 {
		t.Fatalf("encoded exempted body: %d", resp.StatusCode)
	}
	_, insp := inspectionOf(t, env, "ex-1")
	applied := map[string]string{}
	for _, r := range insp.Results {
		applied[r.PolicyID] = r.Applied
	}
	if applied[exAct.PolicyID] != "exempted" || applied[deny.PolicyID] != "exempted" {
		t.Fatalf("exemption inspection results %+v", insp.Results)
	}
	_, insp = inspectionOf(t, env, "ex-3")
	for _, r := range insp.Results {
		if r.PolicyID == exAct.PolicyID && r.Applied != "not_exempted" || r.PolicyID == deny.PolicyID && r.Applied != "indeterminate_denied" {
			t.Fatalf("encoded exemption results %+v", insp.Results)
		}
	}
	// Custody: the text literal (in the action request, policy revision,
	// gateway policy cache and the recorded bodies) and the fragment bytes
	// appear in no file the platform or gateway wrote.
	env.StopGateway()
	scanned := 0
	filepath.WalkDir(env.Dir, func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return nil
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return nil
		}
		scanned++
		for _, secret := range []string{"nightly-report", "UNION SELECT"} {
			if bytes.Contains(data, []byte(secret)) {
				t.Errorf("%s holds %q in plaintext", path, secret)
			}
		}
		return nil
	})
	if scanned < 5 {
		t.Fatalf("scanned only %d files", scanned)
	}
}

// EC-08/EC-09: the compiler refuses what the target and grant do not allow,
// handles of other kinds or unknown handles alike, and body previews are
// rate-limited; on_indeterminate pass works only where the target allows it
// and is recorded on every affected request.
func TestBodyClauseAuthorityAndIndeterminatePass(t *testing.T) {
	env := testenv.Start(t, testenv.Options{})
	b := newBodyEdge(t, env, env.GatewayURL(), client, func(cfg *contract.TargetConfig) {
		cfg.BodyInspection.MaxInspectBytes = 8192
		cfg.BodyInspection.MaxBodyPreviewsPerHour = 6
	})
	preview := func(p *contract.RequestPredicate) (int, contract.ErrorCode) {
		var e contract.ErrorBody
		code := b.defender(t, "POST", "/v1/actions/preview", contract.PreviewRequest{Type: contract.ActionRequestDeny, Target: "demo-web", Deny: p}, &e)
		return code, e.Error.Code
	}
	var feats contract.FeaturePage
	b.defender(t, "POST", "/v1/request-features/query", contract.FeatureQuery{Target: "demo-web", EvidenceIDs: []string{b.cite}}, &feats)
	headerHandle := feats.Features[0].Headers[0].ValueHandle
	for name, tc := range map[string]struct {
		mutate func(*contract.BodyClause)
		code   contract.ErrorCode
	}{
		"over the target bound": {func(c *contract.BodyClause) { c.MaxInspectBytes = 16384 }, contract.ErrPolicyInvalid},
		"over the grant bound":  {func(c *contract.BodyClause) { c.MaxInspectBytes = 65 << 10 }, contract.ErrGrantScope},
		"pass not allowed":      {func(c *contract.BodyClause) { c.OnIndeterminate = contract.BodyIndeterminatePass }, contract.ErrPolicyInvalid},
		"header value handle":   {func(c *contract.BodyClause) { c.Literals[0].Handle = headerHandle }, contract.ErrPolicyInvalid},
		"unknown handle":        {func(c *contract.BodyClause) { c.Literals[0].Handle = "mh_" + strings.Repeat("a", 26) }, contract.ErrPolicyInvalid},
		"backtracking pattern":  {func(c *contract.BodyClause) { c.Literals, c.Pattern = nil, `(a+)\1` }, contract.ErrSchemaViolation},
	} {
		p := b.sqlDeny(4096)
		tc.mutate(p.Body)
		code, got := preview(p)
		if tc.code == contract.ErrSchemaViolation {
			if code != 400 && code != 422 {
				t.Errorf("%s: %d %s", name, code, got)
			}
		} else if got != tc.code {
			t.Errorf("%s: %d %s", name, code, got)
		}
	}
	// The five refused previews above did not count (no body was evaluated
	// except for those reaching the rate check); fill the hourly budget.
	n := 0
	for ; n < 10; n++ {
		if code, got := preview(b.sqlDeny(4096)); code != 200 {
			if got != contract.ErrRateExceeded {
				t.Fatalf("preview %d: %d %s", n, code, got)
			}
			break
		}
	}
	if n == 10 || n > 6 {
		t.Fatalf("body previews were not limited (%d accepted)", n)
	}

	// Allow pass on the target: an encoded body then passes, recorded as
	// indeterminate_passed.
	var cfg contract.TargetConfig
	env.AdminClient().Do(context.Background(), "GET", "/v1/admin/targets/demo-web", nil, &cfg)
	cfg.BodyInspection.AllowIndeterminatePass = true
	cfg.BodyInspection.MaxBodyPreviewsPerHour = 100
	if err := env.AdminClient().Do(context.Background(), "PUT", "/v1/admin/targets/demo-web", cfg, nil); err != nil {
		t.Fatal(err)
	}
	p := b.sqlDeny(4096)
	p.Body.OnIndeterminate = contract.BodyIndeterminatePass
	a, _ := b.bodyAct(t, contract.ModeEnforce, p, nil)
	b.waitState(t, a.ActionID, contract.StateVerified)
	if resp, _ := b.post(t, "/upload", "pass-gzip", gzipped(sqlAttackBody), "Content-Encoding", "gzip"); resp.StatusCode != 200 || len(env.Received("pass-gzip")) != 1 {
		t.Fatalf("indeterminate pass: %d", resp.StatusCode)
	}
	if _, insp := inspectionOf(t, env, "pass-gzip"); insp == nil || insp.Results[0].Applied != "indeterminate_passed" || insp.Results[0].Reason != contract.InspectEncodingUnsupported {
		t.Fatalf("indeterminate pass record %+v", insp)
	}
	if resp, _ := b.post(t, "/upload", "pass-match", []byte(sqlAttackBody)); resp.StatusCode != 403 {
		t.Fatalf("a determinate match still denies: %d", resp.StatusCode)
	}
}

// EC-09: inspection memory is bounded gateway-wide. While one request holds
// the whole budget, another body request cannot be inspected; it is
// indeterminate (inspection_resources_exhausted) and denied, never passed
// uninspected. Once the budget frees, inspection resumes.
func TestInspectionMemoryBudget(t *testing.T) {
	env := testenv.Start(t, testenv.Options{GatewayLimits: gateway.Limits{InspectWaitMS: 3000, InspectMemoryBytes: contract.CeilingMaxInspectBytes + 32<<10}})
	b := newBodyEdge(t, env, env.GatewayURL(), client, func(cfg *contract.TargetConfig) { cfg.BodyInspection.MaxInspectBytes = contract.CeilingMaxInspectBytes })
	a, _ := b.bodyAct(t, contract.ModeEnforce, b.sqlDeny(contract.CeilingMaxInspectBytes), nil)
	b.waitState(t, a.ActionID, contract.StateVerified)

	// A chunked upload that stalls holds a full-ceiling reservation.
	pr, pw := io.Pipe()
	held := make(chan int, 1)
	go func() {
		resp, _ := b.postReader(t, "/upload", "mem-holder", pr)
		held <- resp.StatusCode
	}()
	pw.Write([]byte("name=holder"))
	time.Sleep(300 * time.Millisecond)
	if resp, _ := b.post(t, "/upload", "mem-refused", []byte("name=benign")); resp.StatusCode != 403 || len(env.Received("mem-refused")) != 0 {
		t.Fatalf("request without inspection memory: %d", resp.StatusCode)
	}
	pw.Write([]byte("&done=1"))
	pw.Close()
	if code := <-held; code != 200 {
		t.Fatalf("holder: %d", code)
	}
	if resp, _ := b.post(t, "/upload", "mem-after", []byte("name=benign")); resp.StatusCode != 200 {
		t.Fatalf("after the budget freed: %d", resp.StatusCode)
	}
	if _, insp := inspectionOf(t, env, "mem-refused"); insp == nil || insp.StopReason != contract.InspectStopResources || insp.InspectedBytes != 0 ||
		insp.Results[0].Reason != contract.InspectResourcesExhausted || insp.Results[0].Applied != "indeterminate_denied" {
		t.Fatalf("refused inspection record %+v", insp)
	}
}

// EC-09: a client that aborts during inspection, over HTTP/1.1 (connection
// closed mid-body) or HTTP/2 (stream reset), leaves nothing forwarded, a
// record that says the body was incomplete, and a gateway that keeps serving.
func TestBodyInspectionAborts(t *testing.T) {
	e := newTLSEdge(t, gateway.ListenerConfig{ID: "edge", Kind: contract.ListenerDirect, Listen: "127.0.0.1:18201"})
	c, tr := e.client(true)
	defer tr.CloseIdleConnections()
	b := newBodyEdge(t, e.env, e.url(""), c, nil)
	a, _ := b.bodyAct(t, contract.ModeEnforce, b.sqlDeny(4096), nil)
	b.waitState(t, a.ActionID, contract.StateVerified)

	// HTTP/1.1: 10 of 100 declared bytes, then the connection closes.
	conn, err := net.Dial("tcp", e.env.ListenerAddr("edge"))
	if err != nil {
		t.Fatal(err)
	}
	fmt.Fprintf(conn, "POST /upload HTTP/1.1\r\nHost: demo-web.example\r\n%s: abort-h1\r\nContent-Length: 100\r\n\r\nname=parti", markerHeader)
	time.Sleep(200 * time.Millisecond)
	conn.Close()

	// HTTP/2: part of a body, then the stream is reset.
	ctx, cancel := context.WithCancel(context.Background())
	pr, pw := io.Pipe()
	req, _ := http.NewRequestWithContext(ctx, "POST", e.url("/upload"), pr)
	req.Header.Set(markerHeader, "abort-h2")
	done := make(chan error, 1)
	go func() {
		resp, err := c.Do(req)
		if err == nil {
			resp.Body.Close()
		}
		done <- err
	}()
	pw.Write([]byte("name=partial"))
	time.Sleep(200 * time.Millisecond)
	cancel()
	pw.CloseWithError(context.Canceled)
	<-done

	for _, marker := range []string{"abort-h1", "abort-h2"} {
		rec, insp := inspectionOf(t, e.env, marker)
		h := rec.HTTP
		if insp == nil || insp.BodyComplete || len(insp.Results) != 1 || insp.Results[0].Outcome != contract.InspectIndeterminate {
			t.Fatalf("%s inspection %+v", marker, insp)
		}
		if h.Request.Body.Complete || h.Request.Body.Forwarded != 0 || h.Upstream.Attempted || len(e.env.Received(marker)) != 0 {
			t.Fatalf("%s: body %+v upstream %+v", marker, h.Request.Body, h.Upstream)
		}
	}
	if resp, _ := b.post(t, "/upload", "after-aborts", []byte("name=fine")); resp.StatusCode != 200 {
		t.Fatalf("gateway after aborts: %d", resp.StatusCode)
	}
}
