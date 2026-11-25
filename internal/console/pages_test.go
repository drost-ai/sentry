package console

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/drost-ai/sentry/internal/apiclient"
	"github.com/drost-ai/sentry/internal/contract"
)

var (
	testIncident   = "in_" + strings.Repeat("a", 26)
	testAction     = "ac_" + strings.Repeat("b", 26)
	testRefused    = "ac_" + strings.Repeat("c", 26)
	testAssessment = "as_" + strings.Repeat("d", 26)
	evA            = "ev1_" + strings.Repeat("0", 31) + "a"
	evB            = "ev1_" + strings.Repeat("0", 31) + "b"
	evC            = "ev1_" + strings.Repeat("0", 31) + "c"
	evD            = "ev1_" + strings.Repeat("0", 31) + "d"
	evE            = "ev1_" + strings.Repeat("0", 31) + "e"
)

// attackStory fills the fake API with one contained incident: two cited
// requests, an assessment, a verified block and a refused request.
func attackStory(api *fakeAPI, opened time.Time) {
	rev := revision(testIncident, 2, opened,
		signal("http.scanner_burst", "reconnaissance", "low", opened, evB),
		signal("http.sql_injection", "attempt", "high", opened, evA, evB))
	rev.Evidence, rev.EvidenceCount = []string{evA, evB}, 9
	rev.Uncertainties = []string{"source_identity_is_direct_peer_only_nat_or_shared_addresses_possible", "something_new_here"}
	rev.UnavailablePlane = []string{"process"}
	api.incidents[testIncident] = rev
	api.observations[evA] = observation(evA, opened, contract.DispositionForwarded, 200, attacker)
	blocked := observation(evB, opened.Add(8*time.Second), contract.DispositionDenied, 403, attacker)
	blocked.HTTP.PolicyMatches = []contract.PolicyMatch{{ActionID: testAction, Kind: "deny", Mode: "enforce", Effect: "denied"}}
	api.observations[evB] = blocked
	api.rawPaths[evA], api.rawPaths[evB] = "/api/search?q=' OR 1=1--", "/api/items?id=1"

	action := denyAction(testAction, contract.StateVerified, "enforce", opened.Add(3*time.Second), attacker+"/32")
	verifiedAt := opened.Add(6 * time.Second)
	action.Owner, action.GrantID, action.GrantRevision = "pr-defender", "gr-defender", 1
	action.Request.Citations = contract.Citations{IncidentID: testIncident, EvidenceIDs: []string{evA}}
	action.Request.Reason = "One source is sending injection attempts."
	action.Verification = &contract.Verification{State: "verified", Method: "gateway_http_probe", VerifiedAt: &verifiedAt,
		Probes: []contract.ProbeObservation{{Kind: "match", Passed: true}, {Kind: "control", Passed: true}}}
	action.Impact = &contract.ImpactPreview{State: "sufficient", Baseline: contract.BaselineImpact{Considered: 23, Matched: 5, DistinctSources: 1, MatchedFraction: 0.2}}
	action.ClaimNotice = "request.reason is the client's claim"
	api.actions[testAction] = action
	api.ledgers[testAction] = []contract.ActionEvent{
		{ActionID: testAction, Sequence: 1, To: contract.StateRequested, Actor: "pr-defender", RecordedAt: opened.Add(3 * time.Second)},
		{ActionID: testAction, Sequence: 2, From: contract.StateRequested, To: contract.StateAuthorized, Actor: "platform", RecordedAt: opened.Add(3 * time.Second)},
	}

	refused := denyAction(testRefused, contract.StateDenied, "enforce", opened.Add(2*time.Second), "203.0.113.0/24")
	refused.Owner, refused.Applied, refused.ExpiresAt = "pr-defender", nil, nil
	refused.Denial = &contract.Denial{Code: "duration_exceeded", Message: "longer than the grant allows"}
	api.actions[testRefused] = refused

	api.assessments[testAssessment] = contract.Assessment{AssessmentID: testAssessment, Target: "demo-web", Principal: "pr-defender", IncidentID: testIncident,
		Verdict: "malicious", Confidence: "high", Summary: "Injection attempts from one source.", AgentName: "defender-01", Citations: []string{evA},
		RecordedAt: opened.Add(time.Second), ClaimNotice: "the assessment is the client's claim"}
}

// testBase is the base URL of the fake API of the running test's console.
var testBase string

func testPages(t *testing.T, api *fakeAPI, mode string) (*Pages, *State) {
	t.Helper()
	state, base := startConsole(t, api, mode)
	testBase = base
	eventually(t, "the link to be live", state, func(s Snapshot) bool { return s.Link.State == LinkLive })
	return &Pages{API: apiclient.New(base, fakeToken, nil), Target: "demo-web", State: state, Version: "test"}, state
}

func TestIncidentPageShowsEvidenceResponseAndLimits(t *testing.T) {
	api := newFakeAPI()
	opened := time.Now().Add(-20 * time.Second)
	attackStory(api, opened)
	api.emit(contract.EventAssessmentRecorded, "assessment", testAssessment, nil)
	pages, _ := testPages(t, api, RevealFlagged)
	ctx := context.Background()

	list, err := pages.Incidents(ctx)
	if err != nil || len(list.Incidents) != 1 {
		t.Fatalf("incidents: %+v %v", list, err)
	}
	if row := list.Incidents[0]; row.State != "contained" || row.ContainedAfterMS != 5000 || row.ContainedBy != "defender-01" || row.Requests != 3 ||
		row.Title != "SQL injection attempts from one source" || row.Source != attacker || len(row.Rules) != 2 {
		t.Fatalf("incident row: %+v", row)
	}

	d, err := pages.Incident(ctx, testIncident)
	if err != nil {
		t.Fatal(err)
	}
	if d.Incident.State != "contained" || d.EvidenceTotal != 9 || !d.RawReads || d.Lifecycle == nil || d.Lifecycle.State != "open" || d.RuleSet != "" {
		t.Fatalf("head: %+v lifecycle %+v", d.Incident, d.Lifecycle)
	}
	if len(d.Signals) != 2 || d.Signals[0].Rule != "http.sql_injection" || d.Signals[0].Count != 2 {
		t.Fatalf("signals: %+v", d.Signals)
	}
	if len(d.Evidence) != 2 || d.Evidence[0].EvidenceID != evA || d.Evidence[0].Outcome != OutcomeFlagged || d.Evidence[0].Rule != "http.sql_injection" ||
		d.Evidence[0].Path != "/api/search?q=' OR 1=1--" || d.Evidence[1].Outcome != OutcomeBlocked || d.Evidence[1].Path != "/api/items?id=1" {
		t.Fatalf("evidence: %+v", d.Evidence)
	}
	if len(d.Uncertainties) != 2 || !strings.HasPrefix(d.Uncertainties[0], "The source is the address that connected.") || d.Uncertainties[1] != "Something new here." ||
		len(d.UnavailablePlanes) != 1 {
		t.Fatalf("limits: %q %q", d.Uncertainties, d.UnavailablePlanes)
	}
	if len(d.Assessments) != 1 || d.Assessments[0].Agent != "defender-01" || d.Assessments[0].ClaimNotice == "" || d.Assessments[0].Citations != 1 {
		t.Fatalf("assessments: %+v", d.Assessments)
	}
	if len(d.Controls) != 2 {
		t.Fatalf("controls: %+v", d.Controls)
	}
	var block ControlView
	for _, c := range d.Controls {
		if c.ActionID == testAction {
			block = c
		}
	}
	if !block.Verified || block.Reason == "" || block.Verification == nil || block.Verification.Passed != 2 || block.Verification.Probes != 2 ||
		block.Impact == nil || block.Impact.Matched != 5 || block.Impact.Sources != 1 || block.IncidentID != testIncident || block.CanRelease {
		t.Fatalf("control: %+v", block)
	}
	want := []int64{0, 1000, 5000, 6000}
	for i, s := range d.Stages {
		if s.At == nil || s.AfterMS != want[i] {
			t.Fatalf("stage %d %q: %+v", i, s.Label, s)
		}
	}
	if len(d.Timeline) != 1 || d.Timeline[0].IncidentID != testIncident || d.Timeline[0].Actor != ActorAgent {
		t.Fatalf("timeline: %+v", d.Timeline)
	}

	// The cited requests were read once, when the incident was first seen;
	// opening its page twice reads nothing more.
	if _, err := pages.Incident(ctx, testIncident); err != nil {
		t.Fatal(err)
	}
	api.mu.Lock()
	reads := append([]string(nil), api.rawReads...)
	api.mu.Unlock()
	sort.Strings(reads)
	if len(reads) != 2 || reads[0] != evA || reads[1] != evB {
		t.Fatalf("raw reads: %v", reads)
	}

	for _, id := range []string{"in-1", "../" + testIncident, "in_" + strings.Repeat("z", 26)} {
		if _, err := pages.Incident(ctx, id); !errors.Is(err, ErrNotFound) {
			t.Fatalf("incident %q: %v", id, err)
		}
	}
}

func TestControlsPageKeepsRequestDecisionAndProofApart(t *testing.T) {
	api := newFakeAPI()
	opened := time.Now().Add(-20 * time.Second)
	attackStory(api, opened)
	pages, _ := testPages(t, api, RevealNone)
	ctx := context.Background()

	page, err := pages.Controls(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(page.InForce) != 1 || len(page.History) != 1 || page.CanRelease {
		t.Fatalf("controls: %+v", page)
	}
	live, refused := page.InForce[0], page.History[0]
	if live.ActionID != testAction || live.Title != "Deny requests from "+attacker || live.By != "defender-01" || live.DurationSeconds != 900 ||
		live.AppliedAt == nil || live.ExpiresAt == nil || live.GrantID != "gr-defender" || live.Denial != nil {
		t.Fatalf("in force: %+v", live)
	}
	if refused.ActionID != testRefused || refused.Live || refused.Denial == nil || refused.Denial.Code != "duration_exceeded" || refused.AppliedAt != nil {
		t.Fatalf("refused: %+v", refused)
	}

	detail, err := pages.Control(ctx, testAction)
	if err != nil || len(detail.Ledger) != 2 || detail.Ledger[1].To != contract.StateAuthorized || detail.Control.ActionID != testAction {
		t.Fatalf("control detail: %+v %v", detail, err)
	}
	if _, err := pages.Control(ctx, "ac-1"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("malformed action id: %v", err)
	}
	if _, err := pages.Release(ctx, testAction); !errors.Is(err, ErrNotEnabled) {
		t.Fatalf("release without an operator credential: %v", err)
	}
}

func do(t *testing.T, method, url string, headers map[string]string) (int, map[string]any) {
	t.Helper()
	req, err := http.NewRequest(method, url, nil)
	if err != nil {
		t.Fatal(err)
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var body map[string]any
	json.NewDecoder(resp.Body).Decode(&body)
	return resp.StatusCode, body
}

func TestActionsAndDataAreForTheConsolePageOnly(t *testing.T) {
	api := newFakeAPI()
	attackStory(api, time.Now().Add(-20*time.Second))
	pages, state := testPages(t, api, RevealFlagged)
	srv := httptest.NewServer((&Server{State: state, Pages: pages}).Handler())
	defer srv.Close()
	page := map[string]string{actionHeader: "1", "Sec-Fetch-Site": "same-origin"}

	// Reading data: the page itself, a direct visit and a non-browser client
	// may; a page on another site may not.
	for site, want := range map[string]int{"": 200, "same-origin": 200, "none": 200, "cross-site": 403, "same-site": 403} {
		headers := map[string]string{}
		if site != "" {
			headers["Sec-Fetch-Site"] = site
		}
		for _, path := range []string{"/api/incidents", "/api/snapshot", "/api/controls"} {
			if status, _ := do(t, "GET", srv.URL+path, headers); status != want {
				t.Fatalf("GET %s from %q: %d, want %d", path, site, status, want)
			}
		}
		if status, _ := do(t, "GET", srv.URL+"/", headers); status != 200 {
			t.Fatalf("the page itself from %q: %d", site, status)
		}
	}

	// Making the platform do something needs the page's own header, and a
	// browser must say the request is the page's.
	reveal := srv.URL + "/api/evidence/" + evD + "/reveal"
	api.mu.Lock()
	api.observations[evD] = observation(evD, time.Now(), contract.DispositionForwarded, 200, "198.51.100.23")
	api.rawPaths[evD] = "/pricing?plan=team"
	before := len(api.rawReads)
	api.mu.Unlock()
	for name, headers := range map[string]map[string]string{
		"no header":             {},
		"another site":          {actionHeader: "1", "Sec-Fetch-Site": "cross-site"},
		"a direct visit":        {actionHeader: "1", "Sec-Fetch-Site": "none"},
		"header without a site": {"Sec-Fetch-Site": "same-origin"},
	} {
		if status, _ := do(t, "POST", reveal, headers); status != http.StatusForbidden {
			t.Fatalf("reveal with %s: %d", name, status)
		}
	}
	api.mu.Lock()
	if len(api.rawReads) != before {
		t.Fatalf("a refused request read raw evidence: %v", api.rawReads)
	}
	api.mu.Unlock()
	status, body := do(t, "POST", reveal, page)
	if status != 200 || body["path"] != "/pricing?plan=team" || body["user_agent"] != "scanner/1.0" || body["audit_id"] != "audit-"+evD || body["host"] != "demo.example" {
		t.Fatalf("reveal: %d %v", status, body)
	}
	if detail, err := pages.Evidence(context.Background(), evD); err != nil || !detail.PathRead || detail.Request.Path != "/pricing?plan=team" ||
		detail.Custody == nil || detail.Custody.Archive != "remote_committed" || len(detail.Custody.History) != 2 || detail.Disposition != contract.DispositionForwarded {
		t.Fatalf("evidence page: %+v %v", detail, err)
	}
	if status, body := do(t, "POST", srv.URL+"/api/evidence/not-an-id/reveal", page); status != 404 || body["error"] != "not_found" {
		t.Fatalf("malformed evidence id: %d %v", status, body)
	}

	// Release is off unless an operator credential was given, and then it is
	// made with that credential, never the reader's.
	release := srv.URL + "/api/controls/" + testAction + "/release"
	if status, body := do(t, "POST", release, page); status != http.StatusForbidden || body["error"] != "not_enabled" {
		t.Fatalf("release without an operator: %d %v", status, body)
	}
	pages.Operator = apiclient.New(testBase, fakeDefender, nil)
	if status, _ := do(t, "POST", release, map[string]string{"Sec-Fetch-Site": "same-origin"}); status != http.StatusForbidden {
		t.Fatalf("release without the page header: %d", status)
	}
	status, body = do(t, "POST", release, page)
	if status != 200 || body["state"] != contract.StateRevoking {
		t.Fatalf("release: %d %v", status, body)
	}
	api.mu.Lock()
	defer api.mu.Unlock()
	if len(api.revokes) != 1 || api.revokes[0] != fakeDefender+" "+testAction {
		t.Fatalf("revokes: %v", api.revokes)
	}
}

func TestIncidentModeReadsEveryRequestOfAnActiveSource(t *testing.T) {
	api := newFakeAPI()
	now := time.Now()
	api.incidents[testIncident] = revision(testIncident, 1, now.Add(-5*time.Second), signal("http.scanner_burst", "reconnaissance", "low", now, evA))
	api.observations[evA] = observation(evA, now.Add(-5*time.Second), contract.DispositionForwarded, 404, attacker)
	api.observations[evB] = observation(evB, now.Add(-4*time.Second), contract.DispositionForwarded, 404, attacker)
	api.observations[evC] = observation(evC, now.Add(-4*time.Second), contract.DispositionForwarded, 200, "198.51.100.23")
	for _, id := range []string{evA, evB, evC, evD, evE} {
		api.rawPaths[id] = "/path-of-" + id
	}
	state, _ := startConsole(t, api, RevealIncident)
	eventually(t, "the backfill", state, func(s Snapshot) bool { return s.Link.State == LinkLive })

	// A further request of the attacker, and one of a visitor.
	api.observe(observation(evD, time.Now(), contract.DispositionForwarded, 404, attacker))
	second := "198.51.100.99"
	api.observe(observation(evE, time.Now(), contract.DispositionForwarded, 200, second))
	snap := eventually(t, "the attacker's next request with its line", state, func(s Snapshot) bool {
		r := row(s, evD)
		return r != nil && r.Path != "" && row(s, evE) != nil
	})
	for id, read := range map[string]bool{evA: true, evB: true, evD: true, evC: false, evE: false} {
		if r := row(snap, id); r == nil || (r.Path != "") != read {
			t.Fatalf("%s: %+v, want line read %v", id, r, read)
		}
	}
	if r := row(snap, evB); r.Outcome != OutcomeForwarded || r.Rule != "" {
		t.Fatalf("an uncited request was called flagged: %+v", r)
	}

	// When an incident opens for the visitor, the request already listed is
	// read too.
	other := "in_" + strings.Repeat("e", 26)
	rev := revision(other, 1, time.Now(), signal("http.sensitive_file_probe", "reconnaissance", "low", time.Now(), "ev-not-listed"))
	rev.SourceKey = "client:" + second
	api.mu.Lock()
	api.incidents[other] = rev
	api.mu.Unlock()
	api.emit(contract.EventIncidentRevised, "incident", other, nil)
	eventually(t, "the visitor's earlier request", state, func(s Snapshot) bool { return row(s, evE).Path == "/path-of-"+evE })

	api.mu.Lock()
	defer api.mu.Unlock()
	for _, id := range api.rawReads {
		if id == evC {
			t.Fatalf("a request of a source without an incident was read: %v", api.rawReads)
		}
	}
}

func TestHistoryReplayRestoresTheResponseAfterARestart(t *testing.T) {
	api := newFakeAPI()
	opened := time.Now().Add(-10 * time.Minute)
	attackStory(api, opened)
	// What happened before this console started is only in the journal.
	api.observe(observation("ev-old", opened, contract.DispositionForwarded, 200, attacker))
	api.emit(contract.EventEscalationRaised, "incident", testIncident, contract.EscalationEventData{IncidentID: testIncident, Revision: 1, Reason: "new_incident", Severity: "high", EscalatedAt: opened})
	api.emit(contract.EventAssessmentRecorded, "assessment", testAssessment, nil)
	for _, to := range []string{contract.StateRequested, contract.StateAuthorized, contract.StateApplied, contract.StateVerified} {
		api.emit(contract.EventActionTransitioned, "action", testAction, contract.ActionEventData{ActionID: testAction, To: to})
	}
	api.emit(contract.EventActionTransitioned, "action", testRefused, contract.ActionEventData{ActionID: testRefused, To: contract.StateDenied})
	api.floor = 1

	pages, state := testPages(t, api, RevealNone)
	steps := state.Steps(testIncident, map[string]bool{testAction: true, testRefused: true})
	if len(steps) != 7 {
		t.Fatalf("replayed steps: %+v", steps)
	}
	texts := map[string]bool{}
	for _, s := range steps {
		texts[s.Text] = true
	}
	for _, want := range []string{
		"Incident opened (high severity) and escalated to agents.",
		"Recorded an assessment (malicious, high confidence) citing 1 evidence records.",
		"Verified by an independent probe through the gateway.",
		"Refused the request: duration_exceeded.",
	} {
		if !texts[want] {
			t.Fatalf("replay lacks %q: %v", want, texts)
		}
	}
	if got := state.Assessments(testIncident); len(got) != 1 || got[0].AssessmentID != testAssessment {
		t.Fatalf("assessments: %+v", got)
	}
	if snap := state.Snapshot(); snap.KPI.Total != 0 || row(snap, "ev-old") != nil {
		t.Fatalf("old traffic was replayed: %+v", snap.KPI)
	}
	// The incident is ten minutes old: still active, with its response.
	d, err := pages.Incident(context.Background(), testIncident)
	if err != nil || len(d.Timeline) != 7 || len(d.Assessments) != 1 {
		t.Fatalf("incident after restart: %d steps, %d assessments, %v", len(d.Timeline), len(d.Assessments), err)
	}
}

func TestAccessPageShowsOnlyWhatItsCredentialsMaySee(t *testing.T) {
	api := newFakeAPI()
	attackStory(api, time.Now().Add(-20*time.Second))
	api.emit(contract.EventAssessmentRecorded, "assessment", testAssessment, nil)
	until := time.Now().Add(24 * time.Hour)
	api.principals = []contract.Principal{
		{PrincipalID: "pr-defender", Name: "defender-01", Role: "defender", Status: "active"},
		{PrincipalID: "pr-console", Name: "console", Role: "reader", Status: "active"},
		{PrincipalID: "pr-other", Name: "other-gateway", Role: "producer", Status: "active", Target: "another-target"},
	}
	api.grants = []contract.Grant{
		{GrantID: "gr-defender", Revision: 2, Status: "active", GrantSpec: contract.GrantSpec{Principal: "pr-defender", Targets: []string{"demo-web"},
			Capabilities: []string{contract.CapRequestDeny}, Modes: []string{"simulate", "enforce"}, ValidUntil: &until,
			Constraints: contract.GrantConstraints{MaxDurationSeconds: 3600, MaxConcurrentActions: 3, MaxImpactFraction: 0.3}}},
		{GrantID: "gr-old", Revision: 1, Status: "superseded", GrantSpec: contract.GrantSpec{Principal: "pr-defender", Targets: []string{"demo-web"}}},
		{GrantID: "gr-elsewhere", Revision: 1, Status: "active", GrantSpec: contract.GrantSpec{Principal: "pr-other", Targets: []string{"another-target"}}},
	}
	pages, _ := testPages(t, api, RevealFlagged)
	ctx := context.Background()

	page, err := pages.Access(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if page.Console.Name != "console" || page.Console.Role != "reader" || len(page.Own) != 1 || page.Own[0].Capabilities[0] != contract.CapRawRead ||
		page.AdminRead || len(page.Principals) != 0 || len(page.Grants) != 0 || page.CanRelease {
		t.Fatalf("reader's view: %+v", page)
	}
	if len(page.Agents) != 1 || page.Agents[0].Name != "defender-01" || page.Agents[0].Principal != "pr-defender" || page.Agents[0].Actions != 2 ||
		page.Agents[0].Refused != 1 || page.Agents[0].InForce != 1 || page.Agents[0].Assessments != 1 {
		t.Fatalf("agents: %+v", page.Agents)
	}

	pages.Admin = apiclient.New(testBase, fakeAdminToken, nil)
	page, err = pages.Access(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if !page.AdminRead || len(page.Principals) != 2 || page.Principals[0].Name != "console" || len(page.Grants) != 1 {
		t.Fatalf("with the administrator credential: %+v", page)
	}
	if g := page.Grants[0]; g.GrantID != "gr-defender" || g.PrincipalName != "defender-01" || g.MaxDurationS != 3600 || g.MaxConcurrent != 3 || g.ValidUntil == nil || len(g.Modes) != 2 {
		t.Fatalf("grant: %+v", g)
	}
}

func TestHealthPage(t *testing.T) {
	api := newFakeAPI()
	pages, _ := testPages(t, api, RevealFlagged)
	page, err := pages.Health(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if page.Status != "ok" || len(page.Components) != 2 || page.Components[1].Status != "degraded" || page.Components[1].Detail == "" ||
		page.Overdue != 1 || page.Lost != 0 || !page.CustodyRead || page.Console != "test" || page.Link.State != LinkLive || !page.Link.RawReads {
		t.Fatalf("health: %+v", page)
	}
}

func TestSensorsPage(t *testing.T) {
	api := newFakeAPI()
	pages, _ := testPages(t, api, RevealNone)
	ctx := context.Background()

	// A target without sensors (a Compose installation).
	page, err := pages.Sensors(ctx)
	if err != nil || page.Unavailable != "" || len(page.Nodes) != 0 || len(page.Records) != 0 {
		t.Fatalf("no sensors: %+v %v", page, err)
	}
	// A platform that cannot serve sensor data to this principal.
	api.mu.Lock()
	api.sensorError = contract.ErrCapabilityUnavailable
	api.mu.Unlock()
	if page, err = pages.Sensors(ctx); err != nil || page.Unavailable != string(contract.ErrCapabilityUnavailable) {
		t.Fatalf("unavailable: %+v %v", page, err)
	}

	now := time.Now()
	status := int32(0)
	record := func(id, kind, plane string, at time.Time) contract.SensorObservation {
		return contract.SensorObservation{EvidenceID: id, Kind: kind, Plane: plane, Target: "demo-web", Scope: contract.SensorScope{NodeName: "node-1"},
			Workload: &contract.WorkloadRef{Namespace: "shop", PodName: "web-1"}, Times: contract.SensorTimes{ObservedAt: at}}
	}
	exec := record("ev-s1", "process_exec", "process", now.Add(-20*time.Second))
	exec.Process = &contract.ProcessSummary{Binary: "/usr/local/bin/node"}
	exit := record("ev-s2", "process_exit", "process", now.Add(-10*time.Second))
	exit.Process = &contract.ProcessSummary{BinaryName: "node", Status: &status}
	audit := record("ev-s3", "audit_event", "audit", now.Add(-5*time.Second))
	audit.Workload, audit.Audit = nil, &contract.AuditSummary{Verb: "patch", Username: "deployer", ResponseCode: 200}
	api.mu.Lock()
	api.sensorError = ""
	api.coverage = contract.SensorCoverage{Target: "demo-web", Sources: []contract.NodeCoverage{
		{NodeName: "node-1", Producer: "sensor-node-1", Planes: []contract.PlaneCoverage{{Plane: "process", State: "verified", Gaps: 2}}},
		{Producer: "sensor-audit", Planes: []contract.PlaneCoverage{{Plane: "audit", State: "stale", Reason: "no heartbeat"}}},
	}}
	api.sensorRecords = []contract.SensorObservation{exec, exit, audit}
	api.mu.Unlock()

	page, err = pages.Sensors(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(page.Nodes) != 2 || page.Nodes[0].Node != "cluster" || page.Nodes[1].Planes[0].Gaps != 2 || page.Nodes[0].Planes[0].Reason != "no heartbeat" {
		t.Fatalf("coverage: %+v", page.Nodes)
	}
	// Nothing arrived in the last three seconds, so the rate is zero and
	// the rows reach back as far as it takes to find some.
	if page.WindowSeconds != 300 || len(page.Records) != 3 || page.ByPlane["process"] != 2 || page.ByPlane["audit"] != 1 || page.PerSecond != 0 || page.Partial {
		t.Fatalf("records: window %d, %d rows, %v, rate %v", page.WindowSeconds, len(page.Records), page.ByPlane, page.PerSecond)
	}
	if r := page.Records; r[0].Text != "patch by deployer (200)" || r[0].Workload != "" || r[1].Text != "exit node, status 0" ||
		r[2].Text != "exec /usr/local/bin/node" || r[2].Workload != "shop/web-1" || r[2].Node != "node-1" {
		t.Fatalf("rows: %+v", page.Records)
	}
}
