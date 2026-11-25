package console

import (
	"fmt"
	"testing"
	"time"

	"github.com/drost-ai/sentry/internal/contract"
)

const attacker = "203.0.113.47"

type fakeClock struct{ t time.Time }

func (c *fakeClock) now() time.Time { return c.t }

func newClock() *fakeClock {
	return &fakeClock{t: time.Date(2026, 11, 25, 20, 0, 30, 0, time.UTC)}
}

func observation(id string, at time.Time, disposition string, status int, source string) contract.Observation {
	durable := at.Add(120 * time.Millisecond)
	return contract.Observation{EvidenceID: id, Kind: contract.KindHTTPTransaction, ObservedAt: at,
		Durability: contract.Durability{LocalDurable: &durable},
		Source:     &contract.SourceSummary{Key: "peer:" + source, PeerIP: source},
		HTTP:       &contract.HTTPSummary{Method: "GET", RouteIDs: []string{"search"}, Status: status, Disposition: disposition}}
}

func revision(id string, rev int, at time.Time, signals ...contract.Signal) contract.IncidentRevision {
	severity := "low"
	for _, s := range signals {
		if severityRank[s.Severity] > severityRank[severity] {
			severity = s.Severity
		}
	}
	return contract.IncidentRevision{IncidentID: id, Target: "demo-web", Revision: rev, EnvelopeRevision: rev, SourceKey: "peer:" + attacker,
		Severity: severity, Signals: signals, Timing: contract.IncidentTiming{FirstObservedAt: at, LastObservedAt: at, RevisedAt: at}}
}

func signal(rule, class, severity string, at time.Time, evidence ...string) contract.Signal {
	return contract.Signal{RuleID: rule, Class: class, Severity: severity, Evidence: evidence, Count: len(evidence), FirstSeen: at, LastSeen: at}
}

func denyAction(id, state, mode string, created time.Time, cidr string) contract.Action {
	applied := created.Add(2 * time.Second)
	expires := created.Add(15 * time.Minute)
	return contract.Action{ActionID: id, Type: "gateway.request_deny", Target: "demo-web", Mode: mode, State: state, CreatedAt: created, ExpiresAt: &expires,
		Applied: &contract.AppliedState{AppliedAt: applied},
		Request: &contract.ActionRequest{Type: "gateway.request_deny", Target: "demo-web", Mode: mode, DurationSeconds: 900, AgentName: "defender-01",
			Deny: &contract.RequestPredicate{Source: &contract.SourceClause{CIDRs: []string{cidr}}}}}
}

func lastBucket(snap Snapshot, second int64) Bucket {
	for _, b := range snap.Buckets {
		if b.Second == second {
			return b
		}
	}
	return Bucket{Second: -1}
}

func TestObserveCountsEachFinishedRequestOnce(t *testing.T) {
	clock := newClock()
	s := NewState("demo-web", clock.now)
	at := clock.t.Add(-2 * time.Second)

	if !s.Observe(observation("ev-a", at, contract.DispositionForwarded, 200, "198.51.100.23")) {
		t.Fatal("a forwarded request was not counted")
	}
	if s.Observe(observation("ev-a", at, contract.DispositionForwarded, 200, "198.51.100.23")) {
		t.Fatal("the same request was counted twice")
	}
	denied := observation("ev-b", at, contract.DispositionDenied, 403, attacker)
	denied.HTTP.PolicyMatches = []contract.PolicyMatch{{ActionID: "ac-1", Kind: "deny", Mode: "enforce", Effect: "denied"}}
	s.Observe(denied)
	probe := observation("ev-probe", at, contract.DispositionForwarded, 200, attacker)
	probe.Probe = true
	open := observation("ev-open", at, contract.DispositionForwarded, 200, attacker)
	open.Stage = "open"
	gap := contract.Observation{EvidenceID: "ev-gap", Kind: contract.KindCaptureGap, ObservedAt: at}
	if s.Observe(probe) || s.Observe(open) || s.Observe(gap) {
		t.Fatal("a probe, an open stage or a capture gap was counted as a client request")
	}
	other := observation("ev-c", at, "upstream_error", 502, "198.51.100.23")
	s.Observe(other)
	s.Action(denyAction("ac-1", contract.StateVerified, "enforce", at, attacker+"/32"))

	snap := s.Snapshot()
	if snap.KPI.Total != 3 || snap.KPI.Blocked != 1 || snap.KPI.Flagged != 0 {
		t.Fatalf("totals: %+v", snap.KPI)
	}
	if b := lastBucket(snap, at.Unix()); b.Forwarded != 2 || b.Blocked != 1 || b.Flagged != 0 {
		t.Fatalf("bucket: %+v", b)
	}
	if len(snap.Buckets) != windowSeconds || snap.Buckets[windowSeconds-1].Second != clock.t.Unix() {
		t.Fatalf("window: %d buckets ending %d", len(snap.Buckets), snap.Buckets[len(snap.Buckets)-1].Second)
	}
	if len(snap.Requests) != 3 {
		t.Fatalf("rows: %+v", snap.Requests)
	}
	outcomes := map[string]string{}
	for _, r := range snap.Requests {
		outcomes[r.EvidenceID] = r.Outcome + "/" + r.Detail
	}
	if outcomes["ev-a"] != "forwarded/" || outcomes["ev-b"] != "blocked/" || outcomes["ev-c"] != "other/upstream_error" {
		t.Fatalf("outcomes: %v", outcomes)
	}
	if snap.KPI.StoredP95MS != 120 {
		t.Fatalf("stored p95: %d", snap.KPI.StoredP95MS)
	}
	if len(snap.Controls) != 1 || snap.Controls[0].Blocked != 1 || !snap.Controls[0].Live || !snap.Controls[0].Verified ||
		snap.Controls[0].Title != "Deny requests from "+attacker || snap.Controls[0].By != "defender-01" || snap.KPI.LiveControls != 1 {
		t.Fatalf("control: %+v", snap.Controls)
	}
}

func TestIncidentFlagsRequestsBeforeAndAfterTheyAreSeen(t *testing.T) {
	clock := newClock()
	s := NewState("demo-web", clock.now)
	at := clock.t.Add(-3 * time.Second)

	s.Observe(observation("ev-early", at, contract.DispositionForwarded, 200, attacker))
	blocked := observation("ev-blocked", at, contract.DispositionDenied, 403, attacker)
	s.Observe(blocked)
	rev := revision("in-1", 1, at,
		signal("http.sensitive_file_probe", "reconnaissance", "low", at, "ev-early", "ev-late"),
		signal("http.sql_injection", "attempt", "high", at, "ev-late", "ev-blocked"))
	if fresh := s.Incident(rev); len(fresh) != 3 {
		t.Fatalf("newly flagged: %v", fresh)
	}
	if again := s.Incident(rev); len(again) != 0 {
		t.Fatalf("the same evidence was flagged twice: %v", again)
	}
	s.Observe(observation("ev-late", at, contract.DispositionForwarded, 200, attacker))
	s.RawPath("ev-late", "/api/search?q=' OR 1=1--")
	s.RawPath("ev-unflagged", "/secret")

	snap := s.Snapshot()
	if b := lastBucket(snap, at.Unix()); b.Forwarded != 0 || b.Flagged != 2 || b.Blocked != 1 {
		t.Fatalf("bucket after flagging: %+v", b)
	}
	if snap.KPI.Flagged != 2 || snap.KPI.Blocked != 1 || snap.KPI.Total != 3 {
		t.Fatalf("totals: %+v", snap.KPI)
	}
	rows := map[string]Request{}
	for _, r := range snap.Requests {
		rows[r.EvidenceID] = r
	}
	if r := rows["ev-early"]; r.Outcome != OutcomeFlagged || r.Rule != "http.sensitive_file_probe" || r.Path != "" {
		t.Fatalf("early row: %+v", r)
	}
	// The most severe rule names a request several signals cite.
	if r := rows["ev-late"]; r.Outcome != OutcomeFlagged || r.Rule != "http.sql_injection" || r.Path != "/api/search?q=' OR 1=1--" {
		t.Fatalf("late row: %+v", r)
	}
	if r := rows["ev-blocked"]; r.Outcome != OutcomeBlocked || r.Rule != "http.sql_injection" {
		t.Fatalf("a blocked request must stay blocked: %+v", r)
	}
	if len(snap.Detections) != 2 || snap.Detections[0].Rule != "http.sql_injection" || snap.Detections[0].Source != attacker {
		t.Fatalf("detections: %+v", snap.Detections)
	}
	if snap.Incident == nil || snap.Incident.State != "open" || snap.Incident.Title != "SQL injection attempts from one source" ||
		snap.Incident.Severity != "high" || snap.Incident.Source != attacker || snap.KPI.OpenIncidents != 1 {
		t.Fatalf("incident: %+v", snap.Incident)
	}
}

func TestIncidentIsContainedOnlyByAnAppliedEnforcingControl(t *testing.T) {
	clock := newClock()
	s := NewState("demo-web", clock.now)
	opened := clock.t.Add(-10 * time.Second)
	s.Incident(revision("in-1", 1, opened, signal("http.sql_injection", "attempt", "high", opened, "ev-1")))

	state := func() string { return s.Snapshot().Incident.State }
	s.Action(denyAction("ac-sim", contract.StateApplied, "simulate", opened.Add(time.Second), attacker+"/32"))
	s.Action(denyAction("ac-other", contract.StateVerified, "enforce", opened.Add(time.Second), "198.51.100.0/24"))
	s.Action(denyAction("ac-pending", contract.StateAuthorized, "enforce", opened.Add(time.Second), attacker+"/32"))
	if state() != "open" {
		t.Fatal("a simulation, another source's control or an unapplied control contained the incident")
	}
	s.Action(denyAction("ac-pending", contract.StateApplied, "enforce", opened.Add(4*time.Second), "203.0.113.0/24"))
	inc := s.Snapshot().Incident
	if inc.State != "contained" || inc.ContainedAfterMS != 6000 || inc.ContainedBy != "defender-01" {
		t.Fatalf("contained: %+v", inc)
	}
	citing := denyAction("ac-cites", contract.StateVerified, "enforce", opened.Add(time.Second), "198.51.100.9/32")
	citing.Request.Citations.IncidentID = "in-1"
	s.Action(citing)
	if inc := s.Snapshot().Incident; inc.State != "contained" || inc.ContainedAfterMS != 3000 {
		t.Fatalf("the earliest containing control sets the time: %+v", inc)
	}
	s.Action(denyAction("ac-pending", contract.StateExpired, "enforce", opened.Add(4*time.Second), "203.0.113.0/24"))
	citing.State = contract.StateReverted
	s.Action(citing)
	if state() != "open" {
		t.Fatal("an ended control still contained the incident")
	}
}

func TestOlderIncidentRevisionDoesNotReplaceNewer(t *testing.T) {
	clock := newClock()
	s := NewState("demo-web", clock.now)
	at := clock.t.Add(-time.Second)
	s.Incident(revision("in-1", 2, at, signal("http.sql_injection", "attempt", "high", at, "ev-1")))
	s.Incident(revision("in-1", 1, at, signal("http.scanner_burst", "reconnaissance", "low", at, "ev-2")))
	if inc := s.Snapshot().Incident; inc.Revision != 2 || inc.Severity != "high" {
		t.Fatalf("incident: %+v", inc)
	}
}

func TestRateWindowAndPruning(t *testing.T) {
	clock := newClock()
	s := NewState("demo-web", clock.now)
	// Ten requests in each of the last five complete seconds, two in the
	// current one: the rate uses complete seconds only.
	for sec := 1; sec <= 5; sec++ {
		for i := 0; i < 10; i++ {
			s.Observe(observation(fmt.Sprintf("ev-%d-%d", sec, i), clock.t.Add(-time.Duration(sec)*time.Second), contract.DispositionForwarded, 200, "198.51.100.23"))
		}
	}
	s.Observe(observation("ev-now-1", clock.t, contract.DispositionForwarded, 200, "198.51.100.23"))
	s.Count("ev-now-2", clock.t, clock.t.Add(40*time.Millisecond))
	if s.Count("ev-now-2", clock.t, clock.t) {
		t.Fatal("a counted request was counted again")
	}
	snap := s.Snapshot()
	if snap.KPI.RequestsPerSecond != 10 || snap.KPI.Total != 52 || !snap.Link.Sampled {
		t.Fatalf("rate %v total %d sampled %v", snap.KPI.RequestsPerSecond, snap.KPI.Total, snap.Link.Sampled)
	}
	if len(snap.Requests) != maxRequests || snap.Requests[0].EvidenceID != "ev-now-1" {
		t.Fatalf("%d rows, newest %s", len(snap.Requests), snap.Requests[0].EvidenceID)
	}
	for i := 1; i < len(snap.Requests); i++ {
		if snap.Requests[i].Time.After(snap.Requests[i-1].Time) {
			t.Fatal("rows are not newest first")
		}
	}

	clock.t = clock.t.Add((trackedSeconds + 10) * time.Second)
	snap = s.Snapshot()
	if !s.Observe(observation("ev-1-0", clock.t, contract.DispositionForwarded, 200, "198.51.100.23")) {
		t.Fatal("tracking of an aged-out request was not pruned")
	}
	if snap.KPI.RequestsPerSecond != 0 || snap.KPI.StoredP95MS != 0 || snap.KPI.Total != 52 {
		t.Fatalf("after the window: %+v", snap.KPI)
	}
	for _, b := range snap.Buckets {
		if b.Forwarded+b.Flagged+b.Blocked != 0 {
			t.Fatalf("stale bucket: %+v", b)
		}
	}
}

func TestTimelineIsNewestFirstBoundedAndIdempotent(t *testing.T) {
	clock := newClock()
	s := NewState("demo-web", clock.now)
	for i := 0; i < maxTimeline+5; i++ {
		step := Step{At: clock.t.Add(time.Duration(i) * time.Second), Actor: ActorPlatform, Label: "Platform", Text: fmt.Sprintf("step %d", i)}
		s.AddStep(fmt.Sprintf("je-%d", i), step)
		s.AddStep(fmt.Sprintf("je-%d", i), step)
	}
	s.AddStep("je-old", Step{At: clock.t.Add(-time.Hour), Actor: ActorAgent, Label: "agent", Text: "older than everything kept"})
	steps := s.Snapshot().Timeline
	if len(steps) != maxTimeline || steps[0].Text != fmt.Sprintf("step %d", maxTimeline+4) {
		t.Fatalf("%d steps, first %q", len(steps), steps[0].Text)
	}
	for i := 1; i < len(steps); i++ {
		if steps[i].At.After(steps[i-1].At) {
			t.Fatal("timeline is not newest first")
		}
	}
}

func TestDescribeAndSourceNames(t *testing.T) {
	a := denyAction("ac-1", contract.StateApplied, "enforce", time.Now(), "203.0.113.0/24")
	a.Request.Deny.Methods = []string{"POST"}
	a.Request.Deny.Route = &contract.RouteSelector{RouteID: "search"}
	a.Request.Deny.Query = []contract.FieldCondition{{}}
	title, scope := describe(a, "demo-web")
	if title != "Deny POST requests from 203.0.113.0/24" || scope != "Route search on demo-web, with further conditions" {
		t.Fatalf("%q / %q", title, scope)
	}
	if title, scope := describe(contract.Action{Type: "gateway.request_deny"}, "demo-web"); title != "Deny requests" || scope != "On demo-web" {
		t.Fatalf("%q / %q", title, scope)
	}
	for key, want := range map[string]string{"peer:203.0.113.47": attacker, "client:198.51.100.2": "198.51.100.2", "unresolved:c1/3": "unresolved", "odd": "odd"} {
		if got := sourceOfKey(key); got != want {
			t.Fatalf("sourceOfKey(%q) = %q, want %q", key, got, want)
		}
	}
	if got := sourceAddress(&contract.SourceSummary{Key: "client:198.51.100.2", PeerIP: "10.0.0.1", ClientIP: "198.51.100.2"}); got != "198.51.100.2" {
		t.Fatalf("resolved client address: %q", got)
	}
}

func TestStatsRankSourcesRoutesAndStatusOverTheLastHour(t *testing.T) {
	clock := newClock()
	s := NewState("demo-web", clock.now)
	at := clock.t.Add(-90 * time.Second)
	visitor := "198.51.100.23"
	for i := 0; i < 5; i++ {
		s.Observe(observation(fmt.Sprintf("ev-v%d", i), at, contract.DispositionForwarded, 200, visitor))
	}
	missing := observation("ev-404", at, contract.DispositionForwarded, 404, attacker)
	missing.HTTP.RouteIDs = nil
	s.Observe(missing)
	s.Observe(observation("ev-sqli", at, contract.DispositionForwarded, 200, attacker))
	s.Observe(observation("ev-denied", clock.t, contract.DispositionDenied, 403, attacker))
	s.Count("ev-uncounted", clock.t, clock.t)
	// Flagged after it was counted: the minute and the source follow.
	s.Incident(revision("in-1", 1, at, signal("http.sql_injection", "attempt", "high", at, "ev-sqli")))

	st := s.Snapshot().Stats
	if len(st.Minutes) != statMinutes || st.Total != 9 || st.Forwarded != 7 || st.Flagged != 1 || st.Blocked != 1 || st.Distinct != 2 {
		t.Fatalf("totals: %+v", st)
	}
	if st.Minutes[statMinutes-1].Second != clock.t.Unix()/60*60 || st.Minutes[statMinutes-1].Blocked != 1 {
		t.Fatalf("current minute: %+v", st.Minutes[statMinutes-1])
	}
	if len(st.Sources) != 2 || st.Sources[0] != (TopEntry{Name: visitor, Requests: 5}) || st.Sources[1] != (TopEntry{Name: attacker, Requests: 3, Flagged: 1, Blocked: 1}) {
		t.Fatalf("sources: %+v", st.Sources)
	}
	if len(st.Routes) != 2 || st.Routes[0] != (TopEntry{Name: "search", Requests: 7}) || st.Routes[1].Name != "No named route" {
		t.Fatalf("routes: %+v", st.Routes)
	}
	status := map[string]int{}
	for _, e := range st.Status {
		status[e.Name] = e.Requests
	}
	if status["2xx"] != 6 || status["4xx"] != 2 || len(status) != 2 {
		t.Fatalf("status: %v", status)
	}

	clock.t = clock.t.Add((statMinutes + 2) * time.Minute)
	if st := s.Snapshot().Stats; st.Total != 0 || len(st.Sources) != 0 || len(st.Minutes) != statMinutes {
		t.Fatalf("after an hour: %+v", st)
	}
}
