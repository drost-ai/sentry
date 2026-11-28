package console

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sort"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/drost-ai/sentry/internal/apiclient"
	"github.com/drost-ai/sentry/internal/contract"
)

const (
	fakeInstallation = "inst-console-test"
	fakeToken        = "sst_reader_test"
	fakeAdminToken   = "sst_admin_test"
	fakeDefender     = "sst_defender_test"
	fakeScanLimit    = 3
)

// fakeAPI is the part of the platform API the console reads, with the
// journal semantics that matter to it: a floor below which cursors expire,
// a bounded scan per read, type filters and long-poll.
type fakeAPI struct {
	mu           sync.Mutex
	floor        uint64
	events       []contract.Event
	wake         chan struct{}
	observations map[string]contract.Observation
	incidents    map[string]contract.IncidentRevision
	actions      map[string]contract.Action
	assessments  map[string]contract.Assessment
	rawPaths     map[string]string
	rawReads     []string
	detailReads  []string
	capsFailures int
	rawGrant     bool

	// investigationRecords: the platform keeps agents' investigation
	// records. Without it the routes do not exist and an event read that
	// names the event is refused, as on a platform older than the feature.
	investigationRecords bool
	investigations       map[string]contract.Investigation
	traceReads           []string // reasons of the audited reads
	strayRequests        []string // requests an older platform would not know

	ledgers       map[string][]contract.ActionEvent
	principals    []contract.Principal
	grants        []contract.Grant
	revokes       []string
	coverage      contract.SensorCoverage
	sensorError   contract.ErrorCode
	sensorRecords []contract.SensorObservation
}

func newFakeAPI() *fakeAPI {
	return &fakeAPI{wake: make(chan struct{}), observations: map[string]contract.Observation{}, incidents: map[string]contract.IncidentRevision{},
		actions: map[string]contract.Action{}, assessments: map[string]contract.Assessment{}, rawPaths: map[string]string{}, rawGrant: true,
		investigations: map[string]contract.Investigation{},
		ledgers:        map[string][]contract.ActionEvent{}}
}

func (f *fakeAPI) emit(eventType, kind, id string, data any) {
	raw, _ := json.Marshal(data)
	f.mu.Lock()
	defer f.mu.Unlock()
	seq := uint64(len(f.events) + 1)
	f.events = append(f.events, contract.Event{Format: contract.FormatEvent, EventID: contract.EventID(seq), Sequence: seq, Type: eventType, Target: "demo-web",
		RecordedAt: time.Now().UTC(), Subject: contract.Subject{Kind: kind, ID: id}, Data: raw})
	close(f.wake)
	f.wake = make(chan struct{})
}

func (f *fakeAPI) observe(obs contract.Observation) {
	f.mu.Lock()
	f.observations[obs.EvidenceID] = obs
	f.mu.Unlock()
	f.emit(contract.EventObservationRecorded, "observation", obs.EvidenceID, contract.ObservationEventData{EvidenceID: obs.EvidenceID, Kind: obs.Kind,
		ObservedAt: obs.ObservedAt, LocalDurableAt: obs.ObservedAt.Add(90 * time.Millisecond), Stage: "final"})
}

func (f *fakeAPI) setAction(a contract.Action, from string) {
	f.mu.Lock()
	f.actions[a.ActionID] = a
	f.mu.Unlock()
	f.emit(contract.EventActionTransitioned, "action", a.ActionID, contract.ActionEventData{ActionID: a.ActionID, From: from, To: a.State})
}

func fail(w http.ResponseWriter, status int, code contract.ErrorCode, details map[string]string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(contract.ErrorBody{Error: contract.ErrorDetail{Code: code, Message: string(code), Details: details}})
}

func reply(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(v)
}

func (f *fakeAPI) scan(after uint64, limit int, types map[string]bool) ([]contract.Event, uint64) {
	kept := []contract.Event{}
	last := after
	for seq, scanned := after+1, 0; seq <= uint64(len(f.events)) && scanned < fakeScanLimit; seq, scanned = seq+1, scanned+1 {
		last = seq
		if e := f.events[seq-1]; types[e.Type] {
			kept = append(kept, e)
			if len(kept) == limit {
				break
			}
		}
	}
	return kept, last
}

func (f *fakeAPI) handler(t *testing.T) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /v1/capabilities", func(w http.ResponseWriter, _ *http.Request) {
		f.mu.Lock()
		defer f.mu.Unlock()
		if f.capsFailures > 0 {
			f.capsFailures--
			fail(w, http.StatusServiceUnavailable, contract.ErrUnavailable, nil)
			return
		}
		grant := contract.Grant{GrantID: "gr-1", Revision: 1, Status: "active", GrantSpec: contract.GrantSpec{Targets: []string{"demo-web"}}}
		if f.rawGrant {
			grant.Capabilities = []string{contract.CapRawRead}
		}
		caps := contract.Capabilities{Installation: fakeInstallation, Caller: &contract.Whoami{Grants: []contract.Grant{grant}}}
		if f.investigationRecords {
			caps.Capabilities = []contract.CapabilityEntry{{ID: "agents.investigation_records", Area: "agents", Status: contract.StatusImplemented}}
		}
		reply(w, caps)
	})
	mux.HandleFunc("GET /v1/events", func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		if q.Get("target") != "demo-web" {
			fail(w, http.StatusForbidden, contract.ErrTargetOutOfScope, nil)
			return
		}
		cursor, err := contract.DecodeCursor(fakeInstallation, nil, q.Get("cursor"))
		if err != nil {
			fail(w, http.StatusBadRequest, contract.ErrCursorInvalid, nil)
			return
		}
		limit, _ := strconv.Atoi(q.Get("limit"))
		wait, _ := strconv.Atoi(q.Get("wait"))
		types := map[string]bool{}
		for _, name := range strings.Split(q.Get("types"), ",") {
			types[name] = true
		}
		f.mu.Lock()
		if types[contract.EventInvestigationRecorded] && !f.investigationRecords {
			f.strayRequests = append(f.strayRequests, "events naming "+contract.EventInvestigationRecorded)
			f.mu.Unlock()
			fail(w, http.StatusBadRequest, contract.ErrInvalidRequest, nil)
			return
		}
		if cursor.Sequence < f.floor {
			floor := f.floor
			f.mu.Unlock()
			fail(w, http.StatusGone, contract.ErrCursorExpired, map[string]string{"floor_sequence": strconv.FormatUint(floor, 10)})
			return
		}
		kept, last := f.scan(cursor.Sequence, limit, types)
		head, wake := uint64(len(f.events)), f.wake
		f.mu.Unlock()
		waited := false
		if len(kept) == 0 && last == head && wait > 0 {
			select {
			case <-wake:
			case <-time.After(200 * time.Millisecond):
			case <-r.Context().Done():
			}
			waited = true
			f.mu.Lock()
			kept, last = f.scan(last, limit, types)
			head = uint64(len(f.events))
			f.mu.Unlock()
		}
		reply(w, contract.EventPage{Events: kept, NextCursor: contract.Cursor{Installation: fakeInstallation, Sequence: last}.Encode(), HeadSequence: head, FloorSeq: f.floor, Waited: waited})
	})
	mux.HandleFunc("GET /v1/incidents", func(w http.ResponseWriter, _ *http.Request) {
		f.mu.Lock()
		defer f.mu.Unlock()
		list := contract.IncidentList{Incidents: []contract.IncidentSummary{}}
		for id, rev := range f.incidents {
			list.Incidents = append(list.Incidents, contract.IncidentSummary{IncidentID: id, Target: "demo-web", CurrentRevision: rev.Revision})
		}
		reply(w, list)
	})
	// known reports whether the platform has investigation records, and
	// notes the request when it does not.
	known := func(w http.ResponseWriter, r *http.Request) bool {
		if !f.investigationRecords {
			f.strayRequests = append(f.strayRequests, r.Method+" "+r.URL.Path)
			fail(w, http.StatusNotFound, contract.ErrNotFound, nil)
		}
		return f.investigationRecords
	}
	mux.HandleFunc("GET /v1/incidents/{id}/investigations", func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		defer f.mu.Unlock()
		if !known(w, r) {
			return
		}
		list := contract.InvestigationList{Investigations: []contract.Investigation{}}
		for _, v := range f.investigations {
			if v.IncidentID == r.PathValue("id") {
				v.Steps = nil
				list.Investigations = append(list.Investigations, v)
			}
		}
		sort.Slice(list.Investigations, func(i, j int) bool {
			return list.Investigations[i].RecordedAt.Before(list.Investigations[j].RecordedAt)
		})
		reply(w, list)
	})
	mux.HandleFunc("GET /v1/investigations/{id}", func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		defer f.mu.Unlock()
		if !known(w, r) {
			return
		}
		v, ok := f.investigations[r.PathValue("id")]
		if !ok {
			fail(w, http.StatusNotFound, contract.ErrNotFound, nil)
			return
		}
		v.Steps = nil
		reply(w, v)
	})
	mux.HandleFunc("POST /v1/investigations/{id}/access", func(w http.ResponseWriter, r *http.Request) {
		var req contract.InvestigationAccessRequest
		json.NewDecoder(r.Body).Decode(&req)
		f.mu.Lock()
		defer f.mu.Unlock()
		if !known(w, r) {
			return
		}
		v, ok := f.investigations[r.PathValue("id")]
		if !ok {
			fail(w, http.StatusNotFound, contract.ErrNotFound, nil)
			return
		}
		if !f.rawGrant {
			fail(w, http.StatusForbidden, contract.ErrRawReadNotGranted, nil)
			return
		}
		f.traceReads = append(f.traceReads, req.Reason)
		v.AccessAudit = "audit_" + strconv.Itoa(len(f.traceReads))
		reply(w, v)
	})
	mux.HandleFunc("GET /v1/incidents/{id}", func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		defer f.mu.Unlock()
		rev, ok := f.incidents[r.PathValue("id")]
		if !ok {
			fail(w, http.StatusNotFound, contract.ErrNotFound, nil)
			return
		}
		reply(w, rev)
	})
	mux.HandleFunc("GET /v1/actions", func(w http.ResponseWriter, _ *http.Request) {
		f.mu.Lock()
		defer f.mu.Unlock()
		list := contract.ActionList{Actions: []contract.Action{}}
		for _, a := range f.actions {
			list.Actions = append(list.Actions, a)
		}
		reply(w, list)
	})
	mux.HandleFunc("GET /v1/actions/{id}", func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		defer f.mu.Unlock()
		a, ok := f.actions[r.PathValue("id")]
		if !ok {
			fail(w, http.StatusNotFound, contract.ErrNotFound, nil)
			return
		}
		reply(w, a)
	})
	mux.HandleFunc("GET /v1/assessments/{id}", func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		defer f.mu.Unlock()
		a, ok := f.assessments[r.PathValue("id")]
		if !ok {
			fail(w, http.StatusNotFound, contract.ErrNotFound, nil)
			return
		}
		reply(w, a)
	})
	mux.HandleFunc("POST /v1/observations/query", func(w http.ResponseWriter, r *http.Request) {
		var query contract.ObservationQuery
		if err := json.NewDecoder(r.Body).Decode(&query); err != nil || query.Target != "demo-web" || query.Since == nil {
			fail(w, http.StatusBadRequest, contract.ErrInvalidRequest, nil)
			return
		}
		f.mu.Lock()
		defer f.mu.Unlock()
		page := contract.ObservationPage{Observations: []contract.Observation{}}
		for _, obs := range f.observations {
			if !obs.ObservedAt.Before(*query.Since) {
				page.Observations = append(page.Observations, obs)
			}
		}
		sort.Slice(page.Observations, func(i, j int) bool { return page.Observations[i].ObservedAt.Before(page.Observations[j].ObservedAt) })
		reply(w, page)
	})
	mux.HandleFunc("GET /v1/observations/{id}", func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		defer f.mu.Unlock()
		f.detailReads = append(f.detailReads, r.PathValue("id"))
		obs, ok := f.observations[r.PathValue("id")]
		if !ok {
			fail(w, http.StatusNotFound, contract.ErrNotFound, nil)
			return
		}
		reply(w, obs)
	})
	mux.HandleFunc("POST /v1/evidence/{id}/access", func(w http.ResponseWriter, r *http.Request) {
		var req contract.RawAccessRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.Reason == "" {
			fail(w, http.StatusBadRequest, contract.ErrInvalidRequest, nil)
			return
		}
		f.mu.Lock()
		defer f.mu.Unlock()
		id := r.PathValue("id")
		f.rawReads = append(f.rawReads, id)
		reply(w, contract.RawEvidence{EvidenceID: id, AccessAudit: "audit-" + id, Record: contract.ProducerRecord{Kind: contract.KindHTTPTransaction,
			HTTP: &contract.HTTPTransaction{Request: contract.HTTPRequest{Method: "GET", RequestURI: f.rawPaths[id], Host: "demo.example",
				Headers: map[string][]string{"user-agent": {"scanner/1.0"}}}}}})
	})
	mux.HandleFunc("GET /v1/whoami", func(w http.ResponseWriter, _ *http.Request) {
		f.mu.Lock()
		defer f.mu.Unlock()
		grant := contract.Grant{GrantID: "gr-console", Revision: 1, Status: "active", GrantSpec: contract.GrantSpec{Principal: "pr-console", Targets: []string{"demo-web"}}}
		if f.rawGrant {
			grant.Capabilities = []string{contract.CapRawRead}
		}
		reply(w, contract.Whoami{Principal: contract.Principal{PrincipalID: "pr-console", Name: "console", Role: "reader", Status: "active"}, Grants: []contract.Grant{grant}})
	})
	mux.HandleFunc("GET /v1/incidents/{id}/lifecycle", func(w http.ResponseWriter, r *http.Request) {
		reply(w, contract.IncidentLifecycle{IncidentID: r.PathValue("id"), State: "open", Protection: "active"})
	})
	mux.HandleFunc("GET /v1/actions/{id}/events", func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		defer f.mu.Unlock()
		reply(w, contract.ActionEventList{Events: f.ledgers[r.PathValue("id")]})
	})
	mux.HandleFunc("POST /v1/actions/{id}/revoke", func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		defer f.mu.Unlock()
		a, ok := f.actions[r.PathValue("id")]
		if !ok {
			fail(w, http.StatusNotFound, contract.ErrNotFound, nil)
			return
		}
		f.revokes = append(f.revokes, strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")+" "+a.ActionID)
		a.State = contract.StateRevoking
		f.actions[a.ActionID] = a
		reply(w, a)
	})
	mux.HandleFunc("GET /v1/evidence/{id}/custody", func(w http.ResponseWriter, r *http.Request) {
		at := time.Now().UTC()
		reply(w, contract.CustodyStatus{EvidenceID: r.PathValue("id"), Capture: contract.Completeness{Status: "complete"},
			Durability:   contract.Durability{State: "local_durable", Archive: "remote_committed", LocalDurable: &at},
			Archive:      contract.CustodyArchive{State: "remote_committed", CommittedAt: &at},
			Availability: contract.CustodyAvailability{State: "available", Sources: []string{"local", "archive"}},
			History:      []contract.CustodyRevision{{Revision: 1, State: "pending", Transition: "queued", At: at}, {Revision: 2, State: "remote_committed", Transition: "committed", At: at}}})
	})
	mux.HandleFunc("GET /v1/health", func(w http.ResponseWriter, _ *http.Request) {
		reply(w, contract.Health{Status: "ok", ServerTime: time.Now().UTC(), Components: []contract.ComponentHealth{{Component: "journal", Status: "ok"}, {Component: "archive", Status: "degraded", Detail: "publication is behind"}}})
	})
	mux.HandleFunc("GET /v1/custody", func(w http.ResponseWriter, r *http.Request) {
		page := contract.CustodyPage{Records: []contract.CustodyStatus{}}
		if r.URL.Query().Get("state") == "overdue" {
			page.Records = append(page.Records, contract.CustodyStatus{EvidenceID: "ev-overdue"})
		}
		reply(w, page)
	})
	mux.HandleFunc("GET /v1/admin/principals", func(w http.ResponseWriter, _ *http.Request) {
		f.mu.Lock()
		defer f.mu.Unlock()
		reply(w, contract.PrincipalList{Principals: f.principals})
	})
	mux.HandleFunc("GET /v1/admin/grants", func(w http.ResponseWriter, _ *http.Request) {
		f.mu.Lock()
		defer f.mu.Unlock()
		reply(w, contract.GrantList{Grants: f.grants})
	})
	mux.HandleFunc("GET /v1/sensor/coverage", func(w http.ResponseWriter, _ *http.Request) {
		f.mu.Lock()
		defer f.mu.Unlock()
		if f.sensorError != "" {
			fail(w, http.StatusNotImplemented, f.sensorError, nil)
			return
		}
		reply(w, f.coverage)
	})
	mux.HandleFunc("POST /v1/sensor/observations/query", func(w http.ResponseWriter, r *http.Request) {
		var query contract.SensorQuery
		if err := json.NewDecoder(r.Body).Decode(&query); err != nil || query.Since == nil {
			fail(w, http.StatusBadRequest, contract.ErrInvalidRequest, nil)
			return
		}
		f.mu.Lock()
		defer f.mu.Unlock()
		page := contract.SensorObservationPage{Observations: []contract.SensorObservation{}}
		for _, obs := range f.sensorRecords {
			if !obs.Times.ObservedAt.Before(*query.Since) {
				page.Observations = append(page.Observations, obs)
			}
		}
		reply(w, page)
	})
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		token := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
		want := fakeToken
		switch {
		case strings.HasPrefix(r.URL.Path, "/v1/admin/"):
			want = fakeAdminToken
		case strings.HasSuffix(r.URL.Path, "/revoke"):
			want = fakeDefender
		}
		if token != want {
			t.Errorf("%s %s was called with the wrong credential", r.Method, r.URL.Path)
			fail(w, http.StatusUnauthorized, contract.ErrUnauthenticated, nil)
			return
		}
		mux.ServeHTTP(w, r)
	})
}

func startFollower(t *testing.T, api *fakeAPI, reveal bool) *State {
	t.Helper()
	mode := RevealNone
	if reveal {
		mode = RevealFlagged
	}
	state, _ := startConsole(t, api, mode)
	return state
}

// startConsole runs a follower in the given reveal mode and returns its
// state and the base URL of the fake API.
func startConsole(t *testing.T, api *fakeAPI, mode string) (*State, string) {
	t.Helper()
	srv := httptest.NewServer(api.handler(t))
	state := NewState("demo-web", nil)
	follower := &Follower{API: apiclient.New(srv.URL, fakeToken, nil), Target: "demo-web", State: state, Reveal: mode, Wait: time.Second, Logf: t.Logf}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { follower.Run(ctx); close(done) }()
	t.Cleanup(func() { cancel(); <-done; srv.Close() })
	return state, srv.URL
}

func eventually(t *testing.T, what string, state *State, cond func(Snapshot) bool) Snapshot {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for {
		snap := state.Snapshot()
		if cond(snap) {
			return snap
		}
		if time.Now().After(deadline) {
			data, _ := json.MarshalIndent(snap, "", " ")
			t.Fatalf("timed out waiting for %s; view:\n%s", what, data)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func row(snap Snapshot, id string) *Request {
	for i := range snap.Requests {
		if snap.Requests[i].EvidenceID == id {
			return &snap.Requests[i]
		}
	}
	return nil
}

func hasStep(snap Snapshot, actor, text string) bool {
	for _, s := range snap.Timeline {
		if s.Actor == actor && s.Text == text {
			return true
		}
	}
	return false
}

func TestFollowerShowsAnAttackBeingContained(t *testing.T) {
	api := newFakeAPI()
	// History the console must not replay: it starts at the journal head
	// and backfills only the last minute. The first events are pruned, so
	// an empty cursor is expired.
	old := time.Now().Add(-10 * time.Minute)
	for _, id := range []string{"ev-old-1", "ev-old-2", "ev-old-3", "ev-old-4", "ev-old-5", "ev-old-6", "ev-old-7"} {
		api.observe(observation(id, old, contract.DispositionForwarded, 200, "198.51.100.23"))
	}
	api.floor = 3
	recent := observation("ev-recent", time.Now().Add(-20*time.Second), contract.DispositionForwarded, 200, "198.51.100.23")
	api.observations[recent.EvidenceID] = recent

	state := startFollower(t, api, true)
	snap := eventually(t, "the link to be live", state, func(s Snapshot) bool { return s.Link.State == LinkLive })
	if snap.KPI.Total != 1 || row(snap, "ev-recent") == nil || !snap.Link.RawReads {
		t.Fatalf("after backfill: %+v", snap.KPI)
	}

	// Ordinary traffic, and a verification probe that is not a client request.
	api.observe(observation("ev-n1", time.Now(), contract.DispositionForwarded, 200, "198.51.100.87"))
	api.emit(contract.EventObservationRecorded, "observation", "ev-probe", contract.ObservationEventData{EvidenceID: "ev-probe", Kind: contract.KindHTTPTransaction, ObservedAt: time.Now(), Probe: true})
	eventually(t, "the ordinary request", state, func(s Snapshot) bool { return s.KPI.Total == 2 && row(s, "ev-n1") != nil })

	// The attack: one injection attempt, then the incident that cites it.
	now := time.Now()
	api.mu.Lock()
	api.rawPaths["ev-sqli"] = "/api/search?q=' OR 1=1--"
	api.incidents["in-1"] = revision("in-1", 1, now, signal("http.sql_injection", "attempt", "high", now, "ev-sqli"))
	api.mu.Unlock()
	api.observe(observation("ev-sqli", now, contract.DispositionForwarded, 200, attacker))
	api.emit(contract.EventIncidentRevised, "incident", "in-1", map[string]any{"incident_id": "in-1", "revision": 1})
	api.emit(contract.EventEscalationRaised, "incident", "in-1", contract.EscalationEventData{IncidentID: "in-1", Revision: 1, Reason: "new_incident", Severity: "high", EscalatedAt: now})
	snap = eventually(t, "the flagged request with its request line", state, func(s Snapshot) bool {
		r := row(s, "ev-sqli")
		return r != nil && r.Outcome == OutcomeFlagged && r.Path != "" && s.Incident != nil && len(s.Timeline) == 1
	})
	if r := row(snap, "ev-sqli"); r.Path != "/api/search?q=' OR 1=1--" || r.Rule != "http.sql_injection" || r.Source != attacker {
		t.Fatalf("flagged row: %+v", r)
	}
	if snap.Incident.State != "open" || len(snap.Detections) != 1 || snap.KPI.Flagged != 1 ||
		!hasStep(snap, ActorPlatform, "Incident opened (high severity) and escalated to agents.") {
		t.Fatalf("incident %+v, timeline %+v", snap.Incident, snap.Timeline)
	}

	// The agent's control: requested, authorized, applied, verified.
	action := denyAction("ac-1", contract.StateRequested, "enforce", time.Now(), attacker+"/32")
	action.Applied = nil
	api.setAction(action, "")
	action.State = contract.StateAuthorized
	api.setAction(action, contract.StateRequested)
	action.State, action.Applied = contract.StateApplied, &contract.AppliedState{AppliedAt: time.Now()}
	api.setAction(action, contract.StateAuthorized)
	action.State = contract.StateVerified
	api.setAction(action, contract.StateApplied)
	api.mu.Lock()
	api.assessments["as-1"] = contract.Assessment{AssessmentID: "as-1", Target: "demo-web", Verdict: "malicious", Confidence: "high", Citations: []string{"ev-sqli"}, AgentName: "defender-01", RecordedAt: time.Now()}
	api.mu.Unlock()
	api.emit(contract.EventAssessmentRecorded, "assessment", "as-1", nil)
	snap = eventually(t, "the verified control", state, func(s Snapshot) bool {
		return len(s.Controls) == 1 && s.Controls[0].State == contract.StateVerified && len(s.Timeline) == 6
	})
	if snap.Incident.State != "contained" || snap.Incident.ContainedBy != "defender-01" || snap.KPI.LiveControls != 1 {
		t.Fatalf("incident %+v", snap.Incident)
	}
	for _, want := range []struct{ actor, text string }{
		{ActorAgent, "Requested: Deny requests from " + attacker + " for 15m0s."},
		{ActorPlatform, "Authorized the request under the agent's standing grant."},
		{ActorGateway, "Control is in force at the gateway."},
		{ActorPlatform, "Verified by an independent probe through the gateway."},
		{ActorAgent, "Recorded an assessment (malicious, high confidence) citing 1 evidence records."},
	} {
		if !hasStep(snap, want.actor, want.text) {
			t.Fatalf("timeline lacks %q: %+v", want.text, snap.Timeline)
		}
	}

	// The attacker's next request is refused by that control.
	blocked := observation("ev-blocked", time.Now(), contract.DispositionDenied, 403, attacker)
	blocked.HTTP.PolicyMatches = []contract.PolicyMatch{{ActionID: "ac-1", Kind: "deny", Mode: "enforce", Effect: "denied"}}
	api.observe(blocked)
	snap = eventually(t, "the blocked request", state, func(s Snapshot) bool { return s.KPI.Blocked == 1 })
	if snap.Controls[0].Blocked != 1 || row(snap, "ev-blocked").Outcome != OutcomeBlocked || snap.KPI.Total != 4 {
		t.Fatalf("after the block: %+v, control %+v", snap.KPI, snap.Controls[0])
	}

	api.mu.Lock()
	defer api.mu.Unlock()
	if len(api.rawReads) != 1 || api.rawReads[0] != "ev-sqli" {
		t.Fatalf("raw evidence reads must be the flagged request only: %v", api.rawReads)
	}
	for _, id := range api.detailReads {
		if strings.HasPrefix(id, "ev-old") || id == "ev-probe" {
			t.Fatalf("the console read %s, which is history or a probe", id)
		}
	}
}

func TestFollowerWithoutRawReadShowsNoRequestLines(t *testing.T) {
	for name, tc := range map[string]struct{ grant, reveal bool }{"no grant": {false, true}, "switched off": {true, false}} {
		t.Run(name, func(t *testing.T) {
			api := newFakeAPI()
			api.rawGrant = tc.grant
			now := time.Now()
			api.rawPaths["ev-sqli"] = "/api/search?q=' OR 1=1--"
			api.incidents["in-1"] = revision("in-1", 1, now, signal("http.sql_injection", "attempt", "high", now, "ev-sqli"))
			api.observations["ev-sqli"] = observation("ev-sqli", now, contract.DispositionForwarded, 200, attacker)
			state := startFollower(t, api, tc.reveal)
			snap := eventually(t, "the backfilled incident", state, func(s Snapshot) bool { return s.Link.State == LinkLive })
			if r := row(snap, "ev-sqli"); r == nil || r.Outcome != OutcomeFlagged || r.Path != "" || r.Route != "search" || snap.Link.RawReads {
				t.Fatalf("row %+v, raw reads %v", r, snap.Link.RawReads)
			}
			api.mu.Lock()
			defer api.mu.Unlock()
			if len(api.rawReads) != 0 {
				t.Fatalf("raw evidence was read: %v", api.rawReads)
			}
		})
	}
}

func TestFollowerReconnectsAfterThePlatformIsUnavailable(t *testing.T) {
	api := newFakeAPI()
	api.capsFailures = 1
	state := startFollower(t, api, true)
	eventually(t, "the failed link to show", state, func(s Snapshot) bool {
		return s.Link.State == LinkRetrying && s.Link.Detail == string(contract.ErrUnavailable)
	})
	eventually(t, "the link to recover", state, func(s Snapshot) bool { return s.Link.State == LinkLive && s.Link.Detail == "" })
	api.observe(observation("ev-n1", time.Now(), contract.DispositionForwarded, 200, "198.51.100.87"))
	eventually(t, "traffic after reconnecting", state, func(s Snapshot) bool { return s.KPI.Total == 1 })
}

func TestFollowerReadsNoRawEvidenceOfAnInactiveIncident(t *testing.T) {
	api := newFakeAPI()
	old := time.Now().Add(-2 * time.Hour)
	api.rawPaths["ev-old-attack"] = "/api/search?q=' OR 1=1--"
	api.incidents["in-old"] = revision("in-old", 3, old, signal("http.sql_injection", "attempt", "high", old, "ev-old-attack"))
	state := startFollower(t, api, true)
	snap := eventually(t, "the link to be live", state, func(s Snapshot) bool { return s.Link.State == LinkLive })
	if snap.Incident != nil || snap.KPI.OpenIncidents != 0 || len(snap.Detections) != 0 {
		t.Fatalf("an incident without activity for two hours is shown: %+v", snap.Incident)
	}
	api.mu.Lock()
	defer api.mu.Unlock()
	if len(api.rawReads) != 0 {
		t.Fatalf("raw evidence of an inactive incident was read: %v", api.rawReads)
	}
}
