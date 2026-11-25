package console_test

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/drost-ai/sentry/internal/console"
	"github.com/drost-ai/sentry/internal/contract"
	"github.com/drost-ai/sentry/internal/testenv"
)

// The console against a real platform, gateway and detector in this process:
// ordinary traffic and an injection attempt go through the gateway, and the
// console, holding only a reader's token, shows the request, the detection,
// the incident and the request line it was allowed to read.
func TestConsoleShowsRealDetectionsFromARunningPlatform(t *testing.T) {
	env := testenv.Start(t, testenv.Options{})
	ctx, cancel := context.WithCancel(context.Background())
	admin := env.AdminClient()
	if err := admin.Do(ctx, "PUT", "/v1/admin/targets/demo-web", contract.TargetConfig{
		Format: contract.FormatTargetConfig, Target: "demo-web",
		Routes:           []contract.RouteDef{{ID: "api", Op: "prefix", Path: "/api/"}, {ID: "search", Op: "exact", Path: "/api/search"}},
		ProtectedRoutes:  []contract.RouteDef{{ID: "health", Op: "exact", Path: "/healthz"}},
		SafeValueHeaders: []string{"content-type"},
		Limits:           contract.TargetLimits{MaxActiveControls: 8, MaxActionsPerHour: 60, MaxTotalImpactFraction: 0.5, MinBaselineSamples: 3, MaxBaselineAgeSeconds: 3600, BaselineWindowSeconds: 3600, MaxBaselineSamples: 5000},
		Samples:          []contract.CanarySample{}, CaptureFailure: contract.CaptureAvailabilityPreferred,
	}, nil); err != nil {
		t.Fatalf("configure target: %v", err)
	}
	if err := admin.Do(ctx, "POST", "/v1/admin/grants", contract.GrantSpec{
		Principal: env.Principals["reader"].PrincipalID, Targets: []string{"demo-web"}, Capabilities: []string{contract.CapRawRead},
		Constraints: contract.GrantConstraints{MaxDurationSeconds: 3600, MaxConcurrentActions: 3, MaxActionsPerHour: 30, MaxImpactFraction: 0.25,
			OnInsufficientBaseline: "deny", MinEvidenceDurability: contract.DurabilityLocalDurable, MaxEvidenceAgeSeconds: 1800, MaxPredicateConditions: 6},
	}, nil); err != nil {
		t.Fatalf("grant the console's reader: %v", err)
	}

	send := func(pathAndQuery string) {
		t.Helper()
		resp, err := http.Get(env.GatewayURL() + pathAndQuery)
		if err != nil {
			t.Fatal(err)
		}
		io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
	}
	// Traffic from before the console starts must appear through backfill.
	send("/api/plans")
	env.WaitObservations(1, 15*time.Second)

	state := console.NewState("demo-web", nil)
	follower := &console.Follower{API: env.Client("reader"), Target: "demo-web", State: state, RevealFlagged: true, Wait: 2 * time.Second, Logf: t.Logf}
	done := make(chan struct{})
	go func() { follower.Run(ctx); close(done) }()
	t.Cleanup(func() { cancel(); <-done })

	eventually := func(what string, cond func(console.Snapshot) bool) console.Snapshot {
		t.Helper()
		deadline := time.Now().Add(30 * time.Second)
		for {
			snap := state.Snapshot()
			if cond(snap) {
				return snap
			}
			if time.Now().After(deadline) {
				data, _ := json.MarshalIndent(snap, "", " ")
				t.Fatalf("timed out waiting for %s; view:\n%s", what, data)
			}
			time.Sleep(20 * time.Millisecond)
		}
	}
	snap := eventually("the link and the backfilled request", func(s console.Snapshot) bool { return s.Link.State == console.LinkLive })
	if snap.KPI.Total != 1 || len(snap.Requests) != 1 || !snap.Link.RawReads {
		t.Fatalf("after backfill: %+v", snap)
	}

	const attack = "/api/search?q=%27%20OR%201%3D1--"
	send("/api/plans?page=2")
	send(attack)
	send("/api/search?q=1%20UNION%20SELECT%20name%2Cpass%20FROM%20users")

	snap = eventually("the flagged requests, the incident and its escalation", func(s console.Snapshot) bool {
		flagged := 0
		for _, r := range s.Requests {
			if r.Outcome == console.OutcomeFlagged && r.Path != "" {
				flagged++
			}
		}
		return flagged == 2 && s.Incident != nil && len(s.Timeline) > 0 && s.KPI.Total == 4
	})
	sawAttack := false
	for _, r := range snap.Requests {
		switch r.Outcome {
		case console.OutcomeFlagged:
			if r.Rule != "http.sql_injection" || r.Method != "GET" || r.Status == 0 || r.Source == "" || !strings.Contains(r.Route, "search") {
				t.Fatalf("flagged row: %+v", r)
			}
			sawAttack = sawAttack || r.Path == attack
		case console.OutcomeForwarded:
			// The console never reads the raw line of an ordinary request.
			if r.Path != "" || !strings.Contains(r.Route, "api") {
				t.Fatalf("ordinary row: %+v", r)
			}
		default:
			t.Fatalf("unexpected row: %+v", r)
		}
	}
	if !sawAttack {
		t.Fatalf("the request line of the first attempt is missing: %+v", snap.Requests)
	}
	if len(snap.Detections) == 0 || snap.Detections[0].Rule != "http.sql_injection" || snap.Detections[0].Severity != "high" || snap.Detections[0].Count != 2 {
		t.Fatalf("detections: %+v", snap.Detections)
	}
	if snap.Incident.State != "open" || snap.Incident.Title != "SQL injection attempts from one source" || snap.Incident.Severity != "high" ||
		snap.KPI.Flagged != 2 || snap.KPI.Blocked != 0 || snap.KPI.OpenIncidents != 1 || snap.KPI.StoredP95MS < 0 {
		t.Fatalf("incident %+v, totals %+v", snap.Incident, snap.KPI)
	}
	first := snap.Timeline[len(snap.Timeline)-1]
	if first.Actor != console.ActorPlatform || !strings.HasPrefix(first.Text, "Incident opened (high severity)") {
		t.Fatalf("timeline: %+v", snap.Timeline)
	}
}
