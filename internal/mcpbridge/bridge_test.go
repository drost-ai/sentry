package mcpbridge

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/drost-ai/sentry/internal/apiclient"
	"github.com/drost-ai/sentry/internal/contract"
	"github.com/drost-ai/sentry/internal/testenv"
)

type bridgeEnv struct {
	env   *testenv.Env
	grant contract.Grant
	cite  string
}

func newBridgeEnv(t *testing.T) *bridgeEnv {
	t.Helper()
	env := testenv.Start(t, testenv.Options{})
	cfg := contract.TargetConfig{Format: contract.FormatTargetConfig, Target: testenv.Target,
		Routes:          []contract.RouteDef{{ID: "api", Op: "prefix", Path: "/api/"}, {ID: "search", Op: "exact", Path: "/api/search"}},
		ProtectedRoutes: []contract.RouteDef{{ID: "status", Op: "exact", Path: "/api/status"}},
		Limits:          contract.TargetLimits{MaxActiveControls: 8, MaxActionsPerHour: 100, MaxTotalImpactFraction: 0.9, MinBaselineSamples: 3, MaxBaselineAgeSeconds: 3600, BaselineWindowSeconds: 3600, MaxBaselineSamples: 5000},
		Samples:         []contract.CanarySample{}, ProbeBaseURL: env.GatewayURL(), CaptureFailure: contract.CaptureAvailabilityPreferred}
	ctx := context.Background()
	if err := env.AdminClient().Do(ctx, "PUT", "/v1/admin/targets/"+testenv.Target, cfg, nil); err != nil {
		t.Fatal(err)
	}
	constraints := contract.GrantConstraints{MaxDurationSeconds: 900, MaxConcurrentActions: 3, MaxActionsPerHour: 30, MaxImpactFraction: 0.5,
		OnInsufficientBaseline: "deny", MinEvidenceDurability: contract.DurabilityLocalDurable, MaxEvidenceAgeSeconds: 1800, MaxPredicateConditions: 6}
	b := &bridgeEnv{env: env}
	spec := contract.GrantSpec{Principal: env.Principals["defender"].PrincipalID, Targets: []string{testenv.Target},
		Capabilities: []string{"evidence.raw_read", "action.preview", "action.gateway.request_deny"}, Modes: []string{"enforce"}, Constraints: constraints, Note: "mcp test"}
	if err := env.AdminClient().Do(ctx, "POST", "/v1/admin/grants", spec, &b.grant); err != nil {
		t.Fatal(err)
	}
	readerSpec := contract.GrantSpec{Principal: env.Principals["reader"].PrincipalID, Targets: []string{testenv.Target}, Capabilities: []string{}, Constraints: constraints, Note: "reader without raw"}
	if err := env.AdminClient().Do(ctx, "POST", "/v1/admin/grants", readerSpec, nil); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 5; i++ {
		resp, err := http.Get(env.GatewayURL() + fmt.Sprintf("/api/search?q=baseline%d", i))
		if err != nil {
			t.Fatal(err)
		}
		io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
	}
	ids := env.WaitObservations(5, 10*time.Second)
	b.cite = ids[len(ids)-1]
	return b
}

func (b *bridgeEnv) config(t *testing.T, principal string) *Config {
	t.Helper()
	tokenFile := filepath.Join(t.TempDir(), principal+".token")
	os.WriteFile(tokenFile, []byte(b.env.Tokens[principal]+"\n"), 0o600)
	return &Config{Format: ConfigFormat, PlatformURL: b.env.PlatformURL(), TokenFile: tokenFile, Principal: principal, Target: testenv.Target, MaxResults: 7}
}

func connect(t *testing.T, cfg *Config) (*Bridge, *mcp.ClientSession) {
	t.Helper()
	br, err := New(context.Background(), cfg, nil)
	if err != nil {
		t.Fatal(err)
	}
	st, ct := mcp.NewInMemoryTransports()
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	go br.Server().Run(ctx, st)
	cs, err := mcp.NewClient(&mcp.Implementation{Name: "test-client", Version: "1"}, nil).Connect(ctx, ct, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cs.Close() })
	return br, cs
}

func call(t *testing.T, cs *mcp.ClientSession, name string, args any) (map[string]any, bool) {
	t.Helper()
	res, err := cs.CallTool(context.Background(), &mcp.CallToolParams{Name: name, Arguments: args})
	if err != nil {
		t.Fatalf("%s: %v", name, err)
	}
	var out map[string]any
	text := res.Content[0].(*mcp.TextContent).Text
	if err := json.Unmarshal([]byte(text), &out); err != nil {
		t.Fatalf("%s: %s", name, text)
	}
	return out, res.IsError
}

// E04-A26/A27: the bridge advertises only what the principal may do, and
// every call has the same effect, limits and errors as the HTTP API.
func TestBridgeAuthorityAndParity(t *testing.T) {
	if testing.Short() {
		t.Skip("platform and gateway")
	}
	b := newBridgeEnv(t)
	ctx := context.Background()

	// Roles: only reader and defender principals are served.
	for _, name := range []string{"gw-1-producer", "gw-1-executor"} {
		if _, err := New(ctx, b.config(t, name), nil); err == nil || !strings.Contains(err.Error(), "reader or defender") {
			t.Errorf("%s served: %v", name, err)
		}
	}
	admin := b.config(t, "reader")
	os.WriteFile(admin.TokenFile, []byte(b.env.AdminToken+"\n"), 0o600)
	if _, err := New(ctx, admin, nil); err == nil {
		t.Error("an admin credential was served")
	}
	loose := b.config(t, "reader")
	os.Chmod(loose.TokenFile, 0o644)
	if _, err := New(ctx, loose, nil); err == nil {
		t.Error("a group-readable token file was accepted")
	}

	// Tools by role and grant.
	reader, readerSession := connect(t, b.config(t, "reader"))
	for _, tool := range reader.Tools() {
		switch tool {
		case "sentry_read_raw_evidence", "sentry_submit_assessment", "sentry_preview_action", "sentry_create_action", "sentry_verify_action", "sentry_release_action":
			t.Errorf("reader without those grants gets %s", tool)
		}
	}
	defender, cs := connect(t, b.config(t, "defender"))
	have := strings.Join(defender.Tools(), ",")
	for _, want := range []string{"sentry_read_raw_evidence", "sentry_preview_action", "sentry_create_action", "sentry_verify_action", "sentry_release_action", "sentry_read_events"} {
		if !strings.Contains(have, want) {
			t.Errorf("defender lacks %s", want)
		}
	}
	for _, banned := range []string{"admin", "principal", "retention", "hold", "preservation", "shell", "fetch", "file", "exec"} {
		if strings.Contains(have, banned) {
			t.Errorf("tool list contains %q: %s", banned, have)
		}
	}
	list, _ := cs.ListTools(ctx, nil)
	if len(list.Tools) != len(defender.Tools()) {
		t.Fatalf("advertised %d tools, registered %d", len(list.Tools), len(defender.Tools()))
	}

	// Limits: above the bridge's max_results, an explicit query_too_large
	// (as HTTP answers above its own bound); above the platform's bound,
	// the platform's own answer, identical to HTTP.
	page, isErr := call(t, cs, "sentry_query_observations", map[string]any{"query": map[string]any{"limit": 8}})
	if !isErr || page["error"] != string(contract.ErrQueryTooLarge) {
		t.Fatalf("bridge limit: %v", page)
	}
	var obsPage contract.ObservationPage
	platformErr := apiclient.New(b.env.PlatformURL(), b.env.Tokens["defender"], nil).Do(ctx, "POST", "/v1/observations/query", contract.ObservationQuery{Target: testenv.Target, Limit: contract.MaxQueryLimit + 1}, &obsPage)
	page, isErr = call(t, cs, "sentry_query_observations", map[string]any{"query": map[string]any{"limit": contract.MaxQueryLimit + 1}})
	if !isErr || page["error"] != string(apiclient.Code(platformErr)) {
		t.Fatalf("platform limit parity: mcp %v http %v", page, platformErr)
	}
	page, isErr = call(t, cs, "sentry_query_observations", map[string]any{"query": map[string]any{"limit": 7}})
	if isErr || len(page["observations"].([]any)) > 7 {
		t.Fatalf("observations: %v", page)
	}
	// Unknown arguments and fields are refused.
	if _, isErr := call(t, cs, "sentry_query_observations", map[string]any{"query": map[string]any{"limit": 5, "sql": "x"}}); !isErr {
		t.Error("unknown query field accepted")
	}
	if _, isErr := call(t, cs, "sentry_whoami", map[string]any{"token": "x"}); !isErr {
		t.Error("unknown argument accepted")
	}
	// Errors carry the platform's code, as over HTTP.
	httpDefender := apiclient.New(b.env.PlatformURL(), b.env.Tokens["defender"], nil)
	var obs contract.Observation
	httpErr := httpDefender.Do(ctx, "GET", "/v1/observations/not-an-id", nil, &obs)
	got, isErr := call(t, cs, "sentry_get_observation", map[string]any{"evidence_id": "not-an-id"})
	if !isErr || got["error"] != string(apiclient.Code(httpErr)) {
		t.Fatalf("error parity: mcp %v http %v", got, httpErr)
	}
	// Raw reads: granted for the defender (audited, bounded), refused over
	// HTTP for the reader without evidence.raw_read.
	raw, isErr := call(t, cs, "sentry_read_raw_evidence", map[string]any{"evidence_id": b.cite, "reason": "mcp parity test"})
	if isErr || raw["access_audit_id"] == "" || raw["verified"] != true {
		t.Fatalf("raw read: %v", raw)
	}
	readerHTTP := apiclient.New(b.env.PlatformURL(), b.env.Tokens["reader"], nil)
	var rawDoc contract.RawEvidence
	if err := readerHTTP.Do(ctx, "POST", "/v1/evidence/"+b.cite+"/access", map[string]string{"reason": "x"}, &rawDoc); apiclient.Code(err) != contract.ErrRawReadNotGranted {
		t.Fatalf("reader raw access over HTTP: %v", err)
	}
	_ = readerSession

	// Preview and idempotent action: MCP and HTTP with the same key return
	// the same action.
	pred := map[string]any{"methods": []string{"GET"}, "route": map[string]any{"route_id": "search"}, "headers": []any{map[string]any{"name": "x-mcp-parity", "op": "present"}}}
	preview, isErr := call(t, cs, "sentry_preview_action", map[string]any{"preview": map[string]any{"type": contract.ActionRequestDeny, "target": testenv.Target, "deny": pred}})
	if isErr {
		t.Fatalf("preview: %v", preview)
	}
	req := map[string]any{"format": contract.FormatActionRequest, "type": contract.ActionRequestDeny, "target": testenv.Target, "mode": "enforce", "duration_seconds": 300,
		"grant_id": b.grant.GrantID, "grant_revision": b.grant.Revision, "preview_id": preview["preview_id"], "citations": map[string]any{"evidence_ids": []string{b.cite}},
		"reason": "mcp parity", "idempotency_key": "mcp-parity-0001", "deny": pred, "agent_name": "mcp-test", "agent_version": "1"}
	act, isErr := call(t, cs, "sentry_create_action", map[string]any{"action": req})
	if isErr {
		t.Fatalf("create: %v", act)
	}
	var viaHTTP contract.Action
	data, _ := json.Marshal(req)
	var typed contract.ActionRequest
	json.Unmarshal(data, &typed)
	if err := httpDefender.Do(ctx, "POST", "/v1/actions", typed, &viaHTTP); err != nil || viaHTTP.ActionID != act["action_id"] {
		t.Fatalf("idempotent repeat over HTTP: %v %s vs %v", err, viaHTTP.ActionID, act["action_id"])
	}
	req["reason"] = "different request, same key"
	if conflict, isErr := call(t, cs, "sentry_create_action", map[string]any{"action": req}); !isErr || conflict["error"] != string(contract.ErrIdempotencyConflict) {
		t.Fatalf("idempotency conflict: %v", conflict)
	}
	id := act["action_id"].(string)
	var state string
	for deadline := time.Now().Add(20 * time.Second); time.Now().Before(deadline); time.Sleep(200 * time.Millisecond) {
		a, _ := call(t, cs, "sentry_get_action", map[string]any{"action_id": id})
		if state = a["state"].(string); state == contract.StateVerified {
			break
		}
	}
	if state != contract.StateVerified {
		t.Fatalf("action reached %s", state)
	}
	if rel, isErr := call(t, cs, "sentry_release_action", map[string]any{"action_id": id, "reason": "done"}); isErr {
		t.Fatalf("release: %v", rel)
	}

	// Cursors: a malformed or foreign cursor fails the same way as HTTP.
	var events contract.EventPage
	cursorErr := httpDefender.Do(ctx, "GET", "/v1/events?cursor=c2_notarealcursor", nil, &events)
	got, isErr = call(t, cs, "sentry_read_events", map[string]any{"cursor": "c2_notarealcursor"})
	if !isErr || got["error"] != string(apiclient.Code(cursorErr)) {
		t.Fatalf("cursor parity: mcp %v http %v", got, cursorErr)
	}
	// Cancellation ends a long poll at once: read to the journal head,
	// then wait for an event type that does not occur and cancel.
	cursor := ""
	for i := 0; i < 50; i++ {
		page, isErr := call(t, cs, "sentry_read_events", map[string]any{"cursor": cursor, "limit": 7})
		if isErr {
			t.Fatalf("events: %v", page)
		}
		cursor = page["next_cursor"].(string)
		if evs, _ := page["events"].([]any); len(evs) == 0 {
			break
		}
	}
	cctx, cancel := context.WithTimeout(ctx, 500*time.Millisecond)
	defer cancel()
	start := time.Now()
	res, err := cs.CallTool(cctx, &mcp.CallToolParams{Name: "sentry_read_events", Arguments: map[string]any{"cursor": cursor, "wait_seconds": 15, "types": []string{contract.EventPlatformRestored}}})
	switch {
	case err != nil && time.Since(start) < 5*time.Second:
	case err == nil && time.Since(start) < 450*time.Millisecond:
		t.Logf("the long poll returned before the cancellation (new journal events): %v", res.Content)
	default:
		t.Fatalf("cancelled long poll: %v after %v", err, time.Since(start))
	}
}

func TestConfigValidation(t *testing.T) {
	good := Config{Format: ConfigFormat, PlatformURL: "http://127.0.0.1:19080", TokenFile: "/x", Target: "web"}
	if err := good.Validate(); err != nil {
		t.Fatal(err)
	}
	for name, mutate := range map[string]func(*Config){
		"remote http":  func(c *Config) { c.PlatformURL = "http://sentry.example.com:19080" },
		"path":         func(c *Config) { c.PlatformURL = "http://127.0.0.1:19080/elsewhere" },
		"no token":     func(c *Config) { c.TokenFile = "" },
		"huge results": func(c *Config) { c.MaxResults = 100000 },
		"huge raw":     func(c *Config) { c.MaxRawBytes = 1 << 30 },
		"bad target":   func(c *Config) { c.Target = "Not A Name" },
		"wrong format": func(c *Config) { c.Format = "x" },
	} {
		c := good
		mutate(&c)
		if c.Validate() == nil {
			t.Errorf("%s accepted", name)
		}
	}
	https := good
	https.PlatformURL = "https://sentry.example.com:443"
	if err := https.Validate(); err != nil {
		t.Fatalf("https remote: %v", err)
	}
}

func FuzzLoadConfig(f *testing.F) {
	f.Add([]byte(`{"format":"drost.sentry.mcp-bridge-config.v1","platform_url":"http://127.0.0.1:19080","token_file":"/t","principal":"agent","target":"web"}`))
	dir := f.TempDir()
	f.Fuzz(func(t *testing.T, data []byte) {
		path := filepath.Join(dir, "c.json")
		os.WriteFile(path, data, 0o600)
		if c, err := LoadConfig(path); err == nil && c.Validate() != nil {
			t.Fatal("loaded an invalid configuration")
		}
	})
}

// Cancelling an MCP call cancels the platform request it is waiting on.
func TestCancellationReachesThePlatform(t *testing.T) {
	aborted := make(chan struct{}, 1)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/v1/whoami":
			json.NewEncoder(w).Encode(contract.Whoami{Principal: contract.Principal{Name: "agent", Role: contract.RoleDefender}})
		case "/v1/grants":
			json.NewEncoder(w).Encode(contract.GrantList{Grants: []contract.Grant{}})
		case "/v1/events":
			<-r.Context().Done()
			aborted <- struct{}{}
		}
	}))
	defer srv.Close()
	tokenFile := filepath.Join(t.TempDir(), "t")
	os.WriteFile(tokenFile, []byte("sst_def_dummy\n"), 0o600)
	_, cs := connect(t, &Config{Format: ConfigFormat, PlatformURL: srv.URL, TokenFile: tokenFile, Principal: "agent", Target: "web"})
	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()
	start := time.Now()
	_, err := cs.CallTool(ctx, &mcp.CallToolParams{Name: "sentry_read_events", Arguments: map[string]any{"wait_seconds": 15}})
	if err == nil {
		t.Fatal("cancelled call returned a result")
	}
	select {
	case <-aborted:
	case <-time.After(5 * time.Second):
		t.Fatal("the platform request was not cancelled")
	}
	if time.Since(start) > 5*time.Second {
		t.Fatalf("cancellation took %v", time.Since(start))
	}
}
