package contract

import (
	"encoding/json"
	"errors"
	"net/http"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestEvidenceIDGoldenVector(t *testing.T) {
	// Independently computed with Python hashlib over the documented
	// length-prefixed encoding.
	id := EvidenceIdentity{Installation: "local-demo", Target: "demo-web", Producer: "gw-1", Epoch: "aaaaaaaaaaaaaaaaaaaaaaaaaa", Sequence: 42}
	if got := id.EvidenceID(); got != "ev1_6bd7b54c686e61cb4fadfcfe68b6e4a7" {
		t.Fatalf("evidence ID = %s", got)
	}
	if !ValidEvidenceID(id.EvidenceID()) {
		t.Fatal("evidence ID does not match its own pattern")
	}
}

func TestEvidenceIDIsInjective(t *testing.T) {
	a := EvidenceIdentity{Installation: "a", Target: "bc", Producer: "p", Epoch: "aaaaaaaaaaaaaaaa", Sequence: 1}
	b := EvidenceIdentity{Installation: "ab", Target: "c", Producer: "p", Epoch: "aaaaaaaaaaaaaaaa", Sequence: 1}
	if a.EvidenceID() == b.EvidenceID() {
		t.Fatal("length prefixes must separate concatenation-equal identities")
	}
	c := a
	c.Sequence = 2
	if a.EvidenceID() == c.EvidenceID() {
		t.Fatal("sequence must change the ID")
	}
}

func TestEvidenceIdentityRejectsInvalid(t *testing.T) {
	good := EvidenceIdentity{Installation: "local-demo", Target: "demo-web", Producer: "gw-1", Epoch: NewEpoch(), Sequence: 1}
	if err := good.Validate(); err != nil {
		t.Fatalf("valid identity rejected: %v", err)
	}
	mutations := map[string]func(*EvidenceIdentity){
		"path traversal target": func(i *EvidenceIdentity) { i.Target = "../etc" },
		"slash in producer":     func(i *EvidenceIdentity) { i.Producer = "gw/1" },
		"uppercase":             func(i *EvidenceIdentity) { i.Installation = "Local" },
		"empty":                 func(i *EvidenceIdentity) { i.Target = "" },
		"leading hyphen":        func(i *EvidenceIdentity) { i.Target = "-x" },
		"too long":              func(i *EvidenceIdentity) { i.Target = strings.Repeat("a", 64) },
		"short epoch":           func(i *EvidenceIdentity) { i.Epoch = "abc" },
		"epoch punctuation":     func(i *EvidenceIdentity) { i.Epoch = "aaaaaaaaaaaaaaa." },
		"zero sequence":         func(i *EvidenceIdentity) { i.Sequence = 0 },
	}
	for name, mutate := range mutations {
		id := good
		mutate(&id)
		if err := id.Validate(); err == nil {
			t.Errorf("%s: invalid identity accepted", name)
		}
	}
}

func TestGeneratedIDs(t *testing.T) {
	for _, prefix := range []string{"pr", "gr", "ac", "po", "ip", "as", "in", "pb", "bl", "mh", "rq"} {
		id := NewID(prefix)
		if !ValidID(prefix, id) {
			t.Errorf("%s: generated %s does not validate", prefix, id)
		}
		if NewID(prefix) == id {
			t.Errorf("%s: IDs repeat", prefix)
		}
		derived := DerivedID(prefix, "test", "a", "b")
		if !ValidID(prefix, derived) || derived != DerivedID(prefix, "test", "a", "b") || derived == DerivedID(prefix, "test", "ab", "") {
			t.Errorf("%s: derived IDs are not stable and injective", prefix)
		}
	}
	if ValidID("ac", "ac_../../../etc/passwd") || ValidID("zz", NewID("ac")) {
		t.Fatal("malformed IDs accepted")
	}
	if !regexp.MustCompile(EpochPattern).MatchString(NewEpoch()) {
		t.Fatal("NewEpoch does not match EpochPattern")
	}
}

func TestCursorRoundTripAndForeignRejection(t *testing.T) {
	c := Cursor{Installation: "local-demo", Sequence: 1234}
	decoded, err := DecodeCursor("local-demo", nil, c.Encode())
	if err != nil || decoded.Sequence != 1234 {
		t.Fatalf("round trip: %v %v", decoded, err)
	}
	if _, err := DecodeCursor("other-install", nil, c.Encode()); !errors.Is(err, ErrMalformedCursor) {
		t.Fatalf("foreign cursor accepted: %v", err)
	}
	for _, bad := range []string{"c1_", "c2_00000000_0000000000000001", "c1_zzzzzzzz_0000000000000001", "c1_" + strings.Repeat("0", 8) + "_xyz", "../../etc"} {
		if _, err := DecodeCursor("local-demo", nil, bad); err == nil {
			t.Errorf("malformed cursor %q accepted", bad)
		}
	}
	if start, err := DecodeCursor("local-demo", nil, ""); err != nil || start.Sequence != 0 {
		t.Fatal("empty cursor must mean the beginning")
	}
	// E03: a generation-0 cursor keeps its E01 form; after a restore it
	// still decodes (as generation 0), and a later generation's cursor is
	// not accepted by a catalog that was never restored.
	if c.Encode() != (Cursor{Installation: "local-demo", Sequence: 1234, Generation: 0}).Encode() {
		t.Fatal("generation 0 cursor changed")
	}
	lineage := []string{"rs_first", "rs_second"}
	if d, err := DecodeCursor("local-demo", lineage, c.Encode()); err != nil || d.Generation != 0 || d.Sequence != 1234 {
		t.Fatalf("pre-restore cursor after two restores: %+v %v", d, err)
	}
	later := Cursor{Installation: "local-demo", Sequence: 9, Generation: 2, Restore: "rs_second"}
	if d, err := DecodeCursor("local-demo", lineage, later.Encode()); err != nil || d.Generation != 2 || d.Restore != "rs_second" {
		t.Fatalf("current-generation cursor: %+v %v", d, err)
	}
	if d, err := DecodeCursor("local-demo", lineage, (Cursor{Installation: "local-demo", Sequence: 5, Generation: 1, Restore: "rs_first"}).Encode()); err != nil || d.Generation != 1 {
		t.Fatalf("ancestor-generation cursor: %+v %v", d, err)
	}
	if _, err := DecodeCursor("local-demo", lineage[:1], later.Encode()); !errors.Is(err, ErrDiscardedCursor) {
		t.Fatalf("a cursor from a later generation: %v", err)
	}
	// SL-04: the same backup restored twice gives the same generation
	// number but a different restore; neither accepts the other's cursors,
	// at any position, and another installation's are still malformed.
	other := Cursor{Installation: "local-demo", Sequence: 9, Generation: 2, Restore: "rs_second_again"}
	if other.Encode() == later.Encode() {
		t.Fatal("two recovery histories share a cursor")
	}
	if _, err := DecodeCursor("local-demo", lineage, other.Encode()); !errors.Is(err, ErrDiscardedCursor) {
		t.Fatalf("a discarded history's cursor: %v", err)
	}
	if _, err := DecodeCursor("other-install", lineage, later.Encode()); !errors.Is(err, ErrMalformedCursor) {
		t.Fatalf("another installation's restored cursor: %v", err)
	}
	// A restore cursor of an E03 build before restore incarnations cannot
	// be placed in a history: it is refused as discarded.
	legacy := "c1_" + installationTag("local-demo", 1) + "_0000000000000009"
	if _, err := DecodeCursor("local-demo", lineage, legacy); !errors.Is(err, ErrDiscardedCursor) {
		t.Fatalf("legacy restore cursor: %v", err)
	}
}

func TestErrorCodesMapToStatuses(t *testing.T) {
	seen := map[ErrorCode]bool{}
	for _, code := range AllErrorCodes() {
		if seen[code] {
			t.Errorf("duplicate code %s", code)
		}
		seen[code] = true
		status := StatusFor(code)
		if status == http.StatusInternalServerError && code != ErrInternal && code != ErrEvidenceIntegrity {
			t.Errorf("%s has no explicit status", code)
		}
		if !regexp.MustCompile(`^[a-z_]{3,64}$`).MatchString(string(code)) {
			t.Errorf("%s violates the code grammar", code)
		}
	}
}

func TestRouteTableConsistency(t *testing.T) {
	ids := map[string]bool{}
	endpoints := map[string]bool{}
	for _, r := range Routes {
		if ids[r.ID] {
			t.Errorf("duplicate route id %s", r.ID)
		}
		ids[r.ID] = true
		key := r.Method + " " + r.Path
		if endpoints[key] {
			t.Errorf("duplicate endpoint %s", key)
		}
		endpoints[key] = true
		// A route is called by roles with a bearer token, or (sensor
		// enrollment) with its own credential in the body: one or the other.
		if !strings.HasPrefix(r.Path, "/v1/") || (len(r.Roles) == 0) == (r.Credential == "") || r.Status == 0 || r.Summary == "" {
			t.Errorf("route %s is incomplete", r.ID)
		}
		if r.Credential != "" && r.Credential != CredentialServiceAccountToken {
			t.Errorf("route %s has unknown credential %q", r.ID, r.Credential)
		}
		for _, p := range PathParams(r.Path) {
			if _, ok := pathParamSchemas[p]; !ok {
				t.Errorf("route %s path parameter %s lacks a schema", r.ID, p)
			}
		}
		if r.Unavailable && (r.Response != nil || r.Status != http.StatusNotImplemented) {
			t.Errorf("unavailable route %s must document only 501", r.ID)
		}
		admin := strings.HasPrefix(r.Path, "/v1/admin/")
		for _, role := range r.Roles {
			if admin != (role == RoleAdmin) && !(r.ID == "getCapabilities" || r.ID == "getHealth" || r.ID == "getMetrics" || r.ID == "whoami") {
				t.Errorf("route %s mixes admin and non-admin roles", r.ID)
			}
		}
		if strings.HasPrefix(r.Path, "/v1/producer/") && (len(r.Roles) != 1 || r.Roles[0] != RoleProducer) {
			t.Errorf("producer route %s must be producer-only", r.ID)
		}
		if strings.HasPrefix(r.Path, "/v1/executor/") && (len(r.Roles) != 1 || r.Roles[0] != RoleExecutor) {
			t.Errorf("executor route %s must be executor-only", r.ID)
		}
		if strings.HasPrefix(r.Path, "/v1/sensor-producer/") && (len(r.Roles) != 1 || r.Roles[0] != RoleSensor) {
			t.Errorf("sensor producer route %s must be sensor-only", r.ID)
		}
		if slices.Contains(r.Roles, RoleSensor) && !strings.HasPrefix(r.Path, "/v1/sensor-producer/") && !slices.Equal(r.Roles, anyRole) {
			t.Errorf("route %s admits sensors outside the sensor producer plane", r.ID)
		}
	}
}

func TestActionStateMachine(t *testing.T) {
	for from, nexts := range transitions {
		for _, to := range nexts {
			if to == StateRequested {
				t.Errorf("%s -> requested must be impossible", from)
			}
			if _, known := transitions[to]; !known {
				t.Errorf("%s -> %s targets an unknown state", from, to)
			}
		}
	}
	for _, terminal := range []string{StateDenied, StateExpired, StateReverted, StateFailed, StateSuperseded} {
		if !IsTerminalState(terminal) || IsActiveState(terminal) {
			t.Errorf("%s must be terminal and inactive", terminal)
		}
	}
	if !CanTransition(StateApplied, StateVerified) || CanTransition(StateDenied, StateAuthorized) || CanTransition(StateExpired, StateApplied) {
		t.Fatal("unexpected transition table")
	}
	// Executor acknowledgment never jumps straight to verified.
	if CanTransition(StateDispatched, StateVerified) || CanTransition(StateAuthorized, StateVerified) {
		t.Fatal("verification must follow an applied state")
	}
}

func TestCapabilityTableIsTruthful(t *testing.T) {
	ids := map[string]string{}
	for _, c := range LocalFoundationCapabilities {
		if _, dup := ids[c.ID]; dup {
			t.Errorf("duplicate capability %s", c.ID)
		}
		ids[c.ID] = c.Status
		if violations := ValidateDocument(c); len(violations) > 0 {
			t.Errorf("capability %s invalid: %v", c.ID, violations)
		}
	}
	mustBeUnavailable := []string{
		"evidence.remote_archive", "evidence.kernel_process_flow_audit", "actions.body_streaming_termination",
		"actions.workload_containment", "agents.ai_reasoning", "capture.http3",
		"deployment.kubernetes", "api.mcp", "api.work_claims", "actions.interim_hold",
		"evidence.protocol_stream", "evidence.transport_capture", "capture.h2c",
	}
	for _, id := range mustBeUnavailable {
		if ids[id] != StatusUnavailable {
			t.Errorf("%s must be reported unavailable, got %q", id, ids[id])
		}
	}
	for _, a := range ImplementedActions() {
		if violations := ValidateDocument(a); len(violations) > 0 {
			t.Errorf("action capability invalid: %v", violations)
		}
	}
}

func validDenyRequest() map[string]any {
	return map[string]any{
		"format":           FormatActionRequest,
		"type":             ActionRequestDeny,
		"target":           "demo-web",
		"mode":             "enforce",
		"duration_seconds": 600,
		"grant_id":         NewID("gr"),
		"grant_revision":   1,
		"preview_id":       NewID("ip"),
		"citations":        map[string]any{"evidence_ids": []any{"ev1_6bd7b54c686e61cb4fadfcfe68b6e4a7"}},
		"reason":           "synthetic test",
		"idempotency_key":  "client-key-0001",
		"agent_name":       "contract-test",
		"agent_version":    "1.0.0",
		"deny": map[string]any{
			"methods": []any{"POST"},
			"route":   map[string]any{"route_id": "search"},
			"headers": []any{map[string]any{"name": "x-synthetic-marker", "op": "present"}},
		},
	}
}

func encode(t *testing.T, v any) []byte {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestDecodeAcceptsValidActionRequest(t *testing.T) {
	var req ActionRequest
	if err := DecodeBytes(encode(t, validDenyRequest()), &req); err != nil {
		t.Fatalf("valid request rejected: %v", err)
	}
	if req.Deny == nil || req.Deny.Route.RouteID != "search" {
		t.Fatalf("decoded = %+v", req)
	}
}

func TestDecodeRejectsInvalidActionRequests(t *testing.T) {
	cases := map[string]struct {
		mutate func(map[string]any)
		code   ErrorCode
	}{
		"unknown action variant": {func(m map[string]any) { m["type"] = "workload.network_contain" }, ErrSchemaViolation},
		"unknown field":          {func(m map[string]any) { m["sudo"] = true }, ErrSchemaViolation},
		"excess duration":        {func(m map[string]any) { m["duration_seconds"] = 86401 }, ErrSchemaViolation},
		"tiny duration":          {func(m map[string]any) { m["duration_seconds"] = 1 }, ErrSchemaViolation},
		"missing predicate":      {func(m map[string]any) { delete(m, "deny") }, ErrInvalidRequest},
		"both variants": {func(m map[string]any) {
			m["exemption"] = map[string]any{"deny_action_id": NewID("ac"), "predicate": map[string]any{"methods": []any{"GET"}}}
		}, ErrInvalidRequest},
		"empty predicate": {func(m map[string]any) { m["deny"] = map[string]any{} }, ErrInvalidRequest},
		"uppercase header": {func(m map[string]any) {
			m["deny"].(map[string]any)["headers"] = []any{map[string]any{"name": "X-Marker", "op": "present"}}
		}, ErrInvalidRequest},
		"present with value": {func(m map[string]any) {
			m["deny"].(map[string]any)["headers"] = []any{map[string]any{"name": "x", "op": "present", "value": "1"}}
		}, ErrInvalidRequest},
		"equals without value": {func(m map[string]any) {
			m["deny"].(map[string]any)["query"] = []any{map[string]any{"name": "q", "op": "equals"}}
		}, ErrInvalidRequest},
		"regex operator": {func(m map[string]any) {
			m["deny"].(map[string]any)["query"] = []any{map[string]any{"name": "q", "op": "regex", "value": ".*"}}
		}, ErrSchemaViolation},
		"control literal": {func(m map[string]any) {
			m["deny"].(map[string]any)["query"] = []any{map[string]any{"name": "q", "op": "equals", "value": "a\nb"}}
		}, ErrInvalidRequest},
		"too many headers": {func(m map[string]any) {
			var h []any
			for i := 0; i < 9; i++ {
				h = append(h, map[string]any{"name": "x-h" + string(rune('a'+i)), "op": "present"})
			}
			m["deny"].(map[string]any)["headers"] = h
		}, ErrSchemaViolation},
		"route with both selectors": {func(m map[string]any) {
			m["deny"].(map[string]any)["route"] = map[string]any{"route_id": "search", "path_handle": NewID("mh")}
		}, ErrInvalidRequest},
		"path instead of route":     {func(m map[string]any) { m["deny"].(map[string]any)["route"] = map[string]any{"path": "/etc/passwd"} }, ErrSchemaViolation},
		"traversal evidence id":     {func(m map[string]any) { m["citations"] = map[string]any{"evidence_ids": []any{"../../evidence"}} }, ErrSchemaViolation},
		"uncited":                   {func(m map[string]any) { m["citations"] = map[string]any{"evidence_ids": []any{}} }, ErrSchemaViolation},
		"revision without incident": {func(m map[string]any) { m["citations"].(map[string]any)["incident_revision"] = 2 }, ErrInvalidRequest},
		"incident without revision": {func(m map[string]any) { m["citations"].(map[string]any)["incident_id"] = NewID("in") }, ErrInvalidRequest},
		"duplicate citations": {func(m map[string]any) {
			m["citations"] = map[string]any{"evidence_ids": []any{"ev1_6bd7b54c686e61cb4fadfcfe68b6e4a7", "ev1_6bd7b54c686e61cb4fadfcfe68b6e4a7"}}
		}, ErrInvalidRequest},
		"wrong format":  {func(m map[string]any) { m["format"] = "drost.sentry.action-request.v0" }, ErrSchemaViolation},
		"bad mode":      {func(m map[string]any) { m["mode"] = "auto" }, ErrSchemaViolation},
		"short idemkey": {func(m map[string]any) { m["idempotency_key"] = "abc" }, ErrSchemaViolation},
	}
	for name, tc := range cases {
		doc := validDenyRequest()
		tc.mutate(doc)
		var req ActionRequest
		err := DecodeBytes(encode(t, doc), &req)
		var apiErr *APIError
		if !errors.As(err, &apiErr) {
			t.Errorf("%s: accepted (err=%v)", name, err)
			continue
		}
		if apiErr.Code != tc.code {
			t.Errorf("%s: code = %s (%s), want %s", name, apiErr.Code, apiErr.Message, tc.code)
		}
	}
}

func TestDecodeRejectsMalformedDocuments(t *testing.T) {
	var req ActionRequest
	for name, doc := range map[string]string{
		"trailing data": `{"format":"x"} {"format":"y"}`,
		"not json":      `format=x`,
		"array":         `[]`,
		"empty":         ``,
	} {
		if err := DecodeBytes([]byte(doc), &req); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
	big := strings.NewReader(`{"reason":"` + strings.Repeat("a", MaxJSONRequestBytes) + `"}`)
	var apiErr *APIError
	if err := Decode(big, MaxJSONRequestBytes, &req); !errors.As(err, &apiErr) || apiErr.Code != ErrPayloadTooLarge {
		t.Fatalf("oversize body: %v", err)
	}
}

func TestProducerRecordSemanticValidation(t *testing.T) {
	now := time.Date(2026, 10, 24, 12, 0, 0, 0, time.UTC)
	record := func() ProducerRecord {
		return ProducerRecord{
			Format:        FormatProducerRecord,
			Identity:      EvidenceIdentity{Installation: "local-demo", Target: "demo-web", Producer: "gw-1", Epoch: "aaaaaaaaaaaaaaaaaaaaaaaaaa", Sequence: 1},
			Kind:          KindHTTPTransaction,
			CapturePolicy: CapturePolicyRef{Profile: "semantic_full", FailurePolicy: CaptureAvailabilityPreferred, Digest: strings.Repeat("a", 64)},
			ObservedAt:    now, CompletedAt: now.Add(time.Millisecond), SealedAt: now.Add(2 * time.Millisecond),
			Completeness: Completeness{Status: CompletenessComplete},
			HTTP: &HTTPTransaction{
				Connection:     Connection{PeerIP: "192.0.2.10"},
				ClientIdentity: ClientIdentity{Method: "direct", TrustRule: "direct-edge-v1", IP: "192.0.2.10"},
				Request:        HTTPRequest{Body: BodyAccounting{Received: 3, Retained: 3, Part: PartRequestBody, SHA256: strings.Repeat("b", 64), Complete: true, Termination: TermEOF}},
				Response:       HTTPResponse{Body: BodyAccounting{Termination: TermNoBody, Complete: true}},
			},
			Blobs: []BlobRef{{Part: PartRequestBody, SHA256: strings.Repeat("b", 64), Size: 3}},
		}
	}
	good := record()
	if err := good.Validate(); err != nil {
		t.Fatalf("valid record rejected: %v", err)
	}
	cases := map[string]func(*ProducerRecord){
		"claim overrides peer":      func(r *ProducerRecord) { r.HTTP.ClientIdentity.IP = "203.0.113.9" },
		"retained without blob":     func(r *ProducerRecord) { r.Blobs = nil },
		"blob digest mismatch":      func(r *ProducerRecord) { r.Blobs[0].SHA256 = strings.Repeat("c", 64) },
		"retained exceeds received": func(r *ProducerRecord) { r.HTTP.Request.Body.Retained = 4; r.Blobs[0].Size = 4 },
		"time travel":               func(r *ProducerRecord) { r.SealedAt = now.Add(-time.Second) },
		"complete with reasons":     func(r *ProducerRecord) { r.Completeness.Reasons = []string{"x"} },
		"incomplete without reason": func(r *ProducerRecord) { r.Completeness.Status = CompletenessIncomplete },
		"duplicate parts":           func(r *ProducerRecord) { r.Blobs = append(r.Blobs, r.Blobs[0]) },
		"gap with http":             func(r *ProducerRecord) { r.Kind = KindCaptureGap },
	}
	for name, mutate := range cases {
		r := record()
		mutate(&r)
		if err := r.Validate(); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestGrantSpecValidation(t *testing.T) {
	spec := GrantSpec{
		Principal:    NewID("pr"),
		Targets:      []string{"demo-web"},
		Capabilities: []string{CapRequestDeny, CapAssessmentSubmit},
		Modes:        []string{ModeEnforce},
		Constraints:  GrantConstraints{MaxDurationSeconds: 600, MaxImpactFraction: 0.2, OnInsufficientBaseline: "deny", MinEvidenceDurability: DurabilityLocalDurable, MaxEvidenceAgeSeconds: 900, MaxPredicateConditions: 4},
	}
	if err := spec.Validate(RoleDefender); err != nil {
		t.Fatalf("valid grant rejected: %v", err)
	}
	if err := spec.Validate(RoleReader); err == nil {
		t.Fatal("reader cannot hold action capabilities")
	}
	if err := spec.Validate(RoleExecutor); err == nil {
		t.Fatal("executors do not receive grants")
	}
	bad := spec
	bad.Capabilities = []string{"action.gateway.everything"}
	if err := bad.Validate(RoleDefender); err == nil {
		t.Fatal("unknown capability accepted")
	}
	bad = spec
	bad.Modes = nil
	if err := bad.Validate(RoleDefender); err == nil {
		t.Fatal("action capability without mode accepted")
	}
	bad = spec
	bad.Constraints.MaxImpactFraction = 1.5
	if err := bad.Validate(RoleDefender); err == nil {
		t.Fatal("impact fraction above 1 accepted")
	}
}

func TestTargetConfigRejectsUnsafeRoutes(t *testing.T) {
	base := TargetConfig{Format: FormatTargetConfig, Target: "demo-web", CaptureFailure: CaptureAvailabilityPreferred, Limits: TargetLimits{MaxTotalImpactFraction: 0.5}}
	for name, route := range map[string]RouteDef{
		"dot segment":     {ID: "a", Op: "exact", Path: "/api/../admin"},
		"prefix no slash": {ID: "a", Op: "prefix", Path: "/api"},
		"double slash":    {ID: "a", Op: "exact", Path: "//api"},
		"encoded":         {ID: "a", Op: "exact", Path: "/a%2fb"},
	} {
		cfg := base
		cfg.Routes = []RouteDef{route}
		if err := cfg.Validate(); err == nil {
			t.Errorf("%s: unsafe route accepted", name)
		}
	}
	cfg := base
	cfg.Routes = []RouteDef{{ID: "api", Op: "prefix", Path: "/api/"}, {ID: "api", Op: "exact", Path: "/x"}}
	if err := cfg.Validate(); err == nil {
		t.Fatal("duplicate route ids accepted")
	}
}

func TestCompiledMatchValidation(t *testing.T) {
	good := CompiledMatch{Language: PolicyLanguageVersion, Methods: []string{"POST"}, Path: &PathMatch{Op: "exact", Value: "/api/search"}, OnIndeterminate: "match",
		Headers: []CompiledCondition{{Name: "x-marker", Op: "equals_digest", Salt: strings.Repeat("a", 32), Digest: strings.Repeat("b", 64)}}}
	if err := good.Validate(); err != nil {
		t.Fatalf("valid compiled match rejected: %v", err)
	}
	for name, mutate := range map[string]func(*CompiledMatch){
		"unknown language": func(m *CompiledMatch) { m.Language = "regex.v1" },
		"empty":            func(m *CompiledMatch) { *m = CompiledMatch{Language: PolicyLanguageVersion, OnIndeterminate: "match"} },
		"non canonical":    func(m *CompiledMatch) { m.Path.Value = "/api/../search" },
		"bad op":           func(m *CompiledMatch) { m.Headers[0].Op = "regex" },
		"missing digest":   func(m *CompiledMatch) { m.Headers[0].Digest = "" },
		"mixed case":       func(m *CompiledMatch) { m.Headers[0].Name = "X-Marker" },
	} {
		m := good
		m.Path = &PathMatch{Op: good.Path.Op, Value: good.Path.Value}
		m.Headers = append([]CompiledCondition{}, good.Headers...)
		mutate(&m)
		if err := m.Validate(); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// FuzzDecodeActionRequest feeds arbitrary bytes through schema validation,
// strict decoding and semantic validation: it must never panic, and anything
// accepted must re-validate cleanly.
func FuzzDecodeActionRequest(f *testing.F) {
	seed, _ := json.Marshal(validDenyRequest())
	f.Add(seed)
	f.Add([]byte(`{"format":"drost.sentry.action-request.v1","deny":{"headers":[{"name":"x","op":"equals","value":"\u0000"}]}}`))
	f.Add([]byte(`[{"a":`))
	f.Fuzz(func(t *testing.T, data []byte) {
		var req ActionRequest
		if err := DecodeBytes(data, &req); err != nil {
			return
		}
		if v := ValidateDocument(req); len(v) > 0 {
			t.Fatalf("accepted request fails its own schema: %v", v)
		}
		if err := req.Validate(); err != nil {
			t.Fatalf("accepted request fails semantic validation: %v", err)
		}
	})
}

// Every journal event type is published in the event schema (E03 added
// custody.changed, action.reassessment_requested and platform.restored).
func TestEventTypesArePublished(t *testing.T) {
	f, _ := reflect.TypeOf(Event{}).FieldByName("Type")
	enum := strings.TrimPrefix(f.Tag.Get("schema"), "enum=")
	published := map[string]bool{}
	for _, v := range strings.Split(enum, "|") {
		published[v] = true
	}
	for _, typ := range EventTypes {
		if !published[typ] {
			t.Errorf("event type %s is not in the event schema", typ)
		}
	}
	if len(published) != len(EventTypes) {
		t.Errorf("event schema lists %d types, EventTypes %d", len(published), len(EventTypes))
	}
}
