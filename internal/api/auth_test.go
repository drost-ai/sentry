package api

import (
	"strings"
	"testing"
	"time"

	"github.com/drost-ai/sentry/internal/auth"
	"github.com/drost-ai/sentry/internal/contract"
	"github.com/drost-ai/sentry/internal/store"
)

// fillPath substitutes syntactically valid placeholder values.
func fillPath(path string) string {
	repl := map[string]string{
		"{evidence_id}": "ev1_00000000000000000000000000000000", "{incident_id}": "in_aaaaaaaaaaaaaaaaaaaaaaaaaa",
		"{revision}": "1", "{assessment_id}": "as_aaaaaaaaaaaaaaaaaaaaaaaaaa", "{action_id}": "ac_aaaaaaaaaaaaaaaaaaaaaaaaaa",
		"{principal_id}": "pr_aaaaaaaaaaaaaaaaaaaaaaaaaa", "{grant_id}": "gr_aaaaaaaaaaaaaaaaaaaaaaaaaa", "{target}": "demo-web",
		"{epoch}": "aaaaaaaaaaaaaaaaaaaaaaaaaa", "{sequence}": "1", "{part}": "request_body", "{restoration_id}": "er_aaaaaaaaaaaaaaaaaaaaaaaaaa",
	}
	for k, v := range repl {
		path = strings.ReplaceAll(path, k, v)
	}
	return path
}

// TestRoleMatrix calls every registered route anonymously, with a malformed
// token and with each role, checking authentication and role enforcement
// precede any handler logic.
func TestRoleMatrix(t *testing.T) {
	h := newHarness(t)
	tokens := map[string]string{contract.RoleAdmin: h.adminToken}
	tokens[contract.RoleProducer] = h.createPrincipal("gw-producer", contract.RoleProducer, "demo-web", "gw-1").Token
	tokens[contract.RoleExecutor] = h.createPrincipal("gw-executor", contract.RoleExecutor, "demo-web", "").Token
	tokens[contract.RoleReader] = h.createPrincipal("reader", contract.RoleReader, "", "").Token
	tokens[contract.RoleDefender] = h.createPrincipal("defender", contract.RoleDefender, "", "").Token
	checked := 0
	for _, route := range contract.Routes {
		if !h.server.Registered(route.ID) && !route.Unavailable {
			continue
		}
		checked++
		path := fillPath(route.Path)
		for _, bad := range []string{"", "sst_dfn_" + strings.Repeat("x", 43), "not-a-token", "Basic abc"} {
			r := h.do(route.Method, path, bad, nil)
			if r.status != 401 || r.errorCode() != contract.ErrUnauthenticated {
				t.Errorf("%s with token %q: %d %s", route.ID, bad, r.status, r.body)
			}
		}
		for role, token := range tokens {
			r := h.do(route.Method, path, token, nil)
			allowed := roleAllowed(route, role)
			if !allowed && (r.status != 403 || r.errorCode() != contract.ErrForbiddenRole) {
				t.Errorf("%s as %s: want forbidden_role, got %d %s", route.ID, role, r.status, r.body)
			}
			if allowed && (r.status == 401 || r.errorCode() == contract.ErrForbiddenRole) {
				t.Errorf("%s as %s: allowed role rejected: %d %s", route.ID, role, r.status, r.body)
			}
			if allowed && route.Unavailable && (r.status != 501 || r.errorCode() != contract.ErrCapabilityUnavailable) {
				t.Errorf("%s unavailable route returned %d %s", route.ID, r.status, r.body)
			}
		}
	}
	if checked < 10 {
		t.Fatalf("only %d routes registered", checked)
	}
	for _, token := range tokens {
		if strings.Contains(h.logs.String(), token) {
			t.Fatal("a bearer token appears in logs")
		}
	}
}

func TestStandingGrantLifecycleAndScope(t *testing.T) {
	h := newHarness(t)
	defender := h.createPrincipal("defender", contract.RoleDefender, "", "")
	reader := h.createPrincipal("reader", contract.RoleReader, "", "")
	g := h.grant(contract.GrantSpec{Principal: defender.Principal.PrincipalID, Targets: []string{"demo-web"}, Capabilities: []string{contract.CapRequestDeny, contract.CapAssessmentSubmit}, Modes: []string{contract.ModeEnforce}, Constraints: defaultConstraints()})
	if g.Revision != 1 || g.Status != "active" {
		t.Fatalf("grant = %+v", g)
	}
	var who contract.Whoami
	h.do("GET", "/v1/whoami", defender.Token, nil).decode(t, &who)
	if len(who.Grants) != 1 || who.Grants[0].GrantID != g.GrantID {
		t.Fatalf("whoami grants = %+v", who.Grants)
	}
	// A standing grant authorizes repeated in-scope checks without change.
	for i := 0; i < 5; i++ {
		h.store.View(func(tx *store.Tx) error {
			scope, _ := auth.LoadScope(tx, defender.Principal, h.clock.Now())
			if _, err := scope.RequireCapability("demo-web", contract.CapRequestDeny); err != nil {
				t.Fatalf("check %d: %v", i, err)
			}
			if _, err := scope.RequireCapability("other-web", contract.CapRequestDeny); err == nil {
				t.Fatal("cross-target authority")
			}
			if _, err := scope.RequireCapability("demo-web", contract.CapRawRead); err == nil {
				t.Fatal("raw read implied by projected grant")
			}
			return nil
		})
	}
	// Grantees cannot reach admin routes or widen their own grant.
	if r := h.do("POST", "/v1/admin/grants", defender.Token, contract.GrantSpec{}); r.status != 403 {
		t.Fatalf("defender reached admin grants: %d", r.status)
	}
	if r := h.do("POST", "/v1/admin/grants/"+g.GrantID+"/revisions", defender.Token, contract.GrantSpec{}); r.status != 403 {
		t.Fatalf("defender revised its grant: %d", r.status)
	}
	// Reader principals cannot receive action authority.
	bad := contract.GrantSpec{Principal: reader.Principal.PrincipalID, Targets: []string{"demo-web"}, Capabilities: []string{contract.CapRequestDeny}, Modes: []string{contract.ModeEnforce}, Constraints: defaultConstraints()}
	if r := h.do("POST", "/v1/admin/grants", h.adminToken, bad); r.status != 400 {
		t.Fatalf("reader got action capability: %d %s", r.status, r.body)
	}
	// Grants on producer/executor principals are rejected.
	producer := h.createPrincipal("gw", contract.RoleProducer, "demo-web", "gw-1")
	bad.Principal = producer.Principal.PrincipalID
	if r := h.do("POST", "/v1/admin/grants", h.adminToken, bad); r.status != 400 {
		t.Fatalf("producer got a grant: %d", r.status)
	}
	// listGrants shows only the caller's grants.
	var mine contract.GrantList
	h.do("GET", "/v1/grants", reader.Token, nil).decode(t, &mine)
	if len(mine.Grants) != 0 {
		t.Fatal("reader sees another principal's grant")
	}
	// Revision supersedes; revocation removes scope.
	spec := g.GrantSpec
	spec.Targets = []string{"demo-web", "other-web"}
	r := h.do("POST", "/v1/admin/grants/"+g.GrantID+"/revisions", h.adminToken, spec)
	var g2 contract.Grant
	r.decode(t, &g2)
	if r.status != 201 || g2.Revision != 2 {
		t.Fatalf("revision: %d %s", r.status, r.body)
	}
	h.store.View(func(tx *store.Tx) error {
		if _, err := auth.ResolveGrant(tx, defender.Principal, g.GrantID, 1, h.clock.Now()); codeOf(err) != contract.ErrGrantMismatch {
			t.Fatalf("superseded revision: %v", err)
		}
		if _, err := auth.ResolveGrant(tx, defender.Principal, g.GrantID, 2, h.clock.Now()); err != nil {
			t.Fatalf("current revision: %v", err)
		}
		if _, err := auth.ResolveGrant(tx, reader.Principal, g.GrantID, 2, h.clock.Now()); codeOf(err) != contract.ErrNoGrant {
			t.Fatalf("foreign grant: %v", err)
		}
		if _, err := auth.ResolveGrant(tx, defender.Principal, contract.NewID("gr"), 1, h.clock.Now()); codeOf(err) != contract.ErrNoGrant {
			t.Fatalf("forged grant: %v", err)
		}
		return nil
	})
	if r := h.do("POST", "/v1/admin/grants/"+g.GrantID+"/revoke", h.adminToken, contract.RevokeRequest{Reason: "test"}); r.status != 200 {
		t.Fatalf("revoke: %d %s", r.status, r.body)
	}
	h.restart()
	h.do("GET", "/v1/whoami", defender.Token, nil).decode(t, &who)
	if len(who.Grants) != 0 {
		t.Fatal("revoked grant still in scope after restart")
	}
	h.store.View(func(tx *store.Tx) error {
		if _, err := auth.ResolveGrant(tx, defender.Principal, g.GrantID, 2, h.clock.Now()); codeOf(err) != contract.ErrGrantRevoked {
			t.Fatalf("revoked grant after restart: %v", err)
		}
		return nil
	})
}

func codeOf(err error) contract.ErrorCode {
	if apiErr, ok := err.(*contract.APIError); ok {
		return apiErr.Code
	}
	return ""
}

func TestGrantValidityWindow(t *testing.T) {
	h := newHarness(t)
	defender := h.createPrincipal("defender", contract.RoleDefender, "", "")
	until := h.clock.Now().Add(time.Hour)
	g := h.grant(contract.GrantSpec{Principal: defender.Principal.PrincipalID, Targets: []string{"demo-web"}, ValidUntil: &until, Constraints: defaultConstraints()})
	var who contract.Whoami
	h.do("GET", "/v1/whoami", defender.Token, nil).decode(t, &who)
	if len(who.Grants) != 1 {
		t.Fatal("grant not effective")
	}
	h.clock.Advance(2 * time.Hour)
	h.do("GET", "/v1/whoami", defender.Token, nil).decode(t, &who)
	if len(who.Grants) != 0 {
		t.Fatal("expired grant still effective")
	}
	h.store.View(func(tx *store.Tx) error {
		if _, err := auth.ResolveGrant(tx, defender.Principal, g.GrantID, 1, h.clock.Now()); codeOf(err) != contract.ErrGrantExpired {
			t.Fatalf("expired grant: %v", err)
		}
		return nil
	})
}

func TestCredentialRotationAndRevocationSurviveRestart(t *testing.T) {
	h := newHarness(t)
	issued := h.createPrincipal("defender", contract.RoleDefender, "", "")
	if r := h.do("GET", "/v1/whoami", issued.Token, nil); r.status != 200 {
		t.Fatalf("new token rejected: %d", r.status)
	}
	if !strings.HasPrefix(issued.Token, "sst_dfn_") || !strings.HasPrefix(issued.Principal.TokenHint, "sst_dfn_") || strings.Contains(issued.Principal.TokenHint, issued.Token[8:20]) {
		t.Fatalf("token/hint format: %s %s", issued.Token, issued.Principal.TokenHint)
	}
	r := h.do("POST", "/v1/admin/principals/"+issued.Principal.PrincipalID+"/rotate", h.adminToken, nil)
	var rotated contract.IssuedCredential
	r.decode(t, &rotated)
	if r.status != 200 || rotated.Token == issued.Token || rotated.Principal.Credential != 2 {
		t.Fatalf("rotate: %d %s", r.status, r.body)
	}
	if r := h.do("GET", "/v1/whoami", issued.Token, nil); r.status != 401 {
		t.Fatal("old token works after rotation")
	}
	h.restart()
	if r := h.do("GET", "/v1/whoami", issued.Token, nil); r.status != 401 {
		t.Fatal("old token works after rotation and restart")
	}
	if r := h.do("GET", "/v1/whoami", rotated.Token, nil); r.status != 200 {
		t.Fatal("rotated token rejected after restart")
	}
	if r := h.do("POST", "/v1/admin/principals/"+issued.Principal.PrincipalID+"/revoke", h.adminToken, contract.RevokeRequest{Reason: "test"}); r.status != 200 {
		t.Fatalf("revoke: %d", r.status)
	}
	h.restart()
	revoked := h.do("GET", "/v1/whoami", rotated.Token, nil)
	unknown := h.do("GET", "/v1/whoami", "sst_dfn_"+strings.Repeat("A", 43), nil)
	if revoked.status != 401 || unknown.status != 401 {
		t.Fatal("revoked token accepted after restart")
	}
	// Revoked and never-issued tokens are indistinguishable to the client.
	if strings.ReplaceAll(string(revoked.body), revoked.header.Get("X-Request-Id"), "") != strings.ReplaceAll(string(unknown.body), unknown.header.Get("X-Request-Id"), "") {
		t.Fatalf("revoked vs unknown responses differ:\n%s\n%s", revoked.body, unknown.body)
	}
	if strings.Contains(string(revoked.body), rotated.Token) {
		t.Fatal("error echoes the token")
	}
	// The admin credential is not rotatable or revocable through the API.
	var list contract.PrincipalList
	h.do("GET", "/v1/admin/principals", h.adminToken, nil).decode(t, &list)
	for _, p := range list.Principals {
		if p.Role == contract.RoleAdmin {
			if r := h.do("POST", "/v1/admin/principals/"+p.PrincipalID+"/revoke", h.adminToken, contract.RevokeRequest{Reason: "x"}); r.status != 409 {
				t.Fatalf("admin revoke through API: %d", r.status)
			}
		}
	}
	if strings.Contains(h.logs.String(), rotated.Token) || strings.Contains(h.logs.String(), h.adminToken) {
		t.Fatal("tokens leaked into logs")
	}
}

func TestAdminBootstrapAndLocalRecovery(t *testing.T) {
	h := newHarness(t)
	if _, err := h.auth.BootstrapAdmin(auth.TokenDigest(h.adminToken), false); err != nil {
		t.Fatalf("idempotent bootstrap: %v", err)
	}
	other, _ := auth.NewToken(contract.RoleAdmin)
	if _, err := h.auth.BootstrapAdmin(auth.TokenDigest(other), false); err != auth.ErrBootstrapMismatch {
		t.Fatalf("mismatched bootstrap: %v", err)
	}
	if _, err := h.auth.BootstrapAdmin(auth.TokenDigest(other), true); err != nil {
		t.Fatal(err)
	}
	if r := h.do("GET", "/v1/whoami", h.adminToken, nil); r.status != 401 {
		t.Fatal("old admin token works after recovery")
	}
	if r := h.do("GET", "/v1/whoami", other, nil); r.status != 200 {
		t.Fatal("recovered admin token rejected")
	}
}

func TestAdminRestrictedToLoopbackAndJSONErrors(t *testing.T) {
	h := newHarness(t)
	h.remoteAddr = "192.0.2.50:4444"
	if r := h.do("GET", "/v1/admin/principals", h.adminToken, nil); r.status != 403 || r.errorCode() != contract.ErrForbiddenRole {
		t.Fatalf("non-loopback admin: %d %s", r.status, r.body)
	}
	h.remoteAddr = ""
	if r := h.do("GET", "/v1/nope", h.adminToken, nil); r.status != 404 || r.errorCode() != contract.ErrNotFound {
		t.Fatalf("unknown route: %d %s", r.status, r.body)
	}
	if r := h.do("DELETE", "/v1/whoami", h.adminToken, nil); r.status != 405 || r.errorCode() != contract.ErrMethodNotAllowed {
		t.Fatalf("wrong method: %d %s", r.status, r.body)
	}
	if r := h.do("POST", "/v1/admin/principals", h.adminToken, `{"name":"x","role":"admin"}`); r.status != 400 || r.errorCode() != contract.ErrSchemaViolation {
		t.Fatalf("admin role creation: %d %s", r.status, r.body)
	}
	if r := h.do("POST", "/v1/admin/principals", h.adminToken, `{"name":"x","role":"reader","sudo":true}`); r.status != 400 {
		t.Fatalf("unknown field: %d", r.status)
	}
	r := h.do("POST", "/v1/admin/principals", h.adminToken, `{"name":"../../x","role":"reader"}`)
	if r.status != 400 || strings.Contains(string(r.body), "../../x") {
		t.Fatalf("unsafe name: %d %s", r.status, r.body)
	}
	if r := h.do("POST", "/v1/admin/principals", h.adminToken, contract.CreatePrincipalRequest{Name: "dup", Role: contract.RoleReader}); r.status != 201 {
		t.Fatal("create")
	}
	if r := h.do("POST", "/v1/admin/principals", h.adminToken, contract.CreatePrincipalRequest{Name: "dup", Role: contract.RoleReader}); r.status != 409 {
		t.Fatalf("duplicate name: %d", r.status)
	}
	var audit contract.AuditPage
	h.do("GET", "/v1/admin/audit?limit=500", h.adminToken, nil).decode(t, &audit)
	denied := 0
	for _, e := range audit.Entries {
		if e.Outcome == "denied" {
			denied++
		}
	}
	if denied == 0 {
		t.Fatal("denied admin attempt not audited")
	}
}

func TestErrorAndCapabilityResponsesMatchSchemas(t *testing.T) {
	h := newHarness(t)
	reader := h.createPrincipal("reader", contract.RoleReader, "", "")
	r := h.do("GET", "/v1/capabilities", reader.Token, nil)
	var caps contract.Capabilities
	r.decode(t, &caps)
	if v := contract.ValidateDocument(caps); len(v) > 0 {
		t.Fatalf("capabilities violate schema: %v", v)
	}
	var e contract.ErrorBody
	h.do("GET", "/v1/whoami", "", nil).decode(t, &e)
	if v := contract.ValidateDocument(e); len(v) > 0 {
		t.Fatalf("error body violates schema: %v", v)
	}
	var who contract.Whoami
	h.do("GET", "/v1/whoami", reader.Token, nil).decode(t, &who)
	if v := contract.ValidateDocument(who); len(v) > 0 {
		t.Fatalf("whoami violates schema: %v", v)
	}
}
