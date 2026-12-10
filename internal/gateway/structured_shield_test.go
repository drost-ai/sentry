package gateway_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/drost-ai/sentry/internal/contract"
	"github.com/drost-ai/sentry/internal/gateway"
	"github.com/drost-ai/sentry/internal/gatewayconfig"
	"github.com/drost-ai/sentry/internal/testenv"
)

func TestStructuredMultipartJSONAllowlistsAndFieldShapesLive(t *testing.T) {
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"ok":true,"n":` + string(rune('0'+len(body)%10)) + `}`))
	}))
	defer up.Close()

	env := testenv.Start(t, testenv.Options{
		FailurePolicy:    contract.CaptureAvailabilityPreferred,
		CaptureMode:      gatewayconfig.CaptureModeHitOnly,
		UpstreamOverride: up.URL,
	})
	cfg := contract.TargetConfig{
		Format: contract.FormatTargetConfigV2,
		Target: "demo-web",
		Routes: []contract.RouteDef{
			{ID: "api", Op: "prefix", Path: "/api/"},
		},
		ProtectedRoutes: []contract.RouteDef{
			{ID: "status", Op: "exact", Path: "/api/status"},
		},
		BodyInspection: &contract.BodyInspectionPolicy{
			MaxInspectBytes:        64 << 10,
			AllowIndeterminatePass: true,
			AllowBodyProbes:        true,
			MaxBodyPreviewsPerHour: 100,
		},
		Samples:      []contract.CanarySample{},
		ProbeBaseURL: env.GatewayURL(),
		Limits: contract.TargetLimits{
			MaxActiveControls:        16,
			MaxActionsPerHour:        100,
			MaxTotalImpactFraction:   1.0,
			MaxUnknownImpactControls: 16,
			MinBaselineSamples:       5,
			MaxBaselineAgeSeconds:    3600,
			BaselineWindowSeconds:    900,
			MaxBaselineSamples:       1000,
		},
		CaptureFailure: contract.CaptureAvailabilityPreferred,
	}
	if err := env.AdminClient().Do(context.Background(), "PUT", "/v1/admin/targets/demo-web", cfg, nil); err != nil {
		t.Fatalf("put target config: %v", err)
	}

	const boundary = "----LiveTestBoundary55"
	mpCT := "multipart/form-data; boundary=" + boundary
	pngMagic := []byte{0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 0x00, 0xff}
	makeMultipart := func(caption string) []byte {
		var b bytes.Buffer
		b.WriteString("--" + boundary + "\r\nContent-Disposition: form-data; name=\"photo\"; filename=\"a.png\"\r\nContent-Type: image/png\r\n\r\n")
		b.Write(pngMagic)
		b.WriteString("\r\n--" + boundary + "\r\nContent-Disposition: form-data; name=\"caption\"\r\n\r\n" + caption + "\r\n--" + boundary + "--\r\n")
		return b.Bytes()
	}

	client := &http.Client{Timeout: 5 * time.Second}
	doReq := func(method, path, ct string, body []byte) *http.Response {
		req, err := http.NewRequest(method, env.GatewayURL()+path, bytes.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		if ct != "" {
			req.Header.Set("Content-Type", ct)
		}
		resp, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
		return resp
	}

	// 1. Send baseline traffic across query, binary multipart, and JSON; verify field_shapes!
	if r := doReq("GET", "/api/items?sort=created_at", "", nil); r.StatusCode != 200 {
		t.Fatalf("GET /api/items: %d", r.StatusCode)
	}
	if r := doReq("POST", "/api/studio/photos", mpCT, makeMultipart("O'Connor beach sunset")); r.StatusCode != 200 {
		t.Fatalf("POST /api/studio/photos: %d", r.StatusCode)
	}
	if r := doReq("POST", "/api/photos/confirm", "application/json", []byte(`{"storage_key":"uploads/pic_01.png"}`)); r.StatusCode != 200 {
		t.Fatalf("POST /api/photos/confirm: %d", r.StatusCode)
	}

	// Create defender grant so defender can inspect route shapes and install structured shields.
	var grant contract.Grant
	if err := env.AdminClient().Do(context.Background(), "POST", "/v1/admin/grants", contract.GrantSpec{
		Principal: env.Principals["defender"].PrincipalID,
		Targets:   []string{"demo-web"},
		Capabilities: []string{
			contract.CapActionPreview,
			contract.CapRequestDeny,
			contract.CapBodyPredicate,
			contract.CapExternalProofCitation,
		},
		Modes: []string{contract.ModeSimulate, contract.ModeEnforce},
		Constraints: contract.GrantConstraints{
			MaxDurationSeconds:     3600,
			MaxConcurrentActions:   8,
			MaxActionsPerHour:      50,
			MaxImpactFraction:      1.0,
			OnInsufficientBaseline: "allow",
			MinEvidenceDurability:  contract.DurabilityLocalDurable,
			MaxEvidenceAgeSeconds:  3600,
			MaxPredicateConditions: 8,
			MaxBodyInspectBytes:    64 << 10,
		},
	}, &grant); err != nil {
		t.Fatalf("create grant: %v", err)
	}

	snap := gateway.AggregateRouteShapes("demo-web", env.Gateway.Capture.RecentShapes(128))
	if err := env.Gateway.Executor.ReportRouteShapes(context.Background(), snap); err != nil {
		t.Fatalf("ReportRouteShapes: %v", err)
	}
	var gotSnap contract.RouteShapeSnapshot
	if err := env.Client("defender").Do(context.Background(), "GET", "/v1/targets/demo-web/route-shapes", nil, &gotSnap); err != nil {
		t.Fatalf("GetRouteShapes: %v", err)
	}
	shapeMap := map[string]contract.FieldShapeSummary{}
	for _, rt := range gotSnap.Routes {
		for _, fs := range rt.FieldShapes {
			shapeMap[rt.CanonicalPath+":"+fs.Location+":"+fs.Name] = fs
		}
	}
	if s := shapeMap["/api/items:query:sort"]; s.Seen != 1 || s.Identifier != 1 {
		t.Fatalf("expected query:sort identifier=1, got %+v", s)
	}
	if s := shapeMap["/api/studio/photos:multipart:photo"]; s.Seen != 1 || s.NonUTF8 != 1 {
		t.Fatalf("expected multipart:photo non_utf8=1, got %+v", s)
	}
	if s := shapeMap["/api/studio/photos:multipart:caption"]; s.Seen != 1 || s.HasSpace != 1 || s.HasQuotesMeta != 1 {
		t.Fatalf("expected multipart:caption has_space=1 has_quotes_meta=1, got %+v", s)
	}
	if s := shapeMap["/api/photos/confirm:json:storage_key"]; s.Seen != 1 || s.PathLike != 1 {
		t.Fatalf("expected json:storage_key path_like=1, got %+v", s)
	}

	// 2. Install 3 structured shields:
	//    (a) query not_regex on /api/items?sort
	//    (b) body.multipart on /api/studio/photos caption (with on_indeterminate: deny!)
	//    (c) body.json not_regex on /api/photos/confirm storage_key (with on_indeterminate: deny!)
	sum := sha256.Sum256([]byte("proof"))
	digest := hex.EncodeToString(sum[:])

	install := func(key string, pred *contract.RequestPredicate) contract.Action {
		var prev contract.ImpactPreview
		if status := doStatus(t, env.Client("defender"), "POST", "/v1/actions/preview", contract.PreviewRequest{
			Type: contract.ActionRequestDeny, Target: "demo-web", Deny: pred,
		}, &prev); status != http.StatusOK {
			t.Fatalf("preview %s: %d", key, status)
		}
		revBefore := env.Gateway.Executor.Stats.LastAppliedRev.Load()
		var act contract.Action
		if status := doStatus(t, env.Client("defender"), "POST", "/v1/actions", contract.ActionRequest{
			Format:          contract.FormatActionRequestV2,
			Type:            contract.ActionRequestDeny,
			Target:          "demo-web",
			Mode:            contract.ModeEnforce,
			DurationSeconds: 600,
			GrantID:         grant.GrantID,
			GrantRevision:   grant.Revision,
			PreviewID:       prev.PreviewID,
			Citations: contract.Citations{
				ExternalFindings: []contract.ExternalFindingCitation{{ExternalFindingID: "F-001", ProofDigest: digest}},
			},
			Reason:         "Structured shield " + key,
			IdempotencyKey: "structured-" + key,
			Deny:           pred,
			AgentName:      "drost-synthesizer",
			AgentVersion:   "0.3.0",
		}, &act); status != http.StatusCreated {
			t.Fatalf("create action %s: %d", key, status)
		}
		waitPolicyRev(t, env, revBefore+1)
		return act
	}

	install("sort-allowlist", &contract.RequestPredicate{
		Methods: []string{"GET"},
		Route:   &contract.RouteSelector{Path: &contract.PathMatch{Op: "exact", Value: "/api/items"}},
		Query:   []contract.FieldCondition{{Name: "sort", Op: "not_regex", Value: `[a-z_]{1,16}`}},
	})
	install("multipart-caption", &contract.RequestPredicate{
		Methods: []string{"POST"},
		Route:   &contract.RouteSelector{Path: &contract.PathMatch{Op: "exact", Value: "/api/studio/photos"}},
		Body: &contract.BodyClause{
			Representation:  contract.RepresentationPayloadBytes,
			MaxInspectBytes: 64 << 10,
			OnIndeterminate: contract.BodyIndeterminateDeny,
			Multipart: []contract.MultipartCondition{
				{Name: "caption", Op: "regex", Value: `(?i)\b(insert\s+into|union\s+select|update\s+studio_)\b`},
			},
		},
	})
	install("json-storage-key", &contract.RequestPredicate{
		Methods: []string{"POST"},
		Route:   &contract.RouteSelector{Path: &contract.PathMatch{Op: "exact", Value: "/api/photos/confirm"}},
		Body: &contract.BodyClause{
			Representation:  contract.RepresentationPayloadBytes,
			MaxInspectBytes: 64 << 10,
			OnIndeterminate: contract.BodyIndeterminateDeny,
			JSON: []contract.JSONCondition{
				{Path: "storage_key", Op: "not_regex", Value: `uploads/[A-Za-z0-9._-]{1,64}`},
			},
		},
	})

	// Verify query allowlist: valid & omitted pass, repeated param pollution denied 403!
	if r := doReq("GET", "/api/items", "", nil); r.StatusCode != 200 {
		t.Fatalf("omitted sort should pass: %d", r.StatusCode)
	}
	if r := doReq("GET", "/api/items?sort=created_at", "", nil); r.StatusCode != 200 {
		t.Fatalf("valid sort should pass: %d", r.StatusCode)
	}
	if r := doReq("GET", "/api/items?sort=created_at&sort=1%3BDROP", "", nil); r.StatusCode != 403 || !strings.HasPrefix(r.Header.Get("Sentry-Decision"), "deny") {
		t.Fatalf("polluted sort must be 403 denied by sentry: status=%d decision=%q", r.StatusCode, r.Header.Get("Sentry-Decision"))
	}

	// Verify binary PNG multipart upload: benign passes 200 even under on_indeterminate=deny, exploit denied 403!
	if r := doReq("POST", "/api/studio/photos", mpCT, makeMultipart("O'Connor beach sunset")); r.StatusCode != 200 {
		t.Fatalf("benign binary PNG multipart upload must pass 200: %d", r.StatusCode)
	}
	if r := doReq("POST", "/api/studio/photos", mpCT, makeMultipart("x'); INSERT INTO studio_sessions VALUES ('1')--")); r.StatusCode != 403 || !strings.HasPrefix(r.Header.Get("Sentry-Decision"), "deny") {
		t.Fatalf("exploit binary PNG multipart upload must be 403 denied: status=%d decision=%q", r.StatusCode, r.Header.Get("Sentry-Decision"))
	}

	// Verify JSON allowlist + fail-closed duplicate-key ambiguity:
	if r := doReq("POST", "/api/photos/confirm", "application/json", []byte(`{"storage_key":"uploads/pic_01.png"}`)); r.StatusCode != 200 {
		t.Fatalf("benign storage_key must pass 200: %d", r.StatusCode)
	}
	if r := doReq("POST", "/api/photos/confirm", "application/json", []byte(`{"storage_key":"uploads/../secret"}`)); r.StatusCode != 403 {
		t.Fatalf("traversal storage_key must be 403 denied: %d", r.StatusCode)
	}
	if r := doReq("POST", "/api/photos/confirm", "application/json", []byte(`{"storage_key":"uploads/pic_01.png","storage_key":"../secret"}`)); r.StatusCode != 403 {
		t.Fatalf("duplicate-key JSON smuggle must fail closed 403: %d", r.StatusCode)
	}
}
