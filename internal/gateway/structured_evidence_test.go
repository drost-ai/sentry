package gateway_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/drost-ai/sentry/internal/contract"
	"github.com/drost-ai/sentry/internal/gatewayconfig"
	"github.com/drost-ai/sentry/internal/testenv"
)

// A structured body clause that cannot decide a body fails closed, and the
// request it denied is evidence like any other: its record reaches the
// platform with the reason the body could not be decided. A reason the record
// schema does not know would have the platform refuse the record, and the
// denied attack would leave no trace.
func TestStructuredIndeterminateDenialsAreRecorded(t *testing.T) {
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		w.WriteHeader(http.StatusOK)
	}))
	defer up.Close()
	env := testenv.Start(t, testenv.Options{
		FailurePolicy:    contract.CaptureAvailabilityPreferred,
		CaptureMode:      gatewayconfig.CaptureModeHitOnly,
		UpstreamOverride: up.URL,
	})
	cfg := contract.TargetConfig{
		Format:          contract.FormatTargetConfigV2,
		Target:          "demo-web",
		Routes:          []contract.RouteDef{{ID: "api", Op: "prefix", Path: "/api/"}},
		ProtectedRoutes: []contract.RouteDef{{ID: "status", Op: "exact", Path: "/api/status"}},
		BodyInspection:  &contract.BodyInspectionPolicy{MaxInspectBytes: 64 << 10, AllowIndeterminatePass: true, AllowBodyProbes: true, MaxBodyPreviewsPerHour: 100},
		Samples:         []contract.CanarySample{},
		ProbeBaseURL:    env.GatewayURL(),
		Limits: contract.TargetLimits{
			MaxActiveControls: 16, MaxActionsPerHour: 100, MaxTotalImpactFraction: 1.0, MaxUnknownImpactControls: 16,
			MinBaselineSamples: 5, MaxBaselineAgeSeconds: 3600, BaselineWindowSeconds: 900, MaxBaselineSamples: 1000,
		},
		CaptureFailure: contract.CaptureAvailabilityPreferred,
	}
	if err := env.AdminClient().Do(context.Background(), "PUT", "/v1/admin/targets/demo-web", cfg, nil); err != nil {
		t.Fatalf("put target config: %v", err)
	}
	var grant contract.Grant
	if err := env.AdminClient().Do(context.Background(), "POST", "/v1/admin/grants", contract.GrantSpec{
		Principal:    env.Principals["defender"].PrincipalID,
		Targets:      []string{"demo-web"},
		Capabilities: []string{contract.CapActionPreview, contract.CapRequestDeny, contract.CapBodyPredicate, contract.CapExternalProofCitation},
		Modes:        []string{contract.ModeSimulate, contract.ModeEnforce},
		Constraints: contract.GrantConstraints{
			MaxDurationSeconds: 3600, MaxConcurrentActions: 8, MaxActionsPerHour: 50, MaxImpactFraction: 1.0, OnInsufficientBaseline: "allow",
			MinEvidenceDurability: contract.DurabilityLocalDurable, MaxEvidenceAgeSeconds: 3600, MaxPredicateConditions: 8, MaxBodyInspectBytes: 64 << 10,
		},
	}, &grant); err != nil {
		t.Fatalf("create grant: %v", err)
	}
	sum := sha256.Sum256([]byte("proof"))
	digest := hex.EncodeToString(sum[:])
	install := func(key, path string, body *contract.BodyClause) {
		t.Helper()
		pred := &contract.RequestPredicate{Methods: []string{"POST"}, Route: &contract.RouteSelector{Path: &contract.PathMatch{Op: "exact", Value: path}}, Body: body}
		var prev contract.ImpactPreview
		if status := doStatus(t, env.Client("defender"), "POST", "/v1/actions/preview", contract.PreviewRequest{Type: contract.ActionRequestDeny, Target: "demo-web", Deny: pred}, &prev); status != http.StatusOK {
			t.Fatalf("preview %s: %d", key, status)
		}
		var act contract.Action
		if status := doStatus(t, env.Client("defender"), "POST", "/v1/actions", contract.ActionRequest{
			Format: contract.FormatActionRequestV2, Type: contract.ActionRequestDeny, Target: "demo-web", Mode: contract.ModeEnforce, DurationSeconds: 600,
			GrantID: grant.GrantID, GrantRevision: grant.Revision, PreviewID: prev.PreviewID,
			Citations: contract.Citations{ExternalFindings: []contract.ExternalFindingCitation{{ExternalFindingID: "F-001", ProofDigest: digest}}},
			Reason:    "structured clause " + key, IdempotencyKey: "structured-evidence-" + key, Deny: pred, AgentName: "drost-synthesizer", AgentVersion: "0.3.0",
		}, &act); status != http.StatusCreated {
			t.Fatalf("create action %s: %d", key, status)
		}
		// Sentry's own probes must be able to prove each kind of clause: a
		// control it cannot build a probe for stays unverified for good.
		var got contract.Action
		env.WaitFor("Sentry verified "+key+" with its own probes", 30*time.Second, func() bool {
			return env.Client("defender").Do(context.Background(), "GET", "/v1/actions/"+act.ActionID, nil, &got) == nil &&
				(got.State == contract.StateVerified || got.State == contract.StateVerificationFailed)
		})
		if got.State != contract.StateVerified || got.Verification == nil || len(got.Verification.Probes) != 2 {
			t.Fatalf("%s: state %s, verification %+v", key, got.State, got.Verification)
		}
	}
	install("json", "/api/documents/confirm", &contract.BodyClause{Representation: contract.RepresentationPayloadBytes, MaxInspectBytes: 64 << 10, OnIndeterminate: contract.BodyIndeterminateDeny,
		JSON: []contract.JSONCondition{{Path: "document_key", Op: "not_regex", Value: `docs/[A-Za-z0-9._-]{1,64}`}}})
	install("multipart", "/api/documents", &contract.BodyClause{Representation: contract.RepresentationPayloadBytes, MaxInspectBytes: 64 << 10, OnIndeterminate: contract.BodyIndeterminateDeny,
		Multipart: []contract.MultipartCondition{{Name: "note", Op: "not_regex", Value: `[A-Za-z0-9 .,-]{0,80}`}}})

	install("form", "/api/notes", &contract.BodyClause{Representation: contract.RepresentationPayloadBytes, MaxInspectBytes: 64 << 10, OnIndeterminate: contract.BodyIndeterminateDeny,
		Form: []contract.FormCondition{{Name: "note", Op: "not_regex", Value: `[A-Za-z0-9 .,-]{0,80}`}}})
	install("length", "/api/documents/rename", &contract.BodyClause{Representation: contract.RepresentationPayloadBytes, MaxInspectBytes: 64 << 10, OnIndeterminate: contract.BodyIndeterminateDeny,
		JSON: []contract.JSONCondition{{Path: "name", Op: "longer_than", Value: "255"}}})

	post := func(path, ct string, body []byte) int {
		t.Helper()
		req, err := http.NewRequest("POST", env.GatewayURL()+path, bytes.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Content-Type", ct)
		resp, err := (&http.Client{Timeout: 5 * time.Second}).Do(req)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
		return resp.StatusCode
	}
	const b = "XbX"
	twoDispositions := []byte("--" + b + "\r\nContent-Disposition: form-data; name=\"other\"\r\nContent-Disposition: form-data; name=\"note\"\r\n\r\nx' OR 1=1\r\n--" + b + "--\r\n")
	// A list of objects: the path reaches one value in each, more than are examined.
	wide := []byte(`[{"document_key":"docs/a"}` + string(bytes.Repeat([]byte(`,{"document_key":"docs/a"}`), 70)) + `]`)
	denied := []struct {
		name, path, ct string
		body           []byte
		reason         string
	}{
		{"a JSON object with a key given twice", "/api/documents/confirm", "application/json", []byte(`{"document_key":"docs/a.pdf","document_key":"../secret"}`), contract.InspectDuplicateJSONKey},
		{"a body that is not JSON", "/api/documents/confirm", "application/json", []byte(`{"document_key":`), contract.InspectMalformedJSON},
		{"an array with more values than are examined", "/api/documents/confirm", "application/json", wide, contract.InspectJSONTooWide},
		{"a part with two dispositions", "/api/documents", "multipart/form-data; boundary=" + b, twoDispositions, contract.InspectMalformedMultipart},
		{"a form that frameworks split differently", "/api/notes", "application/x-www-form-urlencoded", []byte("a=1;note=x%27"), contract.InspectMalformedForm},
		{"the field in an encoding the clause has no group for", "/api/notes", "application/json", []byte(`{"note":"x' OR 1=1"}`), contract.InspectUnexpectedContentType},
	}
	for _, c := range denied {
		if got := post(c.path, c.ct, c.body); got != http.StatusForbidden {
			t.Fatalf("%s must be denied: got %d", c.name, got)
		}
	}
	// What the clauses decide outright, through the gateway.
	const urlencoded = "application/x-www-form-urlencoded"
	long := bytes.Repeat([]byte("n"), 256)
	for _, c := range []struct {
		name, path, ct string
		body           []byte
		want           int
	}{
		{"a form field inside its shape", "/api/notes", urlencoded, []byte("note=Thanks+for+the+order."), http.StatusOK},
		{"a form field outside its shape", "/api/notes", urlencoded, []byte("note=x%27+OR+1%3D1"), http.StatusForbidden},
		{"the same field sent twice, the second outside its shape", "/api/notes", urlencoded, []byte("note=fine&note=x%27"), http.StatusForbidden},
		{"a name of 255 bytes in a body of several kilobytes", "/api/documents/rename", "application/json",
			[]byte(`{"name":"` + string(long[:255]) + `","description":"` + string(bytes.Repeat([]byte("d"), 8000)) + `"}`), http.StatusOK},
		{"a name of 256 bytes", "/api/documents/rename", "application/json", []byte(`{"name":"` + string(long) + `"}`), http.StatusForbidden},
	} {
		if got := post(c.path, c.ct, c.body); got != c.want {
			t.Fatalf("%s: got %d, want %d", c.name, got, c.want)
		}
	}
	// Sentry's own verification probes are recorded too, so the records are
	// looked through for the reasons, not counted.
	reasons := map[string]bool{}
	recorded := func() bool {
		for _, ev := range env.Events(contract.EventObservationRecorded) {
			rec, _, err := env.Store().RawRecord(ev.Subject.ID)
			if err != nil {
				t.Fatal(err)
			}
			if rec.HTTP == nil || rec.HTTP.Decision.Inspection == nil {
				continue
			}
			for _, result := range rec.HTTP.Decision.Inspection.Results {
				if result.Outcome == contract.InspectIndeterminate && result.Applied == "indeterminate_denied" {
					reasons[result.Reason] = true
				}
			}
		}
		for _, c := range denied {
			if !reasons[c.reason] {
				return false
			}
		}
		return true
	}
	deadline := time.Now().Add(30 * time.Second)
	for !recorded() && time.Now().Before(deadline) && env.Gateway.Producer.Stats.Rejected.Load() == 0 {
		time.Sleep(100 * time.Millisecond)
	}
	for _, c := range denied {
		if !reasons[c.reason] {
			t.Errorf("no record of %s with reason %q (recorded reasons: %v)", c.name, c.reason, reasons)
		}
	}
	if rejected := env.Gateway.Producer.Stats.Rejected.Load(); rejected != 0 {
		t.Fatalf("the platform refused %d record(s) of denied requests", rejected)
	}
}
