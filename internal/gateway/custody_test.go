package gateway_test

import (
	"bytes"
	"context"
	"encoding/json"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/drost-ai/sentry/internal/contract"
	"github.com/drost-ai/sentry/internal/gateway"
	"github.com/drost-ai/sentry/internal/gateway/producer"
	"github.com/drost-ai/sentry/internal/testenv"
)

// scanForMarkers reports every file under dir, and every log, containing a
// marker.
func scanForMarkers(t *testing.T, dir string, logs []string, markers ...string) []string {
	t.Helper()
	var hits []string
	filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return nil
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return nil
		}
		for _, m := range markers {
			if bytes.Contains(data, []byte(m)) {
				rel, _ := filepath.Rel(dir, path)
				hits = append(hits, rel+": "+m)
			}
		}
		return nil
	})
	for i, l := range logs {
		for _, m := range markers {
			if bytes.Contains([]byte(l), []byte(m)) {
				hits = append(hits, "log "+string(rune('0'+i))+": "+m)
			}
		}
	}
	return hits
}

// PF-12 LEAD-05: values a client or operator puts into actions and target
// configuration, and evidence-derived values resolved from opaque handles,
// stay encrypted at rest through authorization, compilation, gateway
// installation, verification probes, release and restart of both
// processes. Only safe metadata (IDs, states, timestamps, keyed digests)
// is stored in plaintext.
func TestActionAndPolicyValuesStayEncryptedAtRest(t *testing.T) {
	const (
		literal    = "synthetic-private-action-value-6ca1c6d7"
		privPath   = "/lead-review-private-path-token-6ca1c6d7"
		sampleVal  = "synthetic-operator-sample-secret-6ca1c6d7"
		reasonText = "synthetic-private-reason-6ca1c6d7"
	)
	e := enforcementEnv(t, testenv.Options{})
	cfg := e.targetConfig(t)
	cfg.Samples = append(cfg.Samples, contract.CanarySample{ID: "benign-client", Label: "benign", Method: "GET", Path: "/api/items/9", Headers: map[string][]string{"X-Client-Key": {sampleVal}}})
	if err := e.env.AdminClient().Do(context.Background(), "PUT", "/v1/admin/targets/demo-web", cfg, nil); err != nil {
		t.Fatal(err)
	}
	if got := e.targetConfig(t); len(got.Samples) != 1 || got.Samples[0].Headers["X-Client-Key"][0] != sampleVal {
		t.Fatalf("sample not returned to the admin: %+v", got.Samples)
	}

	// An observed request on a non-approved path: clients see only its handle.
	send(t, e.env, "GET", privPath, "priv-1", "X-Review-Flag", "1")
	priv, _ := finalTransaction(t, e.env, "priv-1")
	var feats contract.FeaturePage
	if code := e.defender(t, "POST", "/v1/request-features/query", contract.FeatureQuery{Target: "demo-web", EvidenceIDs: []string{priv}}, &feats); code != 200 || len(feats.Features) != 1 {
		t.Fatalf("features %d", code)
	}
	handlePred := &contract.RequestPredicate{Route: &contract.RouteSelector{PathHandle: feats.Features[0].Path.Handle}, Headers: []contract.FieldCondition{{Name: "x-review-flag", Op: "present"}}}
	byHandle := e.actWithReason(t, handlePred, reasonText)
	literalPred := &contract.RequestPredicate{Route: &contract.RouteSelector{RouteID: "search"}, Headers: []contract.FieldCondition{{Name: "x-review-secret", Op: "equals", Value: literal}}}
	byLiteral := e.actWithReason(t, literalPred, reasonText)
	e.waitState(t, byHandle.ActionID, contract.StateVerified)
	e.waitState(t, byLiteral.ActionID, contract.StateVerified)
	if r := send(t, e.env, "GET", privPath, "priv-2", "X-Review-Flag", "1"); r.StatusCode != 403 {
		t.Fatalf("handle-resolved deny not enforced: %d", r.StatusCode)
	}
	// The owner still reads its own request back.
	if got := e.action(t, byLiteral.ActionID); got.Request == nil || got.Request.Deny.Headers[0].Value != literal || got.Request.Reason != reasonText {
		t.Fatalf("owner view lost the request: %+v", got.Request)
	}
	if code := e.defender(t, "POST", "/v1/actions/"+byLiteral.ActionID+"/revoke", contract.RevokeRequest{Reason: "custody test"}, nil); code != 200 {
		t.Fatalf("revoke %d", code)
	}
	e.waitState(t, byLiteral.ActionID, contract.StateReverted)

	logs := []string{e.env.PlatformLogs.String(), e.env.GatewayLogs.String()}
	e.env.StopGateway()
	e.env.StopPlatform()
	e.env.StartPlatform()
	e.env.StartGateway()
	if r := send(t, e.env, "GET", privPath, "priv-3", "X-Review-Flag", "1"); r.StatusCode != 403 {
		t.Fatalf("handle-resolved deny lost across restart: %d", r.StatusCode)
	}
	if got := e.action(t, byHandle.ActionID); !contract.IsActiveState(got.State) {
		t.Fatalf("control after restart: %s", got.State)
	}
	logs = append(logs, e.env.PlatformLogs.String(), e.env.GatewayLogs.String())
	e.env.StopGateway()
	e.env.StopPlatform()
	if hits := scanForMarkers(t, e.env.Dir, logs, literal, privPath, sampleVal, reasonText); len(hits) > 0 {
		t.Fatalf("plaintext at rest: %v", hits)
	}
	if _, err := os.Stat(filepath.Join(e.env.Dir, "gateway-state", "policy-cache.sealed")); err != nil {
		t.Fatalf("sealed policy cache: %v", err)
	}
}

func (e *enforcement) actWithReason(t *testing.T, deny *contract.RequestPredicate, reason string) contract.Action {
	t.Helper()
	var preview contract.ImpactPreview
	if code := e.defender(t, "POST", "/v1/actions/preview", contract.PreviewRequest{Type: contract.ActionRequestDeny, Target: "demo-web", Deny: deny}, &preview); code != 200 {
		t.Fatalf("preview %d", code)
	}
	req := contract.ActionRequest{Format: contract.FormatActionRequest, Type: contract.ActionRequestDeny, Target: "demo-web", Mode: contract.ModeEnforce, DurationSeconds: 600,
		GrantID: e.grant.GrantID, GrantRevision: e.grant.Revision, PreviewID: preview.PreviewID, Citations: contract.Citations{EvidenceIDs: []string{e.cite}},
		Reason: reason, IdempotencyKey: "custody-key-" + time.Now().Format("150405.000000000"), Deny: deny, AgentName: "custody-test", AgentVersion: "1"}
	var a contract.Action
	if code := e.defender(t, "POST", "/v1/actions", req, &a); code != 201 {
		data, _ := json.Marshal(req)
		t.Fatalf("create action %d for %s", code, data)
	}
	return a
}

// E03 SC-01: the delivery trace records each delivered record's stage
// timestamps and sizes, owner-only, and never evidence content.
func TestDeliveryTraceRecordsStagesWithoutContent(t *testing.T) {
	const marker = "synthetic-trace-body-marker-5b21e0"
	env := testenv.Start(t, testenv.Options{Diagnostics: &gateway.Diagnostics{DeliveryTrace: true}})
	resp, err := http.Post(env.GatewayURL()+"/upload?secret="+marker, "application/octet-stream", bytes.NewReader([]byte(marker+marker)))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	ids := env.WaitObservations(1, 10*time.Second)
	path := filepath.Join(env.Dir, "gateway-state", "delivery-trace.jsonl")
	var tr producer.Trace
	env.WaitFor("delivery trace", 10*time.Second, func() bool {
		data, err := os.ReadFile(path)
		if err != nil {
			return false
		}
		for _, line := range bytes.Split(bytes.TrimSpace(data), []byte("\n")) {
			var cand producer.Trace
			if json.Unmarshal(line, &cand) == nil && cand.EvidenceID == ids[0] {
				tr = cand
				return true
			}
		}
		return false
	})
	info, _ := os.Stat(path)
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("trace mode %v", info.Mode().Perm())
	}
	if tr.Blobs != 2 || tr.BlobBytes <= int64(2*len(marker)) || tr.Attempts != 1 || tr.SealedAt.Before(tr.CompletedAt) || tr.PickedAt.Before(tr.SealedAt) ||
		tr.DeliveredAt.Before(tr.PickedAt) || tr.LocalDurableAt.IsZero() || (tr.UploadMS <= 0 && tr.Batch == 0) || tr.CommitMS <= 0 {
		t.Fatalf("trace %+v", tr)
	}
	if hits := scanForMarkers(t, filepath.Dir(path), nil, marker); len(hits) > 0 {
		for _, h := range hits {
			if strings.HasPrefix(h, "delivery-trace.jsonl") {
				t.Fatalf("trace carries evidence content: %v", hits)
			}
		}
	}
}
