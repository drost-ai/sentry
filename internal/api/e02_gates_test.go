package api_test

import (
	"context"
	"testing"
	"time"

	"github.com/drost-ai/sentry/internal/apiclient"
	"github.com/drost-ai/sentry/internal/contract"
	"github.com/drost-ai/sentry/internal/testenv"
)

// EC-01: a v2 contract feature whose implementation is not in the build
// fails explicitly with capability_unavailable; it is never accepted and
// silently ignored (which, for a body or source clause, would install a
// broader deny than the agent asked for).
func TestEdgeFeatureGates(t *testing.T) {
	env, _, defender := setup(t, testenv.Options{})
	traffic(t, env, "/api/search?q=gate")
	ids := env.WaitObservations(1, 10*time.Second)

	// What E02 does not implement is reported as unavailable.
	var caps contract.Capabilities
	defender.do("GET", "/v1/capabilities", nil).into(t, &caps)
	status := map[string]string{}
	for _, c := range caps.Capabilities {
		status[c.ID] = c.Status
	}
	for _, id := range []string{"actions.body_streaming_termination", "actions.body_content_decoding", "capture.h2c", "capture.http3", "evidence.protocol_stream"} {
		if status[id] != contract.StatusUnavailable {
			t.Errorf("%s reported %q", id, status[id])
		}
	}

	// Executor-ack v2 (EC-11) on a target without gateway membership may
	// not name a membership generation.
	executor := caller{t, env.PlatformURL(), env.Tokens["gw-1-executor"]}
	ack := contract.ExecutorAck{Format: contract.FormatExecutorAckV2, Target: "demo-web", SetRevision: 0, AppliedAt: time.Now().UTC(), GatewayClock: time.Now().UTC(), Results: []contract.PolicyApplyResult{},
		Instance: &contract.ExecutorInstance{Lineage: "aaaaaaaaaaaaaaaaaaaaaaaaaa", Counter: 1}, TrustRule: contract.DirectTrustRule, TrustRevision: 1, MembershipGeneration: 3}
	if r := executor.do("POST", "/v1/executor/acks", ack); r.code() != contract.ErrStaleRevision {
		t.Errorf("executor-ack v2 naming a generation without membership: %d %s", r.Status, r.Body)
	}

	// Source (EC-04) and body (EC-08/EC-09) clauses are implemented; without
	// the clause capability the grant refuses them, to preview as to act.
	if r := defender.do("POST", "/v1/actions/preview", contract.PreviewRequest{Type: contract.ActionRequestDeny, Target: "demo-web",
		Deny: &contract.RequestPredicate{Source: &contract.SourceClause{CIDRs: []string{"192.0.2.7/32"}}}}); r.code() != contract.ErrCapabilityNotGranted {
		t.Errorf("preview source clause without action.predicate.source: %d %s", r.Status, r.Body)
	}
	bodyClause := &contract.BodyClause{Representation: contract.RepresentationPayloadBytes, Literals: []contract.BodyLiteral{{Text: "evil"}}, MaxInspectBytes: 1024}
	if r := defender.do("POST", "/v1/actions/preview", contract.PreviewRequest{Type: contract.ActionRequestDeny, Target: "demo-web",
		Deny: &contract.RequestPredicate{Route: &contract.RouteSelector{RouteID: "search"}, Body: bodyClause}}); r.code() != contract.ErrCapabilityNotGranted {
		t.Errorf("preview body clause without action.predicate.body: %d %s", r.Status, r.Body)
	}

	// A body action under a grant without the clause capability is refused
	// before anything is installed; the refusal is a persisted denial.
	var grants contract.GrantList
	defender.do("GET", "/v1/grants", nil).into(t, &grants)
	g := grants.Grants[0]
	req := contract.ActionRequest{Format: contract.FormatActionRequestV2, Type: contract.ActionRequestDeny, Target: "demo-web", Mode: contract.ModeEnforce,
		DurationSeconds: 60, GrantID: g.GrantID, GrantRevision: g.Revision, PreviewID: contract.NewID("ip"), Citations: contract.Citations{EvidenceIDs: ids[:1]},
		Reason: "gate test", IdempotencyKey: "e02-gate-0001", AgentName: "gate", AgentVersion: "1",
		Deny: &contract.RequestPredicate{Route: &contract.RouteSelector{RouteID: "search"}, Body: bodyClause}}
	if r := defender.do("POST", "/v1/actions", req); r.code() != contract.ErrCapabilityNotGranted {
		t.Fatalf("v2 body action without the capability: %d %s", r.Status, r.Body)
	}
	var set contract.PolicySet
	executor.do("GET", "/v1/executor/policy-set?after=0&wait=0", nil).into(t, &set)
	if len(set.Policies) != 0 {
		t.Fatalf("a refused body action installed %d policies", len(set.Policies))
	}

	admin := caller{t, env.PlatformURL(), env.AdminToken}
	spec := contract.GrantSpec{Principal: env.Principals["defender-2"].PrincipalID, Targets: []string{"demo-web"},
		Capabilities: []string{contract.CapRequestDeny, contract.CapBodyPredicate}, Modes: []string{contract.ModeEnforce}, Constraints: constraints()}
	if r := admin.do("POST", "/v1/admin/grants", spec); r.code() != contract.ErrSchemaViolation && r.code() != contract.ErrInvalidRequest {
		t.Errorf("body grant without max_body_inspect_bytes: %d %s", r.Status, r.Body)
	}
	spec.Constraints.MaxBodyInspectBytes = 4096
	if r := admin.do("POST", "/v1/admin/grants", spec); r.Status != 200 && r.Status != 201 {
		t.Errorf("grant with action.predicate.body: %d %s", r.Status, r.Body)
	}
	var cfg contract.TargetConfig
	env.AdminClient().Do(context.Background(), "GET", "/v1/admin/targets/demo-web", nil, &cfg)
	cfg.Format = contract.FormatTargetConfigV2
	cfg.BodyInspection = &contract.BodyInspectionPolicy{MaxInspectBytes: 4096}
	if r := admin.do("PUT", "/v1/admin/targets/demo-web", cfg); r.Status != 200 {
		t.Errorf("target config with body inspection: %d %s", r.Status, r.Body)
	}
	env.AdminClient().Do(context.Background(), "GET", "/v1/admin/targets/demo-web", nil, &cfg)
	// A proxy trust rule is implemented (EC-03) and accepted.
	cfg.BodyInspection = nil
	cfg.ClientIdentity = &contract.TrustPolicy{RuleID: "edge-proxy", Revision: 1, Profile: contract.TrustProxyV2, TrustedSenders: []string{"192.0.2.0/24"}}
	if r := admin.do("PUT", "/v1/admin/targets/demo-web", cfg); r.Status != 200 {
		t.Errorf("target config with proxy_v2 identity: %d %s", r.Status, r.Body)
	}

	// Records of every implemented kind commit.
	producer := apiclient.New(env.PlatformURL(), env.Tokens["gw-1-producer"], nil)
	epoch := contract.NewEpoch()
	if _, err := producer.RegisterEpoch(context.Background(), epoch); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	base := contract.ProducerRecord{Format: contract.FormatProducerRecordV2, Identity: contract.EvidenceIdentity{Installation: testenv.Installation, Target: "demo-web", Producer: testenv.Producer, Epoch: epoch, Sequence: 1},
		CapturePolicy: contract.CapturePolicyRef{Profile: "semantic_full", FailurePolicy: contract.CaptureAvailabilityPreferred, Digest: "0000000000000000000000000000000000000000000000000000000000000000"},
		ObservedAt:    now, CompletedAt: now, SealedAt: now, Completeness: contract.Completeness{Status: contract.CompletenessComplete}, Blobs: []contract.BlobRef{}}
	open := base
	open.Kind = contract.KindHTTPTransaction
	open.HTTP = &contract.HTTPTransaction{Stage: contract.StageOpen, RequestID: contract.NewID("rq"),
		Connection:     contract.Connection{ConnectionID: "aaaaaaaaaaaaaaaaaaaaaaaaaa", PeerAddress: "127.0.0.1:1", PeerIP: "127.0.0.1", PeerPort: "1", LocalAddress: "127.0.0.1:2"},
		ClientIdentity: contract.ClientIdentity{Method: contract.MethodDirect, TrustRule: contract.DirectTrustRule, IP: "127.0.0.1"},
		Request:        contract.HTTPRequest{Method: "GET", Scheme: "http", Host: "x", RequestURI: "/", Proto: "HTTP/1.1", Headers: map[string][]string{}, Body: contract.BodyAccounting{Declared: 0, Termination: contract.TermNoBody, Complete: true}},
		Response:       contract.HTTPResponse{Origin: contract.OriginUpstream, Headers: map[string][]string{}, Body: contract.BodyAccounting{Declared: -1, Termination: contract.TermNoBody, Complete: true}},
		Decision:       contract.PolicyDecision{Disposition: contract.DispositionForwarded, Canonicalization: contract.CanonicalizationVersion}}
	conn := base
	conn.Kind = contract.KindConnection
	conn.Conn = &contract.ConnectionRecord{ConnectionID: "aaaaaaaaaaaaaaaaaaaaaaaaaa", Listener: contract.ListenerInfo{ID: "edge", Kind: contract.ListenerDirect}, PeerAddress: "127.0.0.1:1", PeerIP: "127.0.0.1", LocalAddress: "127.0.0.1:2",
		ClientIdentity: contract.ClientIdentity{Method: contract.MethodDirect, TrustRule: contract.DirectTrustRule, IP: "127.0.0.1"}, Outcome: contract.ConnHandshakeFailed, AcceptedAt: now, ClosedAt: now}
	conn.Completeness = contract.Completeness{Status: contract.CompletenessIncomplete, Reasons: []string{"no_http_transaction"}}
	// Open-stage (EC-07) and connection (EC-03) records are implemented
	// and commit.
	if _, err := producer.CommitRecord(context.Background(), &open); err != nil {
		t.Errorf("open-stage record: %v", err)
	}
	conn.Identity.Sequence = 2
	if _, err := producer.CommitRecord(context.Background(), &conn); err != nil {
		t.Errorf("connection record: %v", err)
	}
}
