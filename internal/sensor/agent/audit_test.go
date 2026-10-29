package agent

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/drost-ai/sentry/internal/contract"
	"github.com/drost-ai/sentry/internal/seal"
	"github.com/drost-ai/sentry/internal/sensor/kube"
	"github.com/drost-ai/sentry/internal/testenv"
)

const auditFixture = "../k8saudit/testdata/e05-conv-audit.jsonl"

// fakeAuditAPI is an API server that writes its own audit entry when the
// agent's audit probe asks for kube-system, as a real one would.
type fakeAuditAPI struct {
	mu   sync.Mutex
	log  string
	seen int
}

func (f *fakeAuditAPI) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/api/v1/namespaces/kube-system" {
		w.WriteHeader(404)
		return
	}
	fmt.Fprintf(w, `{"metadata":{"name":"kube-system","uid":%q}}`, kubeSystem)
	if !strings.HasPrefix(r.UserAgent(), auditProbeAgent) {
		return
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.seen++
	now := time.Now().UTC().Format(time.RFC3339Nano)
	line, _ := json.Marshal(map[string]any{"kind": "Event", "apiVersion": "audit.k8s.io/v1", "level": "Metadata", "auditID": fmt.Sprintf("00000000-0000-4000-8000-%012d", f.seen),
		"stage": "ResponseComplete", "requestURI": "/api/v1/namespaces/kube-system", "verb": "get", "user": map[string]any{"username": "system:serviceaccount:e05-drost-sensor:sentry-sensor-audit"},
		"sourceIPs": []string{"10.244.0.9"}, "userAgent": r.UserAgent(), "objectRef": map[string]any{"resource": "namespaces", "name": "kube-system", "apiVersion": "v1"},
		"responseStatus": map[string]any{"code": 200}, "requestReceivedTimestamp": now, "stageTimestamp": now, "annotations": map[string]string{"authorization.k8s.io/decision": "allow"}})
	lf, _ := os.OpenFile(f.log, os.O_WRONLY|os.O_APPEND, 0o600)
	lf.Write(append(line, '\n'))
	lf.Close()
}

// TestAuditAgentDeliversRequestsThroughThePlatform runs a cluster-scoped
// agent over real API server audit output: requests on the target's
// namespaces arrive as cluster-scoped audit records (one per stage, a
// transport repeat dropped), other namespaces' never do, request bodies
// stay out of every projection, a malformed line is a parser-loss gap, the
// probe verifies the audit plane, and the Defender escalates the exec
// session and the Secret reads under the API actor.
func TestAuditAgentDeliversRequestsThroughThePlatform(t *testing.T) {
	env := testenv.Start(t, testenv.Options{NoGateway: true})
	dir := t.TempDir()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	auditLog := filepath.Join(dir, "audit.log")
	os.WriteFile(auditLog, nil, 0o600)
	fk := &fakeAuditAPI{log: auditLog}
	api := httptest.NewServer(fk)
	kc, err := kube.New(kube.Config{Server: api.URL, Transport: http.DefaultTransport})
	if err != nil {
		t.Fatal(err)
	}
	kc.CAFingerprint = strings.Repeat("c", 64)
	cluster := contract.ClusterIncarnation(kc.CAFingerprint, kubeSystem)
	producer := "sna-" + strings.TrimPrefix(cluster, "kc_")[:12]

	admin := env.AdminClient()
	if err := admin.Do(ctx, "POST", "/v1/admin/sensor-sources", contract.SensorSourceRequest{Target: testenv.Target, Producer: producer, Cluster: cluster,
		Kinds: []string{contract.SensorAudit, contract.SensorGap, contract.SensorHeartbeat}}, nil); err != nil {
		t.Fatal(err)
	}
	var issued contract.IssuedCredential
	if err := admin.Do(ctx, "POST", "/v1/admin/principals", contract.CreatePrincipalRequest{Name: producer, Role: contract.RoleSensor, Target: testenv.Target, Producer: producer}, &issued); err != nil {
		t.Fatal(err)
	}
	os.WriteFile(filepath.Join(dir, "token-"+producer), []byte(issued.Token), 0o600)
	keyFile := filepath.Join(dir, "spool.key")
	if _, err := seal.GenerateKeyFile(keyFile, "sensor-spool"); err != nil {
		t.Fatal(err)
	}
	policy := filepath.Join(dir, "policy.yaml")
	os.WriteFile(policy, []byte("apiVersion: audit.k8s.io/v1\nkind: Policy\nrules:\n  - level: Metadata\n"), 0o600)
	cfg := &Config{Format: ConfigFormat, Scope: ScopeCluster, Revision: 1, Installation: env.Store().Installation(), PlatformURL: env.PlatformURL(),
		StateDir: filepath.Join(dir, "state"), SpoolKeyFile: keyFile, ProbeIntervalSeconds: 1,
		Targets: []TargetConfig{{Target: testenv.Target, Producer: "sna-{cluster}", TokenFile: filepath.Join(dir, "token-sna-{cluster}"), Namespaces: []string{"e05-app-a", "e05-audit-raw"}, Planes: []string{"audit"}}},
		Audit:   &AuditConfig{LogFile: auditLog, PolicyFile: policy, APIServerVersion: "v1.36.4"}}
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	a, err := New(ctx, cfg, kc, slog.New(slog.NewTextHandler(testWriter{t}, nil)))
	if err != nil {
		t.Fatal(err)
	}
	if node, _, _ := a.Identity(); node != "" {
		t.Fatalf("a cluster-scoped agent named a node: %s", node)
	}
	done := make(chan struct{})
	go func() { a.Run(ctx); close(done) }()
	t.Cleanup(func() {
		cancel()
		<-done
		a.Close()
		api.Close()
	})

	// The fixture, one stage repeated by the transport, and a malformed line.
	lines, _ := os.ReadFile(auditFixture)
	first := lines[:bytes.IndexByte(lines, '\n')+1]
	fk.mu.Lock()
	lf, _ := os.OpenFile(auditLog, os.O_WRONLY|os.O_APPEND, 0o600)
	lf.Write(lines)
	lf.Write(first)
	lf.Write([]byte(`{"kind":"Event","apiVersion":"audit.k8s.io/v1","auditID":` + "\n"))
	lf.Close()
	fk.mu.Unlock()

	spec := contract.GrantSpec{Principal: env.Principals["defender"].PrincipalID, Targets: []string{testenv.Target}, Capabilities: []string{contract.CapRawRead}, Modes: []string{},
		Constraints: contract.GrantConstraints{MaxDurationSeconds: 900, MaxConcurrentActions: 1, MaxActionsPerHour: 1, MaxImpactFraction: 0.1, OnInsufficientBaseline: "deny",
			MinEvidenceDurability: contract.DurabilityLocalDurable, MaxEvidenceAgeSeconds: 1800, MaxPredicateConditions: 4}}
	if err := admin.Do(ctx, "POST", "/v1/admin/grants", spec, nil); err != nil {
		t.Fatal(err)
	}
	defender := env.Client("defender")
	var audits []contract.SensorObservation
	deadline := time.Now().Add(20 * time.Second)
	for time.Now().Before(deadline) {
		var page contract.SensorObservationPage
		if err := defender.Do(ctx, "POST", "/v1/sensor/observations/query", contract.SensorQuery{Target: testenv.Target, Kinds: []string{contract.SensorAudit}, Limit: 500}, &page); err != nil {
			t.Fatal(err)
		}
		audits = page.Observations
		if len(audits) >= 22 {
			break
		}
		time.Sleep(200 * time.Millisecond)
	}
	// Ground truth in the two namespaces: 17 stages in e05-app-a, 4 in
	// e05-audit-raw and the completion of the creation of the
	// e05-audit-raw namespace itself (its RequestReceived stage does not
	// name the object yet, so it binds to no target).
	stages := map[string]int{}
	for _, o := range audits {
		if o.Scope.NodeUID != "" || o.Workload != nil || o.Audit == nil || o.Scope.Cluster != cluster || o.Source.Collector != "sentry-audit" {
			t.Fatalf("audit observation scope %+v %+v", o.Scope, o.Source)
		}
		if o.Audit.Username != "kubernetes-admin" {
			t.Fatalf("a request outside the target's namespaces arrived: %+v", o.Audit)
		}
		stages[o.Audit.AuditID+"/"+o.Audit.Stage]++
	}
	if len(audits) != 22 {
		t.Fatalf("audit records: %d, want 22", len(audits))
	}
	for k, n := range stages {
		if n != 1 {
			t.Fatalf("stage %s recorded %d times", k, n)
		}
	}
	// Bodies stay raw: no projection holds the seeded value; the audited
	// raw read of the ConfigMap creation does.
	data, _ := json.Marshal(audits)
	if bytes.Contains(data, []byte("E05-SEEDED-SENSITIVE-VALUE-7f3a")) {
		t.Fatal("a request body reached the projection")
	}
	var bodyID string
	for _, o := range audits {
		if o.Audit.Object.Resource == "configmaps" && o.Audit.Verb == "create" && o.Audit.Stage == contract.AuditStageComplete {
			bodyID = o.EvidenceID
			if !o.Audit.HasObjects {
				t.Fatal("the projection does not say the request carried objects")
			}
		}
	}
	var rawRec contract.SensorRawEvidence
	if err := defender.Do(ctx, "POST", "/v1/sensor/evidence/"+bodyID+"/access", contract.RawAccessRequest{Reason: "audit body custody"}, &rawRec); err != nil {
		t.Fatal(err)
	}
	if rawRec.Record.Audit == nil || !bytes.Contains(rawRec.Record.Audit.Original, []byte("E05-SEEDED-SENSITIVE-VALUE-7f3a")) {
		t.Fatal("the raw record lost the original audit line")
	}
	// The malformed line is a parser-loss gap of the audit plane; the
	// fixture's system watch logged at RequestReceived has no later stage
	// in the log, so it is an audit_stage_missing gap; the probe verifies
	// the plane. Each loss is counted once.
	var cov contract.SensorCoverage
	deadline = time.Now().Add(20 * time.Second)
	var plane contract.PlaneCoverage
	for time.Now().Before(deadline) {
		defender.Do(ctx, "GET", "/v1/sensor/coverage?target="+testenv.Target, nil, &cov)
		if len(cov.Sources) == 1 && len(cov.Sources[0].Planes) == 1 {
			plane = cov.Sources[0].Planes[0]
			if plane.ProbeVerifiedAt != nil && plane.Gaps >= 2 {
				break
			}
		}
		time.Sleep(200 * time.Millisecond)
	}
	if plane.Plane != contract.PlaneAudit || plane.ProbeVerifiedAt == nil || plane.Gaps != 2 || plane.LostKnown != 2 || cov.Sources[0].NodeUID != "" {
		t.Fatalf("audit coverage %+v", plane)
	}
	// The Defender escalates the exec session and the Secret reads under
	// the API actor (each request once).
	var inc contract.IncidentRevision
	deadline = time.Now().Add(20 * time.Second)
	for time.Now().Before(deadline) {
		var page contract.EventPage
		defender.Do(ctx, "GET", "/v1/events?limit=100&types=escalation.raised", nil, &page)
		for _, e := range page.Events {
			var esc contract.EscalationEventData
			json.Unmarshal(e.Data, &esc)
			defender.Do(ctx, "GET", "/v1/incidents/"+esc.IncidentID, nil, &inc)
		}
		if len(inc.Signals) >= 3 {
			break
		}
		time.Sleep(200 * time.Millisecond)
	}
	counts := map[string]int{}
	for _, s := range inc.Signals {
		counts[s.RuleID] = s.Count
	}
	if inc.SourceKey != "actor:kubernetes-admin" || counts["sensor.audit.pod_exec_requested"] != 1 || counts["sensor.audit.secret_read"] != 2 || counts["sensor.audit.rbac_changed"] != 2 {
		t.Fatalf("audit incident %s signals %v", inc.SourceKey, counts)
	}
}
