package agent

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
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
	"github.com/drost-ai/sentry/internal/sensor/cloudwatch/cwtest"
	"github.com/drost-ai/sentry/internal/sensor/kube"
	"github.com/drost-ai/sentry/internal/sensor/spool"
	"github.com/drost-ai/sentry/internal/testenv"
)

// Report only completed spool refusals. Both provider polls must reach the
// real write path for the pacing assertion to be meaningful.
type spoolRefusalTimes chan time.Time

func (events spoolRefusalTimes) Write(data []byte) (int, error) {
	if strings.Contains(string(data), "sensor spool commit failed") && strings.Contains(string(data), "not configured") {
		select {
		case events <- time.Now():
		default:
		}
	}
	return len(data), nil
}

func TestCloudWatchCheckpointRetryKeepsRequestPacing(t *testing.T) {
	const group = "/aws/eks/pacing/cluster"
	cw := cwtest.New(group, time.Now)
	defer cw.Close()
	t.Setenv("AWS_ACCESS_KEY_ID", cwtest.Creds.AccessKeyID)
	t.Setenv("AWS_SECRET_ACCESS_KEY", cwtest.Creds.SecretAccessKey)
	t.Setenv("AWS_SESSION_TOKEN", cwtest.Creds.SessionToken)
	dir := t.TempDir()
	key := filepath.Join(dir, "key")
	if _, err := seal.GenerateKeyFile(key, "sensor-spool"); err != nil {
		t.Fatal(err)
	}
	// The checkpoint remains readable. The spool refuses this target, so
	// each poll must retry the same event from the last committed checkpoint.
	sp, err := spool.Open(spool.Options{
		Dir: filepath.Join(dir, "spool"), KeyFile: key,
		Installation: "inst", Producers: map[string]string{"other": "sn-other"},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer sp.Close()
	now := time.Now().UTC()
	audit := map[string]any{"kind": "Event", "apiVersion": "audit.k8s.io/v1", "level": "Metadata",
		"auditID": "00000000-0000-4000-8000-000000000001", "stage": "ResponseComplete", "verb": "get",
		"requestURI": "/api/v1/namespaces/shop/pods/sample", "user": map[string]any{"username": "fixture"},
		"objectRef":                map[string]any{"resource": "pods", "name": "sample", "namespace": "shop", "apiVersion": "v1"},
		"requestReceivedTimestamp": now, "stageTimestamp": now, "responseStatus": map[string]any{"code": 200}}
	message, err := json.Marshal(audit)
	if err != nil {
		t.Fatal(err)
	}
	cw.Put("kube-apiserver-audit-1", "fixture-event", now, now, string(message))
	errorsAt := make(spoolRefusalTimes, 3)
	cwConfig := &CloudWatchConfig{
		Region: cwtest.Region, LogGroup: group, Endpoint: cw.URL + "/", Credentials: "environment",
		PollSeconds: 1, OverlapSeconds: 60, MaxRequestsPerSecond: 1,
	}
	a := &Agent{
		cfg:   &Config{Installation: "inst", Audit: &AuditConfig{APIServerVersion: "v1.33", CloudWatch: cwConfig}},
		clock: time.Now, sp: sp, log: slog.New(slog.NewTextHandler(io.MultiWriter(errorsAt, testWriter{t}), nil)),
		cluster: contract.ClusterIncarnation("c", kubeSystem), policyRev: strings.Repeat("0", 64),
		stats: map[string]*planeStats{contract.PlaneAudit: {}}, sourceState: map[string]string{}, sourceWhy: map[string]string{},
		targets: []*target{{
			cfg: TargetConfig{Target: "shop"}, ns: map[string]bool{"shop": true}, planes: map[string]bool{contract.PlaneAudit: true},
		}},
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	done := make(chan struct{})
	started := time.Now()
	go func() {
		defer close(done)
		a.followCloudWatch(ctx)
	}()
	defer func() {
		cancel()
		<-done
	}()
	next := func() time.Time {
		t.Helper()
		select {
		case tm := <-errorsAt:
			return tm
		case <-ctx.Done():
			t.Fatalf("expected a refused write after a provider poll, requests=%d", len(cw.Requests()))
			return time.Time{}
		}
	}
	next()
	second := next()
	if elapsed := second.Sub(started); elapsed < time.Second {
		t.Fatalf("two provider calls reached a refused spool commit in %v at a one-request/second limit", elapsed)
	}
	if cursor, err := sp.ReadCursor("cloudwatch-audit"); err != nil || len(cursor) != 0 {
		t.Fatalf("checkpoint after refused writes = %q, err = %v", cursor, err)
	}
}

// fakeCWAuditAPI is an EKS API server whose audit entries reach CloudWatch
// Logs: the agent's probe request is delivered to the fixture's log group
// two seconds after it happened.
type fakeCWAuditAPI struct {
	cw   *cwtest.Server
	mu   sync.Mutex
	seen int
}

func (f *fakeCWAuditAPI) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/api/v1/namespaces/kube-system" {
		w.WriteHeader(404)
		return
	}
	fmt.Fprintf(w, `{"metadata":{"name":"kube-system","uid":%q}}`, kubeSystem)
	if !strings.HasPrefix(r.UserAgent(), auditProbeAgent) {
		return
	}
	f.mu.Lock()
	f.seen++
	n := f.seen
	f.mu.Unlock()
	now := time.Now().UTC()
	line, _ := json.Marshal(map[string]any{"kind": "Event", "apiVersion": "audit.k8s.io/v1", "level": "Metadata", "auditID": fmt.Sprintf("00000000-0000-4000-8000-%012d", n),
		"stage": "ResponseComplete", "requestURI": "/api/v1/namespaces/kube-system", "verb": "get", "user": map[string]any{"username": "system:serviceaccount:drost-sentry:sentry-sensor-audit"},
		"sourceIPs": []string{"10.0.12.9"}, "userAgent": r.UserAgent(), "objectRef": map[string]any{"resource": "namespaces", "name": "kube-system", "apiVersion": "v1"},
		"responseStatus": map[string]any{"code": 200}, "requestReceivedTimestamp": now.Format(time.RFC3339Nano), "stageTimestamp": now.Format(time.RFC3339Nano)})
	f.cw.Put("kube-apiserver-audit-probe", fmt.Sprintf("probe%06d", n), now, now.Add(2*time.Second), string(line))
}

// TestCloudWatchAuditAgentDeliversProviderEvents runs a cluster-scoped
// agent over the TEST-ONLY CloudWatch fixture holding real API server
// audit output (EKS delivers the same audit.k8s.io/v1 events): records
// carry the provider delivery and its availability time apart from the
// API server's time and the agent's receipt; a provider repeat and a
// transport repeat of a stage are recorded once; a late delivery within
// the overlap arrives; a restart resumes from the committed checkpoint
// without duplicates; the probe verifies the plane through the provider;
// loss is stated as unknown (the provider keeps no account); a refusal
// makes the plane denied with the provider's reason.
func TestCloudWatchAuditAgentDeliversProviderEvents(t *testing.T) {
	env := testenv.Start(t, testenv.Options{NoGateway: true})
	dir := t.TempDir()
	ctx := context.Background()
	const group = "/aws/eks/e05/cluster"
	cw := cwtest.New(group, time.Now)
	t.Cleanup(cw.Close)
	t.Setenv("AWS_ACCESS_KEY_ID", cwtest.Creds.AccessKeyID)
	t.Setenv("AWS_SECRET_ACCESS_KEY", cwtest.Creds.SecretAccessKey)
	t.Setenv("AWS_SESSION_TOKEN", cwtest.Creds.SessionToken)

	api := httptest.NewServer(&fakeCWAuditAPI{cw: cw})
	t.Cleanup(api.Close)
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
	cfg := &Config{Format: ConfigFormat, Scope: ScopeCluster, Revision: 1, Installation: env.Store().Installation(), PlatformURL: env.PlatformURL(),
		StateDir: filepath.Join(dir, "state"), SpoolKeyFile: keyFile, ProbeIntervalSeconds: 1,
		Targets: []TargetConfig{{Target: testenv.Target, Producer: "sna-{cluster}", TokenFile: filepath.Join(dir, "token-sna-{cluster}"), Namespaces: []string{"e05-app-a", "e05-audit-raw"}, Planes: []string{"audit"}}},
		Audit: &AuditConfig{APIServerVersion: "v1.33.5-eks-113cf36", CloudWatch: &CloudWatchConfig{Region: cwtest.Region, LogGroup: group, Endpoint: cw.URL + "/",
			Credentials: "environment", PollSeconds: 1, OverlapSeconds: 60, MaxRequestsPerSecond: 5}}}
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	start := func() func() {
		a, err := New(ctx, cfg, kc, slog.New(slog.NewTextHandler(testWriter{t}, nil)))
		if err != nil {
			t.Fatal(err)
		}
		rctx, cancel := context.WithCancel(ctx)
		done := make(chan struct{})
		go func() { a.Run(rctx); close(done) }()
		return func() { cancel(); <-done; a.Close() }
	}
	stop := start()
	defer func() { stop() }()

	// The fixture lines as provider events in two streams; the first
	// event repeated by the provider, one stage repeated under a new
	// event ID, the target's last line made available 5 s late.
	f, _ := os.Open(auditFixture)
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 1<<20), 1<<22)
	var lines []string
	for sc.Scan() {
		lines = append(lines, sc.Text())
	}
	f.Close()
	late := len(lines) - 1
	for ; late > 0; late-- {
		var e struct {
			ObjectRef struct{ Namespace string }
		}
		json.Unmarshal([]byte(lines[late]), &e)
		if e.ObjectRef.Namespace == "e05-app-a" || e.ObjectRef.Namespace == "e05-audit-raw" {
			break
		}
	}
	now := time.Now()
	for i, l := range lines {
		avail := now.Add(time.Second)
		if i == late {
			avail = now.Add(5 * time.Second)
		}
		cw.Put(fmt.Sprintf("kube-apiserver-audit-%d", i%2), fmt.Sprintf("ev%06d", i), now.Add(time.Duration(i)*time.Millisecond), avail, l)
	}
	cw.Repeat("ev000000", 1)
	cw.Put("kube-apiserver-audit-0", "ev-transport-repeat", now.Add(30*time.Millisecond), now.Add(time.Second), lines[0])

	spec := contract.GrantSpec{Principal: env.Principals["defender"].PrincipalID, Targets: []string{testenv.Target}, Capabilities: []string{contract.CapRawRead}, Modes: []string{},
		Constraints: contract.GrantConstraints{MaxDurationSeconds: 900, MaxConcurrentActions: 1, MaxActionsPerHour: 1, MaxImpactFraction: 0.1, OnInsufficientBaseline: "deny",
			MinEvidenceDurability: contract.DurabilityLocalDurable, MaxEvidenceAgeSeconds: 1800, MaxPredicateConditions: 4}}
	if err := admin.Do(ctx, "POST", "/v1/admin/grants", spec, nil); err != nil {
		t.Fatal(err)
	}
	defender := env.Client("defender")
	audits := func() []contract.SensorObservation {
		var page contract.SensorObservationPage
		if err := defender.Do(ctx, "POST", "/v1/sensor/observations/query", contract.SensorQuery{Target: testenv.Target, Kinds: []string{contract.SensorAudit}, Limit: 500}, &page); err != nil {
			t.Fatal(err)
		}
		return page.Observations
	}
	lastAudit := k8sauditKey(lines[late])
	var got []contract.SensorObservation
	env.WaitFor("the late provider event", 30*time.Second, func() bool {
		got = audits()
		for _, o := range got {
			if o.Source.NativeID == lastAudit {
				return true
			}
		}
		return false
	})
	keys := map[string]int{}
	for _, o := range got {
		keys[o.Source.NativeID]++
		if o.Source.Collector != "sentry-cloudwatch" || !strings.Contains(o.Source.Hook, "FilterLogEvents") || o.Audit == nil || o.Audit.Provider != "cloudwatch_logs" {
			t.Fatalf("provenance %+v %+v", o.Source, o.Audit)
		}
		if o.Times.ProviderAvailableAt == nil || o.Times.OccurredClock != contract.ClockAPIServer || o.Times.ObservedAt.Before(*o.Times.ProviderAvailableAt) {
			t.Fatalf("times %+v", o.Times)
		}
	}
	for k, n := range keys {
		if n != 1 {
			t.Fatalf("%s recorded %d times", k, n)
		}
	}
	// Raw custody keeps the provider event ID.
	var raw contract.SensorRawEvidence
	if err := defender.Do(ctx, "POST", "/v1/sensor/evidence/"+got[0].EvidenceID+"/access", contract.RawAccessRequest{Reason: "provider delivery"}, &raw); err != nil {
		t.Fatal(err)
	}
	if p := raw.Record.Audit.Provider; p == nil || p.LogGroup != group || p.Region != cwtest.Region || !strings.HasPrefix(p.EventID, "ev") || !strings.HasPrefix(p.LogStream, "kube-apiserver-audit-") {
		t.Fatalf("provider delivery %+v", p)
	}

	// Restart: the overlap is read again, nothing is recorded twice, and a
	// new event arrives.
	stop()
	before := len(got)
	cw.Put("kube-apiserver-audit-1", "ev-after-restart", time.Now(), time.Now(), strings.Replace(lines[0], "8279c846-7976-49c0-8c3c-3c8b775e61f2", "8279c846-7976-49c0-8c3c-3c8b775e61ff", 1))
	stop = start()
	env.WaitFor("the event after the restart", 30*time.Second, func() bool { got = audits(); return len(got) > before })
	time.Sleep(3 * time.Second)
	if got = audits(); len(got) != before+1 {
		t.Fatalf("after the restart %d records, want %d", len(got), before+1)
	}

	// The probe verifies the plane through the provider; loss is unknown.
	plane := func() contract.PlaneCoverage {
		var cov contract.SensorCoverage
		if err := defender.Do(ctx, "GET", "/v1/sensor/coverage?target="+testenv.Target, nil, &cov); err != nil {
			t.Fatal(err)
		}
		for _, s := range cov.Sources {
			for _, p := range s.Planes {
				if p.Plane == contract.PlaneAudit {
					return p
				}
			}
		}
		return contract.PlaneCoverage{}
	}
	env.WaitFor("the audit plane verified through CloudWatch", 30*time.Second, func() bool { return plane().State == contract.CoverageVerified })
	if p := plane(); !p.LossUncertain {
		t.Fatalf("CloudWatch loss stated as known: %+v", p)
	}

	// A refusal makes the plane denied with the provider's reason.
	cw.Deny(true)
	env.WaitFor("the audit plane denied", 30*time.Second, func() bool {
		p := plane()
		return p.State == contract.CoverageDenied && strings.Contains(p.Reason, "AccessDeniedException")
	})
}

// k8sauditKey is a fixture line's native ID (audit ID and stage).
func k8sauditKey(line string) string {
	var e struct{ AuditID, Stage string }
	json.Unmarshal([]byte(line), &e)
	return e.AuditID + "/" + e.Stage
}
