package agent

import (
	"bytes"
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/drost-ai/sentry/internal/apiclient"
	"github.com/drost-ai/sentry/internal/contract"
	"github.com/drost-ai/sentry/internal/seal"
	"github.com/drost-ai/sentry/internal/sensor/kube"
	"github.com/drost-ai/sentry/internal/testenv"
)

const (
	loggerPod = "b969f9ee-79af-489c-a2ff-b2b58ce88033"
	loggerCtr = "containerd://6c8074370eb5132ff713f4127d139e3d3d527879fe9cc3cef61dd4b8ff8f3088"
)

func loggerPodObject() kube.Pod {
	var p kube.Pod
	p.Metadata = kube.ObjectMeta{UID: loggerPod, Name: "e05-logger", Namespace: "e05-app-a", ResourceVersion: "201"}
	p.Spec.NodeName = "e05-conv-worker"
	p.Status.Phase = "Running"
	p.Status.ContainerStatuses = []kube.ContainerStatus{{Name: "logger", ContainerID: loggerCtr}}
	return p
}

func logObservations(t *testing.T, ctx context.Context, c *apiclient.Client, want int) []contract.SensorObservation {
	t.Helper()
	var out []contract.SensorObservation
	deadline := time.Now().Add(20 * time.Second)
	for time.Now().Before(deadline) {
		var page contract.SensorObservationPage
		if err := c.Do(ctx, "POST", "/v1/sensor/observations/query", contract.SensorQuery{Target: testenv.Target, Planes: []string{contract.PlaneLog}, Limit: 500}, &page); err != nil {
			t.Fatal(err)
		}
		out = page.Observations
		if len(out) >= want {
			break
		}
		time.Sleep(200 * time.Millisecond)
	}
	return out
}

// TestAgentFollowsContainerLogs follows a real container log through the
// agent into the platform: every physical line is a fragment attributed to
// the container instance, the runtime's partial sequence becomes one log
// record citing its fragments, content stays out of projections and exact
// in raw custody, and a kubelet rename rotation and an agent restart
// neither lose nor repeat a line.
func TestAgentFollowsContainerLogs(t *testing.T) {
	env := testenv.Start(t, testenv.Options{NoGateway: true})
	dir := t.TempDir()
	ctx := context.Background()

	fk := &fakeKube{added: make(chan kube.Pod, 4), pods: []kube.Pod{loggerPodObject()}}
	api := httptest.NewServer(fk)
	t.Cleanup(api.Close) // after the agent stops (cleanups run last first)
	kc, err := kube.New(kube.Config{Server: api.URL, Transport: http.DefaultTransport})
	if err != nil {
		t.Fatal(err)
	}
	kc.CAFingerprint = strings.Repeat("c", 64)
	cluster := contract.ClusterIncarnation(kc.CAFingerprint, kubeSystem)
	producer := "sns-" + strings.ReplaceAll(nodeUID, "-", "")[:12]
	admin := env.AdminClient()
	if err := admin.Do(ctx, "POST", "/v1/admin/sensor-sources", contract.SensorSourceRequest{Target: testenv.Target, Producer: producer, Cluster: cluster, NodeUID: nodeUID, NodeName: "e05-conv-worker",
		Kinds: []string{contract.SensorLogFragment, contract.SensorLogRecord, contract.SensorInventory, contract.SensorGap, contract.SensorHeartbeat}}, nil); err != nil {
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
	root := filepath.Join(dir, "pods")
	logDir := filepath.Join(root, "e05-app-a_e05-logger_"+loggerPod, "logger")
	os.MkdirAll(logDir, 0o755)
	fixture, err := os.ReadFile("../cri/testdata/e05-logger-0.log")
	if err != nil {
		t.Fatal(err)
	}
	os.WriteFile(filepath.Join(logDir, "0.log"), fixture, 0o640)
	cfg := &Config{Format: ConfigFormat, Revision: 1, Installation: env.Store().Installation(), PlatformURL: env.PlatformURL(), NodeName: "e05-conv-worker",
		StateDir: filepath.Join(dir, "state"), SpoolKeyFile: keyFile, CRI: &CRIConfig{PodLogRoot: root},
		Targets: []TargetConfig{{Target: testenv.Target, Producer: "sns-{node}", TokenFile: filepath.Join(dir, "token-sns-{node}"), Namespaces: []string{"e05-app-a"}, Planes: []string{"log", "inventory"}}}}
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	start := func() func() {
		actx, cancel := context.WithCancel(ctx)
		a, err := New(actx, cfg, kc, slog.New(slog.NewTextHandler(testWriter{t}, nil)))
		if err != nil {
			t.Fatal(err)
		}
		done := make(chan struct{})
		go func() { a.Run(actx); close(done) }()
		return func() { cancel(); <-done; a.Close() }
	}
	stop := start()
	t.Cleanup(func() { stop() }) // the agent running at the end

	spec := contract.GrantSpec{Principal: env.Principals["defender"].PrincipalID, Targets: []string{testenv.Target}, Capabilities: []string{contract.CapRawRead}, Modes: []string{},
		Constraints: contract.GrantConstraints{MaxDurationSeconds: 900, MaxConcurrentActions: 1, MaxActionsPerHour: 1, MaxImpactFraction: 0.1, OnInsufficientBaseline: "deny",
			MinEvidenceDurability: contract.DurabilityLocalDurable, MaxEvidenceAgeSeconds: 1800, MaxPredicateConditions: 4}}
	if err := admin.Do(ctx, "POST", "/v1/admin/grants", spec, nil); err != nil {
		t.Fatal(err)
	}
	defender := env.Client("defender")
	obs := logObservations(t, ctx, defender, 8)
	var frags, joined []contract.SensorObservation
	for _, o := range obs {
		switch o.Kind {
		case contract.SensorLogFragment:
			frags = append(frags, o)
		case contract.SensorLogRecord:
			joined = append(joined, o)
		}
	}
	if len(frags) != 7 || len(joined) != 1 {
		t.Fatalf("fragments %d, log records %d", len(frags), len(joined))
	}
	for _, o := range frags {
		if o.Workload == nil || o.Workload.PodUID != loggerPod || o.Workload.ContainerName != "logger" || o.Workload.ContainerID != loggerCtr || o.Source.Collector != "sentry-cri" {
			t.Fatalf("fragment attribution %+v", o.Workload)
		}
	}
	// The derived record cites the partial sequence's three fragments.
	lr := joined[0].Log
	if lr == nil || len(lr.Fragments) != 3 || !lr.Complete || lr.Bytes != 40000 {
		t.Fatalf("log record %+v", lr)
	}
	byID := map[string]contract.SensorObservation{}
	for _, o := range frags {
		byID[o.EvidenceID] = o
	}
	for _, id := range lr.Fragments {
		if _, ok := byID[id]; !ok {
			t.Fatalf("the log record cites %s, which is not a fragment", id)
		}
	}
	// Content is never projected; the raw record keeps the exact bytes.
	data, _ := json.Marshal(obs)
	if bytes.Contains(data, []byte("e05-log-1")) || bytes.Contains(data, []byte("aaaaaaaa")) {
		t.Fatal("log content reached a projection")
	}
	nonUTF8 := []byte("e05-log-4 bytes \xff\xfe end")
	exact := false
	for _, o := range frags {
		if o.Log.Bytes != int64(len(nonUTF8)) {
			continue
		}
		var raw contract.SensorRawEvidence
		if err := defender.Do(ctx, "POST", "/v1/sensor/evidence/"+o.EvidenceID+"/access", contract.RawAccessRequest{Reason: "log bytes"}, &raw); err != nil {
			t.Fatal(err)
		}
		exact = exact || raw.Record.LogFrag != nil && bytes.Equal(raw.Record.LogFrag.Content, nonUTF8)
	}
	if !exact {
		t.Fatal("no raw fragment holds the non-UTF-8 line's exact bytes")
	}

	// kubelet rotation: the live file is renamed and a new one written.
	os.Rename(filepath.Join(logDir, "0.log"), filepath.Join(logDir, "0.log.20261029-182500"))
	os.WriteFile(filepath.Join(logDir, "0.log"), []byte("2026-10-29T18:25:00.000000001Z stdout F e05-log-7 after rotation\n"), 0o640)
	obs = logObservations(t, ctx, defender, 9)
	// An agent restart resumes after the committed line.
	stop()
	f, _ := os.OpenFile(filepath.Join(logDir, "0.log"), os.O_WRONLY|os.O_APPEND, 0o640)
	f.WriteString("2026-10-29T18:25:01.000000001Z stderr F e05-log-8 while stopped\n")
	f.Close()
	stop = start()
	obs = logObservations(t, ctx, defender, 10)
	seen := map[string]bool{}
	n := 0
	for _, o := range obs {
		if o.Kind != contract.SensorLogFragment {
			continue
		}
		n++
		key := o.Log.Generation + ":" + strings.TrimPrefix(o.Source.NativeID, o.Log.Generation)
		if seen[key] {
			t.Fatalf("a line was recorded twice: %s", o.Source.NativeID)
		}
		seen[key] = true
	}
	if n != 9 {
		t.Fatalf("fragments after rotation and restart: %d, want 9", n)
	}
}
