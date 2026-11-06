package agent

import (
	"bufio"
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

const (
	nodeUID     = "2e98199c-4708-415c-bb8f-fd7322eb5a14"
	kubeSystem  = "9d2643e6-2801-41b6-815c-f53dc14edde8"
	clientPod   = "28d64e45-61d4-4593-b454-95b142203ce4"
	clientCtr   = "containerd://9395c80134d2195893d44ae1b7c3c2a9c11381e3d44d583bf1c77e027dd3c962"
	fixtureFile = "../tetragon/testdata/kind-worker.jsonl"
)

// fakeKube is the API server of a one-node fixture: the node, kube-system
// and a pods list/watch whose watch delivers pods added later.
type fakeKube struct {
	mu    sync.Mutex
	pods  []kube.Pod
	added chan kube.Pod
}

func (f *fakeKube) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	switch {
	case r.URL.Path == "/api/v1/nodes/e05-conv-worker":
		fmt.Fprintf(w, `{"metadata":{"name":"e05-conv-worker","uid":%q},"status":{"nodeInfo":{"bootID":"c1652f5a-7b36-4f26-8287-e1a0303a2f7e"}}}`, nodeUID)
	case r.URL.Path == "/api/v1/namespaces/kube-system":
		fmt.Fprintf(w, `{"metadata":{"name":"kube-system","uid":%q}}`, kubeSystem)
	case r.URL.Path == "/api/v1/pods" && r.URL.Query().Get("watch") == "":
		f.mu.Lock()
		json.NewEncoder(w).Encode(map[string]any{"metadata": map[string]string{"resourceVersion": "100"}, "items": f.pods})
		f.mu.Unlock()
	case r.URL.Path == "/api/v1/pods":
		w.(http.Flusher).Flush()
		for {
			select {
			case <-r.Context().Done():
				return
			case p := <-f.added:
				b, _ := json.Marshal(map[string]any{"type": "ADDED", "object": p})
				w.Write(append(b, '\n'))
				w.(http.Flusher).Flush()
			}
		}
	default:
		w.WriteHeader(404)
	}
}

func clientPodObject() kube.Pod {
	var p kube.Pod
	p.Metadata = kube.ObjectMeta{UID: clientPod, Name: "e05-client", Namespace: "e05-app-a", ResourceVersion: "101"}
	p.Spec.NodeName = "e05-conv-worker"
	p.Status.Phase = "Running"
	p.Status.ContainerStatuses = []kube.ContainerStatus{{Name: "client", ContainerID: clientCtr}}
	return p
}

func fixtureLines(t *testing.T) []string {
	t.Helper()
	f, err := os.Open(fixtureFile)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	var out []string
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 1<<20), 1<<22)
	for sc.Scan() {
		out = append(out, sc.Text())
	}
	return out
}

// TestAgentDeliversAttributedEventsThroughThePlatform runs the agent
// against a fake API server, a real export file fed with real Tetragon
// output, and a real in-process platform: events arrive before their pod
// is known, wait encrypted, resolve when the watch delivers the pod, and
// reach the platform's sensor query attributed to the pod lifetime; events
// of other namespaces never do; heartbeats state the planes.
func TestAgentDeliversAttributedEventsThroughThePlatform(t *testing.T) {
	env := testenv.Start(t, testenv.Options{NoGateway: true})
	dir := t.TempDir()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	fk := &fakeKube{added: make(chan kube.Pod, 4)}
	api := httptest.NewServer(fk)
	kc, err := kube.New(kube.Config{Server: api.URL, Transport: http.DefaultTransport})
	if err != nil {
		t.Fatal(err)
	}
	kc.CAFingerprint = strings.Repeat("c", 64)
	cluster := contract.ClusterIncarnation(kc.CAFingerprint, kubeSystem)
	producer := "sns-" + strings.ReplaceAll(nodeUID, "-", "")[:12]

	admin := env.AdminClient()
	if err := admin.Do(ctx, "POST", "/v1/admin/sensor-sources", contract.SensorSourceRequest{Target: testenv.Target, Producer: producer, Cluster: cluster, NodeUID: nodeUID, NodeName: "e05-conv-worker",
		Kinds: []string{contract.SensorProcessExec, contract.SensorProcessExit, contract.SensorFileAccess, contract.SensorSocket, contract.SensorInventory, contract.SensorGap, contract.SensorHeartbeat}}, nil); err != nil {
		t.Fatal(err)
	}
	var issued contract.IssuedCredential
	if err := admin.Do(ctx, "POST", "/v1/admin/principals", contract.CreatePrincipalRequest{Name: producer, Role: contract.RoleSensor, Target: testenv.Target, Producer: producer}, &issued); err != nil {
		t.Fatal(err)
	}
	tokenFile := filepath.Join(dir, "token-"+producer)
	os.WriteFile(tokenFile, []byte(issued.Token), 0o600)
	keyFile := filepath.Join(dir, "spool.key")
	if _, err := seal.GenerateKeyFile(keyFile, "sensor-spool"); err != nil {
		t.Fatal(err)
	}
	export := filepath.Join(dir, "tetragon.log")
	os.WriteFile(export, nil, 0o600)
	cfg := &Config{Format: ConfigFormat, Revision: 1, Installation: env.Store().Installation(), PlatformURL: env.PlatformURL(), NodeName: "e05-conv-worker",
		StateDir: filepath.Join(dir, "state"), SpoolKeyFile: keyFile, AttributionWaitSeconds: 60,
		Targets:  []TargetConfig{{Target: testenv.Target, Producer: "sns-{node}", TokenFile: filepath.Join(dir, "token-sns-{node}"), Namespaces: []string{"e05-app-a"}, Planes: []string{"process", "file", "flow", "inventory"}}},
		Tetragon: &TetragonConfig{ExportFile: export, Version: "v1.7.1"}}
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	a, err := New(ctx, cfg, kc, slog.New(slog.NewTextHandler(testWriter{t}, nil)))
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() { a.Run(ctx); close(done) }()
	t.Cleanup(func() {
		cancel()
		<-done
		a.Close()
		api.Close()
	})

	// The export arrives before the pod is in the inventory.
	f, _ := os.OpenFile(export, os.O_WRONLY|os.O_APPEND, 0o600)
	for _, l := range fixtureLines(t) {
		f.WriteString(l + "\n")
	}
	f.Close()
	time.Sleep(time.Second)
	fk.added <- clientPodObject()

	// A defender reads what arrived.
	spec := contract.GrantSpec{Principal: env.Principals["defender"].PrincipalID, Targets: []string{testenv.Target}, Capabilities: []string{contract.CapRawRead}, Modes: []string{},
		Constraints: contract.GrantConstraints{MaxDurationSeconds: 900, MaxConcurrentActions: 1, MaxActionsPerHour: 1, MaxImpactFraction: 0.1, OnInsufficientBaseline: "deny",
			MinEvidenceDurability: contract.DurabilityLocalDurable, MaxEvidenceAgeSeconds: 1800, MaxPredicateConditions: 4}}
	if err := admin.Do(ctx, "POST", "/v1/admin/grants", spec, nil); err != nil {
		t.Fatal(err)
	}
	defender := env.Client("defender")
	var execs []contract.SensorObservation
	wantBinaries := []string{"echo", "cat", "nc", "mv", "sleep"}
	deadline := time.Now().Add(20 * time.Second)
	for time.Now().Before(deadline) {
		var page contract.SensorObservationPage
		if err := defender.Do(ctx, "POST", "/v1/sensor/observations/query", contract.SensorQuery{Target: testenv.Target, PodUID: clientPod, Kinds: []string{contract.SensorProcessExec}, Limit: 500}, &page); err != nil {
			t.Fatal(err)
		}
		execs = page.Observations
		present := map[string]bool{}
		for _, obs := range execs {
			if obs.Process != nil {
				present[obs.Process.BinaryName] = true
			}
		}
		complete := len(execs) >= 20
		for _, want := range wantBinaries {
			complete = complete && present[want]
		}
		if complete {
			break
		}
		time.Sleep(200 * time.Millisecond)
	}
	// Ground truth: the client pod ran sh -c true, the echo, exec into
	// sleep, the orphaned sleep, the two cats, the rename, two nc calls
	// (each with runc init and its shell) in this fixture window.
	binaries := map[string]int{}
	for _, o := range execs {
		binaries[o.Process.BinaryName]++
		if o.Workload == nil || o.Workload.PodUID != clientPod || o.Workload.ContainerID != clientCtr || o.Workload.Attribution != contract.AttributionMetadata {
			t.Fatalf("attribution %+v", o.Workload)
		}
		if o.Scope.Cluster != cluster || o.Scope.NodeUID != nodeUID || o.Source.Collector != "tetragon" {
			t.Fatalf("scope/source %+v %+v", o.Scope, o.Source)
		}
	}
	for _, want := range wantBinaries {
		if binaries[want] == 0 {
			t.Fatalf("no %s exec arrived: %v", want, binaries)
		}
	}
	env.WaitFor("sensor terminal-prefix settlement", 8*time.Second, func() bool {
		for _, target := range a.targets {
			var state contract.ProducerState
			if err := target.client.Load().Do(ctx, "GET", "/v1/sensor-producer/state", nil, &state); err != nil {
				return false
			}
			for _, epoch := range state.Epochs {
				if epoch.Epoch == a.sp.Epoch(target.cfg.Target) && epoch.ReplayFloor >= 20 {
					return true
				}
			}
		}
		return false
	})
	// Records of other namespaces (the Tetragon pod itself) never arrive.
	var all contract.SensorObservationPage
	defender.Do(ctx, "POST", "/v1/sensor/observations/query", contract.SensorQuery{Target: testenv.Target, Limit: 500}, &all)
	for _, o := range all.Observations {
		if o.Workload != nil && o.Workload.Namespace != "" && o.Workload.Namespace != "e05-app-a" {
			t.Fatalf("a record of namespace %s reached the target", o.Workload.Namespace)
		}
	}
	// The refused open arrived as a refused file access.
	var files contract.SensorObservationPage
	defender.Do(ctx, "POST", "/v1/sensor/observations/query", contract.SensorQuery{Target: testenv.Target, Kinds: []string{contract.SensorFileAccess}, Limit: 500}, &files)
	refused := false
	for _, o := range files.Observations {
		if o.File.Path == "/e05-scratch/locked" && o.File.Result == contract.FileResultRefused && o.File.Errno == 13 {
			refused = true
		}
	}
	if !refused {
		t.Fatal("the refused open did not arrive")
	}
	// Coverage: the source's heartbeats state its planes.
	// The first heartbeat (before the export was open) truthfully said
	// unavailable; a later one states the planes running.
	states := map[string]string{}
	deadline = time.Now().Add(25 * time.Second)
	for time.Now().Before(deadline) {
		var cov contract.SensorCoverage
		if err := defender.Do(ctx, "GET", "/v1/sensor/coverage?target="+testenv.Target, nil, &cov); err != nil {
			t.Fatal(err)
		}
		// The collector and inventory become ready independently. Require the
		// same snapshot to satisfy every readiness assertion below.
		states = map[string]string{}
		for _, src := range cov.Sources {
			for _, p := range src.Planes {
				states[p.Plane] = p.State
			}
		}
		if states["process"] == contract.CoverageAvailable && states["inventory"] == contract.CoverageAvailable {
			break
		}
		time.Sleep(500 * time.Millisecond)
	}
	if states["process"] != contract.CoverageAvailable || states["inventory"] != contract.CoverageAvailable {
		t.Fatalf("coverage %+v", states)
	}
}

type testWriter struct{ t *testing.T }

func (w testWriter) Write(p []byte) (int, error) {
	w.t.Log(strings.TrimSpace(string(p)))
	return len(p), nil
}
