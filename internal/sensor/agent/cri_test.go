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
	"github.com/drost-ai/sentry/internal/sensor/spool"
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

// Found live (KS-15): the agent kept a follower (and its read buffer) open
// for every completed pod's container log until the pod was deleted; with
// a few hundred completed pods on the node its memory reached its limit
// and the kernel killed it. A finished container's log is read to its end
// and then released, and not reopened during the agent's lifetime.
func TestFinishedContainerLogIsReleased(t *testing.T) {
	dir := t.TempDir()
	key := filepath.Join(dir, "spool.key")
	if _, err := seal.GenerateKeyFile(key, "sensor-spool"); err != nil {
		t.Fatal(err)
	}
	sp, err := spool.Open(spool.Options{Dir: filepath.Join(dir, "spool"), KeyFile: key, Installation: "inst", Producers: map[string]string{"demo": "sns-a"}, MaxBytes: 64 << 20})
	if err != nil {
		t.Fatal(err)
	}
	defer sp.Close()
	root := filepath.Join(dir, "pods")
	logDir := filepath.Join(root, "e05-app-a_e05-logger_"+loggerPod, "logger")
	os.MkdirAll(logDir, 0o755)
	fixture, err := os.ReadFile("../cri/testdata/e05-logger-0.log")
	if err != nil {
		t.Fatal(err)
	}
	os.WriteFile(filepath.Join(logDir, "0.log"), fixture, 0o640)
	now := time.Now()
	a := &Agent{cfg: &Config{Installation: "inst", CRI: &CRIConfig{PodLogRoot: root}}, inv: kube.NewInventory(), sp: sp, clock: func() time.Time { return now },
		log: slog.New(slog.NewTextHandler(testWriter{t}, nil)), counterEpoch: "epoch00000000001", stats: map[string]*planeStats{}, sourceState: map[string]string{}, sourceWhy: map[string]string{},
		targets: []*target{{cfg: TargetConfig{Target: "demo"}, producer: "sns-a", ns: map[string]bool{"e05-app-a": true}, planes: map[string]bool{contract.PlaneLog: true}}}}
	a.cluster, a.nodeUID, a.nodeName, a.policyRev = contract.ClusterIncarnation(strings.Repeat("c", 64), kubeSystem), nodeUID, "e05-conv-worker", strings.Repeat("a", 64)
	for _, p := range contract.SensorPlanes {
		a.stats[p] = &planeStats{}
	}
	pod := func(rv string, finished *time.Time) kube.Pod {
		state := map[string]any{"running": map[string]any{"startedAt": now.Add(-time.Hour).Format(time.RFC3339)}}
		if finished != nil {
			state = map[string]any{"terminated": map[string]any{"startedAt": now.Add(-time.Hour).Format(time.RFC3339), "finishedAt": finished.Format(time.RFC3339), "containerID": loggerCtr}}
		}
		raw, _ := json.Marshal(map[string]any{"metadata": map[string]any{"uid": loggerPod, "name": "e05-logger", "namespace": "e05-app-a", "resourceVersion": rv},
			"spec": map[string]any{"nodeName": "e05-conv-worker"}, "status": map[string]any{"phase": "Running",
				"containerStatuses": []map[string]any{{"name": "logger", "containerID": loggerCtr, "state": state}}}})
		var p kube.Pod
		if err := json.Unmarshal(raw, &p); err != nil {
			t.Fatal(err)
		}
		return p
	}
	a.inv.Apply(kube.PodEvent{Type: "ADDED", Pod: pod("1", nil)}, now)
	files, released := map[string]*criFile{}, map[string]bool{}
	ctx := context.Background()
	for i := 0; i < 20 && a.criPass(ctx, files, released); i++ {
	}
	if len(files) != 1 {
		t.Fatalf("running container: %d followers", len(files))
	}
	// Finished a minute ago: read to the end, then released.
	finished := now.Add(-time.Minute)
	a.inv.Apply(kube.PodEvent{Type: "MODIFIED", Pod: pod("2", &finished)}, now)
	a.criPass(ctx, files, released)
	if len(files) != 0 || len(released) != 1 {
		t.Fatalf("finished container: %d followers, %d released", len(files), len(released))
	}
	a.criPass(ctx, files, released)
	if len(files) != 0 {
		t.Fatal("a released log was reopened")
	}
	// Just finished: kept open for the runtime's last writes.
	files, released = map[string]*criFile{}, map[string]bool{}
	recent := now.Add(-5 * time.Second)
	a.inv.Apply(kube.PodEvent{Type: "MODIFIED", Pod: pod("3", &recent)}, now)
	a.criPass(ctx, files, released)
	if len(files) != 1 {
		t.Fatalf("recently finished container: %d followers", len(files))
	}
}

// Found live (KS-15 spool pressure): the follower of a finished container
// whose log rotated while the follower was paused read nothing in one
// pass (the grace period between generations) and was released then,
// losing the newer generation silently. It is released only once drained.
func TestRotatedFinishedLogIsReadBeforeRelease(t *testing.T) {
	dir := t.TempDir()
	key := filepath.Join(dir, "spool.key")
	if _, err := seal.GenerateKeyFile(key, "sensor-spool"); err != nil {
		t.Fatal(err)
	}
	sp, err := spool.Open(spool.Options{Dir: filepath.Join(dir, "spool"), KeyFile: key, Installation: "inst", Producers: map[string]string{"demo": "sns-a"}, MaxBytes: 64 << 20})
	if err != nil {
		t.Fatal(err)
	}
	defer sp.Close()
	logDir := filepath.Join(dir, "pods", "e05-app-a_e05-logger_"+loggerPod, "logger")
	os.MkdirAll(logDir, 0o755)
	logFile := filepath.Join(logDir, "0.log")
	os.WriteFile(logFile, []byte("2026-10-29T18:45:00.000000000Z stdout F before the rotation\n"), 0o640)
	now := time.Now()
	a := &Agent{cfg: &Config{Installation: "inst", CRI: &CRIConfig{PodLogRoot: filepath.Join(dir, "pods")}}, inv: kube.NewInventory(), sp: sp, clock: func() time.Time { return now },
		log: slog.New(slog.NewTextHandler(testWriter{t}, nil)), counterEpoch: "epoch00000000001", stats: map[string]*planeStats{}, sourceState: map[string]string{}, sourceWhy: map[string]string{},
		targets: []*target{{cfg: TargetConfig{Target: "demo"}, producer: "sns-a", ns: map[string]bool{"e05-app-a": true}, planes: map[string]bool{contract.PlaneLog: true}}}}
	a.cluster, a.nodeUID, a.nodeName, a.policyRev = contract.ClusterIncarnation(strings.Repeat("c", 64), kubeSystem), nodeUID, "e05-conv-worker", strings.Repeat("a", 64)
	for _, p := range contract.SensorPlanes {
		a.stats[p] = &planeStats{}
	}
	state := func(finished *time.Time) map[string]any {
		if finished == nil {
			return map[string]any{"running": map[string]any{"startedAt": now.Add(-time.Hour).Format(time.RFC3339)}}
		}
		return map[string]any{"terminated": map[string]any{"startedAt": now.Add(-time.Hour).Format(time.RFC3339), "finishedAt": finished.Format(time.RFC3339), "containerID": loggerCtr}}
	}
	apply := func(rv string, finished *time.Time) {
		raw, _ := json.Marshal(map[string]any{"metadata": map[string]any{"uid": loggerPod, "name": "e05-logger", "namespace": "e05-app-a", "resourceVersion": rv},
			"spec": map[string]any{"nodeName": "e05-conv-worker"}, "status": map[string]any{"phase": "Running",
				"containerStatuses": []map[string]any{{"name": "logger", "containerID": loggerCtr, "state": state(finished)}}}})
		var p kube.Pod
		json.Unmarshal(raw, &p)
		a.inv.Apply(kube.PodEvent{Type: "MODIFIED", Pod: p}, now)
	}
	ctx := context.Background()
	files, released := map[string]*criFile{}, map[string]bool{}
	apply("1", nil)
	for i := 0; i < 5 && a.criPass(ctx, files, released); i++ {
	}
	if len(files) != 1 {
		t.Fatalf("running container: %d followers", len(files))
	}
	// The log rotates, then the container finishes (long ago by the time
	// the follower looks again).
	os.Rename(logFile, filepath.Join(logDir, "0.log.20261029-184557"))
	os.WriteFile(logFile, []byte("2026-10-29T18:46:00.000000000Z stdout F after the rotation\n"), 0o640)
	finished := now.Add(-time.Minute)
	apply("2", &finished)
	read := 0
	for i := 0; i < 50 && len(files) == 1; i++ {
		if a.criPass(ctx, files, released) {
			read++
		}
		time.Sleep(100 * time.Millisecond)
	}
	if len(files) != 0 || len(released) != 1 || read == 0 {
		t.Fatalf("rotated finished log: %d followers, %d released, %d passes read lines", len(files), len(released), read)
	}

	// Restart discovery after the next rename but before the runtime has
	// finished writing to its old inode. The pod is already reported as
	// finished. The renewed follower must not let the empty replacement
	// cause early release, and must seal the old tail through the outbox.
	writer, err := os.OpenFile(logFile, os.O_WRONLY|os.O_APPEND, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer writer.Close()
	rotated := filepath.Join(logDir, "0.log.20261029-184607")
	if err := os.Rename(logFile, rotated); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(logFile, nil, 0o640); err != nil {
		t.Fatal(err)
	}
	files, released = map[string]*criFile{}, map[string]bool{}
	if a.criPass(ctx, files, released) || len(files) != 1 || len(released) != 0 {
		t.Fatal("finished container released during the old inode's temporary EOF")
	}
	const suffix = "e05c-last"
	if _, err := writer.WriteString("2026-10-29T18:46:10.000000000Z stdout F " + suffix + "\n"); err != nil {
		t.Fatal(err)
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	for range 30 {
		a.criPass(ctx, files, released)
		if len(released) == 1 {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	pending, err := a.sp.PendingWindow("demo", 20, 1<<20)
	if err != nil || len(pending) != 3 || len(files) != 0 || len(released) != 1 {
		t.Fatalf("expected three sealed fragments and one drained follower; pending=%d followers=%d released=%d: %v", len(pending), len(files), len(released), err)
	}
	var sealed contract.SensorRecord
	if err := json.Unmarshal(pending[2].Record, &sealed); err != nil || sealed.LogFrag == nil ||
		string(sealed.LogFrag.Content) != suffix || sealed.LogFrag.File.Path != rotated {
		t.Fatalf("finished follower did not seal the final bytes from their original rotated generation: %v", err)
	}
}
