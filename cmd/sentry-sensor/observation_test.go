package main

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io/fs"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/drost-ai/sentry/internal/contract"
	"github.com/drost-ai/sentry/internal/seal"
	"github.com/drost-ai/sentry/internal/sensor/agent"
	"github.com/drost-ai/sentry/internal/sensor/cloudwatch/cwtest"
	"github.com/drost-ai/sentry/internal/sensor/kube"
	"github.com/drost-ai/sentry/internal/sensor/spool"
)

const (
	fixtureNodeUID      = "2e98199c-4708-415c-bb8f-fd7322eb5a14"
	fixtureNamespaceUID = "9d2643e6-2801-41b6-815c-f53dc14edde8"
	fixturePodUID       = "28d64e45-61d4-4593-b454-95a1f3739bac"
	fixtureContainer    = "containerd://9395c80134d2195893d44ae1b7c3c2a9c11381e3d44d583bf1c77e027dd3c962"
)

func TestSensorObservationChild(t *testing.T) {
	path := os.Getenv("SENTRY_TEST_OBSERVING_SENSOR_CONFIG")
	if path == "" {
		return
	}
	if err := run(path, slog.New(slog.NewJSONHandler(os.Stderr, nil))); err != nil {
		t.Fatal(err)
	}
}

func canary(t *testing.T, label string) string {
	t.Helper()
	var random [12]byte
	if _, err := rand.Read(random[:]); err != nil {
		t.Fatal(err)
	}
	return label + "-" + hex.EncodeToString(random[:]) + "<&>"
}

func testAppend(t *testing.T, path, data string) {
	t.Helper()
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0600)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.WriteString(data); err != nil {
		f.Close()
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
}

func fixturePod() kube.Pod {
	var pod kube.Pod
	pod.Metadata = kube.ObjectMeta{UID: fixturePodUID, Name: "demo", Namespace: "sample", ResourceVersion: "1"}
	pod.Spec.NodeName = "node-a"
	pod.Status.Phase = "Running"
	pod.Status.ContainerStatuses = []kube.ContainerStatus{{Name: "worker", ContainerID: fixtureContainer}}
	return pod
}

func observingKube(t *testing.T, dir string, denied string) (*agent.KubernetesConfig, chan kube.Pod) {
	t.Helper()
	updates := make(chan kube.Pod, 2)
	api := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/v1/nodes/node-a":
			fmt.Fprintf(w, `{"metadata":{"uid":%q,"name":"node-a"}}`, fixtureNodeUID)
		case "/api/v1/namespaces/kube-system":
			if denied != "" {
				w.WriteHeader(http.StatusForbidden)
				json.NewEncoder(w).Encode(map[string]string{"message": denied})
				return
			}
			fmt.Fprintf(w, `{"metadata":{"uid":%q}}`, fixtureNamespaceUID)
		case "/api/v1/pods":
			if r.URL.Query().Get("watch") == "" {
				json.NewEncoder(w).Encode(map[string]any{"metadata": map[string]string{"resourceVersion": "1"}, "items": []kube.Pod{fixturePod()}})
				return
			}
			flusher := w.(http.Flusher)
			flusher.Flush()
			for {
				select {
				case <-r.Context().Done():
					return
				case pod := <-updates:
					json.NewEncoder(w).Encode(map[string]any{"type": "MODIFIED", "object": pod})
					flusher.Flush()
				}
			}
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(api.Close)
	ca := filepath.Join(dir, "fixture-ca.pem")
	data := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: api.Certificate().Raw})
	if err := os.WriteFile(ca, data, 0600); err != nil {
		t.Fatal(err)
	}
	return &agent.KubernetesConfig{Server: api.URL, CAFile: ca}, updates
}

func observingConfig(t *testing.T, root string, kc *agent.KubernetesConfig, planes ...string) agent.Config {
	t.Helper()
	return agent.Config{Format: agent.ConfigFormat, Activation: agent.ActivationObserving,
		Observation:  &agent.ObservationConfig{ReportDir: filepath.Join(root, "reports")},
		Installation: "synthetic", Revision: 1, NodeName: "node-a", Kubernetes: kc,
		StateDir: filepath.Join(root, "previous-state"),
		Targets:  []agent.TargetConfig{{Target: "sample-target", Producer: "sensor-{node}", Namespaces: []string{"sample"}, Planes: planes}},
	}
}

func launchObservingSensor(t *testing.T, cfg agent.Config, label string) (*exec.Cmd, string) {
	t.Helper()
	dir := filepath.Dir(cfg.Observation.ReportDir)
	path := filepath.Join(dir, label+".json")
	data, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}
	logPath := filepath.Join(dir, label+".log")
	log, err := os.OpenFile(logPath, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		t.Fatal(err)
	}
	binary := os.Getenv("SENTRY_TEST_SENSOR_BINARY")
	var cmd *exec.Cmd
	if binary != "" {
		cmd = exec.Command(binary, "-config", path)
	} else {
		binary, err = os.Executable()
		if err != nil {
			t.Fatal(err)
		}
		cmd = exec.Command(binary, "-test.run=^TestSensorObservationChild$")
		cmd.Env = append(os.Environ(), "SENTRY_TEST_OBSERVING_SENSOR_CONFIG="+path)
	}
	cmd.Stdout, cmd.Stderr = log, log
	if err := cmd.Start(); err != nil {
		log.Close()
		t.Fatal(err)
	}
	log.Close()
	t.Cleanup(func() {
		if cmd.ProcessState == nil {
			cmd.Process.Kill()
			cmd.Wait()
		}
	})
	return cmd, logPath
}

func waitSensorSource(t *testing.T, path string, planes ...string) {
	t.Helper()
	deadline := time.Now().Add(8 * time.Second)
	for time.Now().Before(deadline) {
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		all := true
		for _, plane := range planes {
			all = all && strings.Contains(string(data), `"msg":"sensor observation source ready","plane":"`+plane+`"`)
		}
		if all {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("configured observation sources were not ready in %s", filepath.Base(path))
}

func stopObservingSensor(t *testing.T, cmd *exec.Cmd, abrupt bool) {
	t.Helper()
	sig := syscall.SIGTERM
	if abrupt {
		sig = syscall.SIGKILL
	}
	if err := cmd.Process.Signal(sig); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	select {
	case err := <-done:
		if (err != nil) != abrupt {
			t.Fatalf("wrong sensor exit status: %v", err)
		}
	case <-time.After(10 * time.Second):
		cmd.Process.Kill()
		<-done
		t.Fatal("sensor did not stop")
	}
}

type sensorTestCount struct {
	Kind             string   `json:"kind"`
	Events           uint64   `json:"events"`
	LogBytes         uint64   `json:"log_bytes"`
	EventsBySecond   []uint64 `json:"events_by_second"`
	LogBytesBySecond []uint64 `json:"log_bytes_by_second"`
}

type sensorTestSource struct {
	Plane         string            `json:"plane"`
	Coverage      string            `json:"coverage"`
	Indeterminate bool              `json:"indeterminate"`
	Counts        []sensorTestCount `json:"counts"`
}

func sumObservationReports(t *testing.T, path string) (map[string]sensorTestCount, map[string]sensorTestSource) {
	t.Helper()
	out := map[string]sensorTestCount{}
	sources := map[string]sensorTestSource{}
	files, err := filepath.Glob(filepath.Join(path, "minute-*.json"))
	if err != nil || len(files) == 0 {
		t.Fatalf("expected sensor observation reports: %v", err)
	}
	order := map[string]int64{}
	for _, path := range files {
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		var report struct {
			Format        string             `json:"format"`
			Activation    string             `json:"activation"`
			Minute        int64              `json:"minute_start_unix"`
			TimeBasis     string             `json:"time_basis"`
			TimingUnknown bool               `json:"timing_unknown"`
			Sources       []sensorTestSource `json:"sources"`
		}
		if err := json.Unmarshal(data, &report); err != nil {
			t.Fatal(err)
		}
		if report.Activation != "observing" || report.Format != "drost.sentry.sensor-observation-minute.v2" || report.Minute%60 != 0 ||
			report.TimeBasis != "counted_at_utc" || report.TimingUnknown {
			t.Fatal("unexpected aggregate record")
		}
		for _, source := range report.Sources {
			if report.Minute >= order[source.Plane] {
				sources[source.Plane], order[source.Plane] = source, report.Minute
			}
			for _, count := range source.Counts {
				if len(count.EventsBySecond) != 60 || len(count.LogBytesBySecond) != 60 {
					t.Fatal("sensor report did not provide 60 aligned second bins")
				}
				var events, logBytes uint64
				for second, n := range count.EventsBySecond {
					events += n
					logBytes += count.LogBytesBySecond[second]
				}
				if events != count.Events || logBytes != count.LogBytes {
					t.Fatalf("second-bin totals differ from minute totals for %s", count.Kind)
				}
				cur := out[count.Kind]
				cur.Kind = count.Kind
				cur.Events += count.Events
				cur.LogBytes += count.LogBytes
				out[count.Kind] = cur
			}
		}
	}
	return out, sources
}

func scanObservationCanaries(t *testing.T, dir string, markers ...string) string {
	t.Helper()
	var found string
	if err := filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
		if err != nil || !d.Type().IsRegular() || found != "" {
			return err
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		for _, marker := range markers {
			escaped, _ := json.Marshal(marker)
			for _, value := range []string{marker, string(escaped[1 : len(escaped)-1]), url.QueryEscape(marker),
				base64.StdEncoding.EncodeToString([]byte(marker)), base64.RawStdEncoding.EncodeToString([]byte(marker)),
				base64.URLEncoding.EncodeToString([]byte(marker)), base64.RawURLEncoding.EncodeToString([]byte(marker))} {
				if bytes.Contains(data, []byte(value)) {
					found = path
					return nil
				}
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	return found
}

func seedObservationPriorOutbox(t *testing.T, cfg agent.Config, marker string) (string, [32]byte) {
	t.Helper()
	dir := filepath.Join(cfg.StateDir, "spool")
	key := filepath.Join(filepath.Dir(cfg.StateDir), "prior.key")
	if _, err := seal.GenerateKeyFile(key, "sensor-spool"); err != nil {
		t.Fatal(err)
	}
	sp, err := spool.Open(spool.Options{Dir: dir, KeyFile: key,
		Installation: cfg.Installation, Producers: map[string]string{"sample-target": "previous-producer"}})
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	_, err = sp.Commit([]*contract.SensorRecord{{Identity: contract.EvidenceIdentity{Target: "sample-target"},
		Kind:         contract.SensorProcessExec,
		Source:       contract.SensorSourceInfo{Collector: "tetragon", CollectorVersion: "v1.7.1", PolicyRevision: strings.Repeat("a", 64), NativeID: "old:exec"},
		Scope:        contract.SensorScope{Cluster: contract.ClusterIncarnation("ca", fixtureNamespaceUID), NodeUID: fixtureNodeUID},
		Workload:     &contract.WorkloadRef{Attribution: contract.AttributionUnresolved, Reason: "container_unknown"},
		Times:        contract.SensorTimes{OccurredClock: contract.ClockUnknown, ObservedAt: now},
		Completeness: contract.Completeness{Status: contract.CompletenessComplete},
		Exec: &contract.ProcessExec{Process: contract.ProcessRef{ExecID: "old", PID: 1},
			Acquisition: contract.AcquireKernelEvent, Argv: []byte(marker), ArgvForm: contract.ArgvJoinedLossy}}}, map[string][]byte{"prior-cursor": []byte("prior-state")})
	if closeErr := sp.Close(); err != nil || closeErr != nil {
		t.Fatalf("seed previous spool: %v %v", err, closeErr)
	}
	path := filepath.Join(dir, "spool.db")
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return path, sha256.Sum256(data)
}

func tetraFixture(t *testing.T, kind, marker string) string {
	t.Helper()
	process := map[string]any{"exec_id": "synthetic", "pid": 42, "binary": "/usr/local/bin/fixture", "arguments": marker,
		"pod": map[string]any{"namespace": "sample", "uid": fixturePodUID, "container": map[string]string{"id": fixtureContainer, "name": "worker"}}}
	record := map[string]any{"node_name": "node-a", "time": time.Now().UTC()}
	inner := map[string]any{"process": process}
	switch kind {
	case contract.SensorProcessExec:
		record["process_exec"] = inner
	case contract.SensorProcessExit:
		record["process_exit"] = inner
	case contract.SensorFileAccess:
		inner["function_name"] = "do_sys_openat2"
		inner["args"] = []any{map[string]any{"string_arg": "/tmp/" + marker}}
		inner["return"] = map[string]any{"int_arg": 3}
		record["process_kprobe"] = inner
	case contract.SensorSocket:
		inner["function_name"] = "tcp_connect"
		inner["args"] = []any{map[string]any{"sock_arg": map[string]any{"family": "AF_INET", "protocol": "IPPROTO_TCP",
			"saddr": "192.0.2.1", "daddr": "192.0.2.2", "sport": 1234, "dport": 443, "cookie": "41"}}}
		record["process_kprobe"] = inner
	}
	data, err := json.Marshal(record)
	if err != nil {
		t.Fatal(err)
	}
	return string(data) + "\n"
}

func TestSensorCountOnlySourceKindsPrivacyAndRestart(t *testing.T) {
	root, inputs := t.TempDir(), t.TempDir()
	kc, updates := observingKube(t, inputs, "")
	cfg := observingConfig(t, root, kc, contract.PlaneProcess, contract.PlaneFile, contract.PlaneFlow, contract.PlaneLog, contract.PlaneInventory)
	var uploads atomic.Int64
	platform := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		uploads.Add(1)
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer platform.Close()
	cfg.PlatformURL = platform.URL
	cfg.PlatformCAFile = filepath.Join(root, "unused-platform-ca.pem")
	cfg.SpoolKeyFile = filepath.Join(root, "unused-spool.key")
	cfg.Targets[0].TokenFile = filepath.Join(root, "unused-sensor.token")

	prior := canary(t, "prior")
	spoolPath, before := seedObservationPriorOutbox(t, cfg, prior)
	processMarker, pathMarker, logMarker, malformed := canary(t, "argv"), canary(t, "path"), canary(t, "log"), canary(t, "bad-json")
	tetra := filepath.Join(inputs, "export.jsonl")
	testAppend(t, tetra, tetraFixture(t, contract.SensorProcessExec, prior))
	logRoot := filepath.Join(inputs, "pods")
	logDir := filepath.Join(logRoot, "sample_demo_"+fixturePodUID, "worker")
	if err := os.MkdirAll(logDir, 0700); err != nil {
		t.Fatal(err)
	}
	logPath := filepath.Join(logDir, "0.log")
	prefix := time.Now().UTC().Format(time.RFC3339Nano) + " stdout "
	testAppend(t, logPath, prefix+"F "+prior) // pre-existing unterminated line
	cfg.Tetragon = &agent.TetragonConfig{ExportFile: tetra, Version: "v1.7.1"}
	cfg.CRI = &agent.CRIConfig{PodLogRoot: logRoot}

	cmd, status := launchObservingSensor(t, cfg, "first")
	waitSensorSource(t, status, contract.PlaneProcess, contract.PlaneLog, contract.PlaneInventory)
	for _, kind := range []string{contract.SensorProcessExec, contract.SensorProcessExit, contract.SensorFileAccess, contract.SensorSocket} {
		marker := processMarker
		if kind == contract.SensorFileAccess {
			marker = pathMarker
		}
		testAppend(t, tetra, tetraFixture(t, kind, marker))
	}
	testAppend(t, tetra, `{"process_exec":`+malformed+"\n")
	testAppend(t, logPath, "-ignored-tail\n"+prefix+"P "+logMarker+"\n"+prefix+"F suffix\n")
	pod := fixturePod()
	pod.Metadata.ResourceVersion = "2"
	updates <- pod
	time.Sleep(850 * time.Millisecond)
	stopObservingSensor(t, cmd, false)

	// Historical records and downtime traffic are outside the restarted
	// session's observation window.
	testAppend(t, tetra, tetraFixture(t, contract.SensorProcessExec, prior))
	testAppend(t, logPath, prefix+"F "+prior+"\n")
	cmd, status = launchObservingSensor(t, cfg, "restart")
	waitSensorSource(t, status, contract.PlaneProcess, contract.PlaneLog, contract.PlaneInventory)
	testAppend(t, tetra, tetraFixture(t, contract.SensorProcessExec, processMarker))
	testAppend(t, logPath, prefix+"F new\n")
	time.Sleep(850 * time.Millisecond)
	stopObservingSensor(t, cmd, false)

	counts, _ := sumObservationReports(t, cfg.Observation.ReportDir)
	for kind, n := range map[string]uint64{contract.SensorProcessExec: 2, contract.SensorProcessExit: 1,
		contract.SensorFileAccess: 1, contract.SensorSocket: 1, contract.SensorLogFragment: 3, contract.SensorLogRecord: 1,
		contract.SensorInventory: 1} {
		if counts[kind].Events != n {
			t.Errorf("%s events = %d, want %d", kind, counts[kind].Events, n)
		}
	}
	if counts[contract.SensorLogFragment].LogBytes != uint64(len(logMarker)+len("suffix")+len("new")) || counts[contract.SensorLogRecord].LogBytes != 0 {
		t.Fatal("log bytes were lost or counted twice through a derived record")
	}
	if uploads.Load() != 0 {
		t.Fatal("count-only sensor made a platform request")
	}
	after, err := os.ReadFile(spoolPath)
	if err != nil || sha256.Sum256(after) != before {
		t.Fatalf("count-only sensor changed the prior encrypted outbox: %v", err)
	}
	sp, err := spool.Open(spool.Options{Dir: filepath.Dir(spoolPath), KeyFile: filepath.Join(root, "prior.key"),
		Installation: cfg.Installation, Producers: map[string]string{"sample-target": "previous-producer"}})
	if err != nil {
		t.Fatal(err)
	}
	pending, err := sp.PendingWindow("sample-target", 10, 1<<20)
	if err != nil || len(pending) != 1 || pending[0].Seq != 1 || string(sp.Cursor("prior-cursor")) != "prior-state" {
		sp.Close()
		t.Fatal("ordinary outbox could not resume its prior record and cursor")
	}
	var restored contract.SensorRecord
	if err := json.Unmarshal(pending[0].Record, &restored); err != nil || restored.Exec == nil || string(restored.Exec.Argv) != prior {
		sp.Close()
		t.Fatal("ordinary outbox did not reopen the original pending record")
	}
	if err := sp.Close(); err != nil {
		t.Fatal(err)
	}
	markers := []string{prior, processMarker, pathMarker, logMarker, malformed}
	if found := scanObservationCanaries(t, root, markers...); found != "" {
		t.Fatalf("observing sensor persisted source content at %s", filepath.Base(found))
	}
	for _, plant := range []struct{ path, value string }{
		{filepath.Join(cfg.Observation.ReportDir, "planted"), base64.StdEncoding.EncodeToString([]byte(logMarker))},
		{filepath.Join(cfg.StateDir, "spool", "planted"), url.QueryEscape(pathMarker)},
		{filepath.Join(root, "planted.log"), processMarker},
	} {
		testAppend(t, plant.path, plant.value)
		if scanObservationCanaries(t, root, markers...) != plant.path {
			t.Fatalf("scanner missed the planted %s canary", filepath.Base(plant.path))
		}
		if err := os.Remove(plant.path); err != nil {
			t.Fatal(err)
		}
	}
	t.Log("independent process, file, flow, CRI and inventory counts matched after restart; log sums, no platform requests, outbox digest and three planted surfaces verified")
}

func TestSensorCountOnlyMissingUnavailableAndQuiet(t *testing.T) {
	root, inputs := t.TempDir(), t.TempDir()
	kc, _ := observingKube(t, inputs, "")
	cfg := observingConfig(t, root, kc, contract.PlaneLog, contract.PlaneProcess, contract.PlaneInventory)
	cfg.Tetragon = &agent.TetragonConfig{ExportFile: inputs, Version: "v1.7.1"} // unreadable as an event stream
	cmd, status := launchObservingSensor(t, cfg, "coverage")
	waitSensorSource(t, status, contract.PlaneInventory)
	stopObservingSensor(t, cmd, false)
	counts, sources := sumObservationReports(t, cfg.Observation.ReportDir)
	if sources[contract.PlaneLog].Coverage != "missing" || !sources[contract.PlaneLog].Indeterminate ||
		sources[contract.PlaneProcess].Coverage != "unavailable" || !sources[contract.PlaneProcess].Indeterminate ||
		sources[contract.PlaneInventory].Coverage != "observed" || counts[contract.SensorInventory].Events != 0 {
		t.Fatalf("zero counts hid different source states: %+v", sources)
	}
	if _, err := os.Stat(filepath.Join(cfg.StateDir, "spool")); !os.IsNotExist(err) {
		t.Fatal("observation opened a capture spool")
	}
}

func auditStageFixture(t *testing.T, value, body string) string {
	t.Helper()
	data, err := json.Marshal(map[string]any{
		"kind": "Event", "apiVersion": "audit.k8s.io/v1", "auditID": "8279c846-7976-49c0-8c3c-3c8b775e61f2",
		"level": "RequestResponse", "stage": value, "stageTimestamp": time.Now().UTC(), "verb": "get",
		"requestURI": "/api/v1/namespaces/sample/pods/demo",
		"objectRef":  map[string]string{"resource": "pods", "namespace": "sample", "name": "demo"},
		"user":       map[string]string{"username": "synthetic"}, "requestObject": map[string]string{"note": body},
	})
	if err != nil {
		t.Fatal(err)
	}
	return string(data) + "\n"
}

func TestSensorCountOnlyAuditStagesAndCrash(t *testing.T) {
	root, inputs := t.TempDir(), t.TempDir()
	kc, _ := observingKube(t, inputs, "")
	cfg := observingConfig(t, root, kc, contract.PlaneAudit)
	cfg.NodeName, cfg.Scope = "", agent.ScopeCluster
	cfg.Targets[0].Producer = "sensor-{cluster}"
	path := filepath.Join(inputs, "audit.log")
	cfg.Audit = &agent.AuditConfig{LogFile: path, APIServerVersion: "v1.36.4"}
	body, broken := canary(t, "audit-request"), canary(t, "audit-decode")
	testAppend(t, path, "")

	cmd, status := launchObservingSensor(t, cfg, "audit")
	waitSensorSource(t, status, contract.PlaneAudit)
	received := auditStageFixture(t, "RequestReceived", body)
	testAppend(t, path, received+received+auditStageFixture(t, "ResponseComplete", body)+`{"auditID":`+broken+"\n")
	time.Sleep(500 * time.Millisecond)
	stopObservingSensor(t, cmd, false)
	counts, _ := sumObservationReports(t, cfg.Observation.ReportDir)
	if counts[contract.SensorAudit].Events != 2 || counts[contract.SensorAudit].LogBytes != 0 {
		t.Fatalf("audit stage count %+v; want two distinct stages", counts[contract.SensorAudit])
	}
	cmd, status = launchObservingSensor(t, cfg, "audit-crash")
	waitSensorSource(t, status, contract.PlaneAudit)
	testAppend(t, path, auditStageFixture(t, "ResponseComplete", body))
	time.Sleep(250 * time.Millisecond)
	stopObservingSensor(t, cmd, true)
	if found := scanObservationCanaries(t, root, body, broken); found != "" {
		t.Fatalf("audit process persisted source content at %s", filepath.Base(found))
	}
	if _, err := os.Stat(filepath.Join(cfg.StateDir, "spool")); !os.IsNotExist(err) {
		t.Fatal("audit observation opened a capture spool")
	}
}

func TestSensorCountOnlyRedactsBootstrapSourceErrors(t *testing.T) {
	root, inputs := t.TempDir(), t.TempDir()
	marker := canary(t, "kube-error")
	kc, _ := observingKube(t, inputs, marker)
	cfg := observingConfig(t, root, kc, contract.PlaneInventory)
	cmd, status := launchObservingSensor(t, cfg, "failed")
	if err := cmd.Wait(); err == nil {
		t.Fatal("expected identity verification to fail")
	}
	data, err := os.ReadFile(status)
	if err != nil || !slices.ContainsFunc(strings.Split(string(data), "\n"), func(line string) bool {
		return strings.Contains(line, "observing sensor could not verify cluster identity")
	}) || scanObservationCanaries(t, root, marker) != "" {
		t.Fatal("bootstrap failure included source content or lacked the safe diagnostic")
	}
}

func TestSensorCountOnlyProviderRetainsUncertainCoverage(t *testing.T) {
	root, inputs := t.TempDir(), t.TempDir()
	kc, _ := observingKube(t, inputs, "")
	const group = "/aws/eks/synthetic/cluster"
	provider := cwtest.New(group, time.Now)
	defer provider.Close()
	t.Setenv("AWS_ACCESS_KEY_ID", cwtest.Creds.AccessKeyID)
	t.Setenv("AWS_SECRET_ACCESS_KEY", cwtest.Creds.SecretAccessKey)
	t.Setenv("AWS_SESSION_TOKEN", cwtest.Creds.SessionToken)
	cfg := observingConfig(t, root, kc, contract.PlaneAudit)
	cfg.NodeName, cfg.Scope = "", agent.ScopeCluster
	cfg.Targets[0].Producer = "sensor-{cluster}"
	cfg.Audit = &agent.AuditConfig{APIServerVersion: "v1.36.4", CloudWatch: &agent.CloudWatchConfig{
		Region: cwtest.Region, LogGroup: group, Endpoint: provider.URL, Credentials: "environment", PollSeconds: 1, OverlapSeconds: 10,
	}}
	cmd, _ := launchObservingSensor(t, cfg, "provider")
	wait := func(n int) {
		t.Helper()
		deadline := time.Now().Add(6 * time.Second)
		for time.Now().Before(deadline) {
			if len(provider.Requests()) >= n {
				return
			}
			time.Sleep(20 * time.Millisecond)
		}
		t.Fatal("synthetic provider reader did not poll")
	}
	wait(1)
	body := canary(t, "provider-payload")
	// The event lies inside the reader's overlap, but predates the
	// count-only session and must be excluded.
	now := time.Now()
	provider.Put("kube-apiserver-audit-fixture", "old", now.Add(-5*time.Second), now, auditStageFixture(t, "RequestReceived", body))
	provider.Put("kube-apiserver-audit-fixture", "new", now, now, auditStageFixture(t, "ResponseComplete", body))
	provider.Repeat("new", 2)
	wait(3)
	stopObservingSensor(t, cmd, false)
	counts, sources := sumObservationReports(t, cfg.Observation.ReportDir)
	if counts[contract.SensorAudit].Events != 1 || sources[contract.PlaneAudit].Coverage != "unavailable" ||
		!sources[contract.PlaneAudit].Indeterminate || scanObservationCanaries(t, root, body) != "" {
		t.Fatal("best-effort provider scope counted historical/duplicate traffic or claimed known coverage")
	}
}
