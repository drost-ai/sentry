package main

import (
	"bytes"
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
	"github.com/drost-ai/sentry/internal/gateway"
	"github.com/drost-ai/sentry/internal/platform/sizing"
	"github.com/drost-ai/sentry/internal/sensor/agent"
	"github.com/drost-ai/sentry/internal/sensor/kube"
)

func TestPlatformSizingConsumesCurrentEmitterFiles(t *testing.T) {
	root := t.TempDir()
	start := time.Now().UTC().Truncate(24 * time.Hour).Unix()
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.Copy(io.Discard, r.Body)
		io.WriteString(w, "response")
	}))
	defer upstream.Close()
	gatewayDir := filepath.Join(root, "gateway")
	gw, err := gateway.Open(&gateway.Config{
		Format: gateway.ConfigFormat, Installation: "synthetic", Target: "web", Producer: "gateway",
		Activation: gateway.ActivationObserving, Upstream: upstream.URL, Listen: "127.0.0.1:8080",
		CaptureFailurePolicy: contract.CaptureAvailabilityPreferred,
		Observation:          &gateway.ObservationConfig{ReportDir: gatewayDir, RouteID: "ordinary"},
	}, gateway.Options{Logger: slog.New(slog.NewTextHandler(io.Discard, nil))})
	if err != nil {
		t.Fatal(err)
	}
	defer gw.Close()
	srv := httptest.NewServer(gw.Handler())
	resp, err := srv.Client().Post(srv.URL, "text/plain", strings.NewReader("synthetic"))
	if err != nil {
		srv.Close()
		t.Fatal(err)
	}
	io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	srv.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("observing gateway returned %d", resp.StatusCode)
	}
	if err := gw.Close(); err != nil {
		t.Fatal(err)
	}

	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v1/namespaces/kube-system" {
			http.NotFound(w, r)
			return
		}
		fmt.Fprint(w, `{"metadata":{"uid":"9d2643e6-2801-41b6-815c-f53dc14edde8"}}`)
	}))
	defer api.Close()
	kc, err := kube.New(kube.Config{Server: api.URL, Transport: api.Client().Transport})
	if err != nil {
		t.Fatal(err)
	}
	kc.CAFingerprint = strings.Repeat("b", 64)
	sensorDir, auditFile := filepath.Join(root, "sensor"), filepath.Join(root, "fixture-audit.log")
	if err := os.WriteFile(auditFile, nil, 0600); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	ready := &sensorReadyLog{done: make(chan struct{})}
	sensor, err := agent.New(ctx, &agent.Config{Format: agent.ConfigFormat, Scope: agent.ScopeCluster,
		Revision: 1, Installation: "synthetic", Activation: agent.ActivationObserving, Observation: &agent.ObservationConfig{ReportDir: sensorDir},
		Audit:   &agent.AuditConfig{LogFile: auditFile, APIServerVersion: "v1.34.0"},
		Targets: []agent.TargetConfig{{Target: "web", Producer: "audit-{cluster}", Namespaces: []string{"sample"}, Planes: []string{"audit"}}}},
		kc, slog.New(slog.NewJSONHandler(ready, nil)))
	if err != nil {
		t.Fatal(err)
	}
	defer sensor.Close()
	done := make(chan error, 1)
	go func() { done <- sensor.Run(ctx) }()
	select {
	case <-ready.done:
	case err := <-done:
		t.Fatalf("observing sensor exited early: %v", err)
	case <-time.After(5 * time.Second):
		t.Fatal("synthetic audit reader did not become ready")
	}
	raw := fmt.Sprintf(`{"kind":"Event","apiVersion":"audit.k8s.io/v1","auditID":"8279c846-7976-49c0-8c3c-3c8b775e61f2","level":"Metadata","stage":"ResponseComplete","stageTimestamp":%q,"verb":"get","requestURI":"/api/v1/namespaces/sample/pods/demo","objectRef":{"resource":"pods","namespace":"sample","name":"demo"},"user":{"username":"synthetic"}}`,
		time.Now().UTC().Format(time.RFC3339Nano))
	if err := os.WriteFile(auditFile, append([]byte(raw), '\n'), 0600); err != nil {
		t.Fatal(err)
	}
	time.Sleep(700 * time.Millisecond)
	cancel()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if err := sensor.Close(); err != nil {
		t.Fatal(err)
	}

	scope := func(dir string) map[string]string {
		t.Helper()
		data, err := os.ReadFile(filepath.Join(dir, "scope.json"))
		if err != nil {
			t.Fatal(err)
		}
		var out map[string]string
		if err := json.Unmarshal(data, &out); err != nil {
			t.Fatal(err)
		}
		return out
	}
	g, s := scope(gatewayDir), scope(sensorDir)
	a := sizing.Input{ID: "gateway", Directory: gatewayDir, ConfigSHA256: g["config_sha256"], Gateway: &sizing.GatewayScope{Target: g["target"], Route: g["route_id"]}}
	p, review, state, _ := sizingTestPlan(t, root, sizing.Plan{Format: sizing.PlanFormat, Installation: "synthetic", StartUnix: start, Days: 7,
		Sources: []sizing.Input{
			a,
			{ID: "sensor", Directory: sensorDir, ConfigSHA256: s["config_sha256"], Sensor: &sizing.SensorScope{Cluster: s["cluster"], NodeUID: s["node_uid"],
				Sources: []sizing.SensorBinding{{Target: "web", Plane: "audit", Source: "sentry-audit"}}}},
		}})
	if got := collectSizingFixture(t, p, state); got.Inserted < 2 {
		t.Fatalf("emitter data collection: %+v", got)
	}
	result := readSizingFixture(t, p, review, state)
	if result.Observed.HTTPArrivals != 1 || result.Observed.HTTPCompleted != 1 ||
		result.Observed.SensorTotals == nil || result.Observed.SensorEvents != 1 || result.Envelope != nil || result.Verdict != "insufficient_coverage" {
		t.Fatalf("real emitter files did not preserve activity in the incomplete window: %+v", result.Observed)
	}

	gatewayRoot := t.TempDir()
	p, review, state, _ = sizingTestPlan(t, gatewayRoot, sizing.Plan{
		Format: sizing.PlanFormat, Installation: "synthetic", StartUnix: start, Days: 7, Sources: []sizing.Input{a},
	})
	if got := collectSizingFixture(t, p, state); got.Inserted == 0 {
		t.Fatalf("single-gateway plan did not collect real emitter data: %+v", got)
	}
	gatewayOnly := readSizingFixture(t, p, review, state)
	if gatewayOnly.Observed.HTTPArrivals != 1 || gatewayOnly.Observed.HTTPCompleted != 1 ||
		gatewayOnly.SensorDeployment != "not_deployed" || gatewayOnly.Observed.SensorTotals != nil ||
		gatewayOnly.Envelope != nil || gatewayOnly.Verdict != "insufficient_coverage" {
		t.Fatalf("single-gateway report failed to preserve actual scope and counts: %+v", gatewayOnly)
	}
}

type sensorReadyLog struct {
	once sync.Once
	done chan struct{}
}

func (l *sensorReadyLog) Write(p []byte) (int, error) {
	if bytes.Contains(p, []byte(`"msg":"sensor observation source ready"`)) {
		l.once.Do(func() { close(l.done) })
	}
	return len(p), nil
}
