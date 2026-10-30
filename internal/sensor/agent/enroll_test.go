package agent

import (
	"context"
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
	"github.com/drost-ai/sentry/internal/satoken/satokentest"
	"github.com/drost-ai/sentry/internal/seal"
	"github.com/drost-ai/sentry/internal/sensor/kube"
	"github.com/drost-ai/sentry/internal/testenv"
)

// A node agent without any credential file enrolls with its pod's
// projected service-account token, delivers with the credential it
// received, and enrolls again by itself when that credential is replaced.
func TestAgentEnrollsAndReenrolls(t *testing.T) {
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
	producer := "sn-" + strings.ReplaceAll(nodeUID, "-", "")[:12] + "-e5"

	admin := env.AdminClient()
	iss := satokentest.NewRSA("https://kubernetes.default.svc.cluster.local", "k1")
	if err := admin.Do(ctx, "PUT", "/v1/admin/sensor-enrollments/e05-dctl", contract.SensorEnrollmentRequest{Cluster: cluster, Issuer: iss.URL,
		Keys: []contract.JWK{iss.JWK()}, Namespace: "e05-sensor", ServiceAccount: "sentry-sensor"}, nil); err != nil {
		t.Fatal(err)
	}
	if err := admin.Do(ctx, "POST", "/v1/admin/sensor-sources", contract.SensorSourceRequest{Target: testenv.Target, Producer: producer, Cluster: cluster, NodeUID: nodeUID, NodeName: "e05-conv-worker",
		Kinds: []string{contract.SensorProcessExec, contract.SensorProcessExit, contract.SensorInventory, contract.SensorGap, contract.SensorHeartbeat}, Enrollment: "e05-dctl"}, nil); err != nil {
		t.Fatal(err)
	}
	// drostctl creates the principal and never keeps its token.
	var issued contract.IssuedCredential
	if err := admin.Do(ctx, "POST", "/v1/admin/principals", contract.CreatePrincipalRequest{Name: producer, Role: contract.RoleSensor, Target: testenv.Target, Producer: producer}, &issued); err != nil {
		t.Fatal(err)
	}
	tokenFile := filepath.Join(dir, "projected-token")
	pod := satokentest.Pod{Namespace: "e05-sensor", ServiceAccount: "sentry-sensor", PodName: "sentry-sensor-x1", PodUID: "11111111-1111-4111-8111-111111111111", NodeName: "e05-conv-worker", NodeUID: nodeUID}
	os.WriteFile(tokenFile, []byte(iss.Token(pod, contract.SensorEnrollmentAudience, time.Now().Add(-time.Minute), 10*time.Minute, nil)), 0o600)
	keyFile := filepath.Join(dir, "spool.key")
	if _, err := seal.GenerateKeyFile(keyFile, "sensor-spool"); err != nil {
		t.Fatal(err)
	}
	export := filepath.Join(dir, "tetragon.log")
	os.WriteFile(export, nil, 0o600)
	cfg := &Config{Format: ConfigFormat, Revision: 1, Installation: env.Store().Installation(), PlatformURL: env.PlatformURL(), NodeName: "e05-conv-worker",
		StateDir: filepath.Join(dir, "state"), SpoolKeyFile: keyFile, Enrollment: &EnrollmentConfig{Binding: "e05-dctl", TokenFile: tokenFile},
		Targets:  []TargetConfig{{Target: testenv.Target, Producer: "sn-{node}-e5", Namespaces: []string{"e05-app-a"}, Planes: []string{"process", "inventory"}}},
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

	spec := contract.GrantSpec{Principal: env.Principals["defender"].PrincipalID, Targets: []string{testenv.Target}, Capabilities: []string{}, Modes: []string{},
		Constraints: contract.GrantConstraints{MaxDurationSeconds: 900, MaxConcurrentActions: 1, MaxActionsPerHour: 1, MaxImpactFraction: 0.1, OnInsufficientBaseline: "deny",
			MinEvidenceDurability: contract.DurabilityLocalDurable, MaxEvidenceAgeSeconds: 1800, MaxPredicateConditions: 4}}
	if err := admin.Do(ctx, "POST", "/v1/admin/grants", spec, nil); err != nil {
		t.Fatal(err)
	}
	defender := env.Client("defender")
	heartbeatAfter := func(after time.Time, within time.Duration) bool {
		deadline := time.Now().Add(within)
		for time.Now().Before(deadline) {
			var page contract.SensorObservationPage
			defender.Do(ctx, "POST", "/v1/sensor/observations/query", contract.SensorQuery{Target: testenv.Target, Kinds: []string{contract.SensorHeartbeat}, Limit: 500}, &page)
			for _, o := range page.Observations {
				if o.Times.ObservedAt.After(after) {
					return true
				}
			}
			time.Sleep(250 * time.Millisecond)
		}
		return false
	}
	start := time.Now()
	if !heartbeatAfter(start.Add(-time.Minute), 20*time.Second) {
		t.Fatal("the enrolled agent delivered nothing")
	}
	if err := apiclientWorks(ctx, env, issued.Token); err == nil {
		t.Fatal("drostctl's creation-time token still works after the agent enrolled")
	}
	// The credential is replaced (a rotation): the agent's deliveries are
	// refused, it enrolls again and keeps delivering.
	if err := admin.Do(ctx, "POST", "/v1/admin/principals/"+issued.Principal.PrincipalID+"/rotate", nil, nil); err != nil {
		t.Fatal(err)
	}
	rotated := time.Now()
	if !heartbeatAfter(rotated, 30*time.Second) {
		t.Fatal("the agent did not enroll again after its credential was replaced")
	}
}

func apiclientWorks(ctx context.Context, env *testenv.Env, token string) error {
	return apiclient.New(env.PlatformURL(), token, nil).Do(ctx, "GET", "/v1/whoami", nil, nil)
}
