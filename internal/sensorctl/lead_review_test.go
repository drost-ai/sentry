package sensorctl

// Regression tests from the lead's first KS-19 review (product-planning
// reviews/KS-19-f70aa4f.md, KSL-02 to KSL-05), kept as written there.

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/drost-ai/sentry/internal/testenv"
)

type leadFixture struct {
	api              *fakeAPI
	p                *Profile
	k                *Kube
	failConfig       atomic.Bool
	pendingDelete    atomic.Bool
	namespaceDeletes atomic.Int64
}

func newLeadFixture(t *testing.T, names ...string) *leadFixture {
	t.Helper()
	env := testenv.Start(t, testenv.Options{NoGateway: true})
	f := &leadFixture{api: &fakeAPI{objs: map[string]map[string]any{}, nodes: []string{"node-a", "node-b"}, policies: map[string]string{}}}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Seam adapted (builder, after KS-19 f70aa4f): absent objects are now
		// created with a create-only POST to their collection, so the
		// injected failure covers the create as well as the apply. The
		// assertions are the lead's, unchanged.
		if (r.Method == "PATCH" || r.Method == "POST") && strings.Contains(r.URL.Path, "/configmaps") && f.failConfig.Load() {
			w.WriteHeader(http.StatusInternalServerError)
			fmt.Fprint(w, "{}")
			return
		}
		if r.Method == "DELETE" {
			if r.URL.Path == "/api/v1/namespaces/e05-review" {
				f.namespaceDeletes.Add(1)
			}
			if f.pendingDelete.Load() {
				w.WriteHeader(http.StatusAccepted)
				fmt.Fprint(w, "{}")
				return
			}
		}
		f.api.ServeHTTP(w, r)
	}))
	t.Cleanup(srv.Close)
	dir := t.TempDir()
	writeFile(t, filepath.Join(dir, "admin.token"), env.AdminToken, 0600)
	writeFile(t, filepath.Join(dir, "verify.token"), env.Tokens["reader"], 0600)
	var targets []any
	for i, name := range names {
		targets = append(targets, map[string]any{"target": name, "namespaces": []string{fmt.Sprintf("e05-app-%d", i)}, "planes": []string{"process", "inventory"}})
	}
	raw := map[string]any{
		"format": ProfileFormat, "installation": "e05-review", "namespace": "e05-review",
		"kubernetes": map[string]any{"kubeconfig": "fixture.json", "context": "review"},
		"platform":   map[string]any{"url": strings.Replace(env.PlatformURL(), "http://", "https://", 1), "admin_token_file": "admin.token", "verify_token_file": "verify.token"},
		"image":      map[string]any{"reference": "example.invalid/sentry@sha256:" + strings.Repeat("1", 64), "pull_policy": "Never"},
		"tetragon":   map[string]any{"version": "v1.7.1", "export_dir": "/var/run/cilium/tetragon", "metrics_port": 2112, "policies": map[string]string{}},
		"targets":    targets, "node_selector": map[string]string{"e05": "on"}, "state_file": "sensor-state.json",
	}
	b, _ := json.Marshal(raw)
	writeFile(t, filepath.Join(dir, "profile.json"), string(b), 0600)
	p, err := LoadProfile(filepath.Join(dir, "profile.json"))
	if err != nil {
		t.Fatal(err)
	}
	p.Platform.URL = env.PlatformURL()
	f.p = p
	f.k = &Kube{Server: srv.URL, Context: "review", CAFingerprint: strings.Repeat("a", 64), http: srv.Client(), token: "kube-admin-token"}
	return f
}

func (f *leadFixture) apply(t *testing.T) *Plan {
	t.Helper()
	pl, err := BuildPlan(context.Background(), f.p, f.k)
	if err != nil {
		t.Fatal(err)
	}
	if r, err := Apply(context.Background(), f.p, f.k, pl); err != nil || !r.OK {
		t.Fatalf("fixture apply: %v", err)
	}
	return pl
}

func TestLeadSensorSourcesSeparateTargetsAndInstallations(t *testing.T) {
	f := newLeadFixture(t, "demo-web", "second-web")
	pl, err := BuildPlan(context.Background(), f.p, f.k)
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string]string{}
	for _, s := range pl.Sources {
		if previous, ok := seen[s.Producer]; ok && previous != s.Target {
			t.Errorf("principal and Secret key reused by two targets: %s and %s", previous, s.Target)
		}
		seen[s.Producer] = s.Target
	}
	p2 := *f.p
	p2.Installation = "other-install"
	p2.Namespace = "other-review"
	other, err := BuildPlan(context.Background(), &p2, f.k)
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range other.Sources {
		if _, ok := seen[s.Producer]; ok {
			t.Error("a second installation shares the first installation's principal name")
		}
	}
}

func TestLeadSensorPartialApplyIsRecoverableByRemove(t *testing.T) {
	f := newLeadFixture(t, "demo-web")
	pl, err := BuildPlan(context.Background(), f.p, f.k)
	if err != nil {
		t.Fatal(err)
	}
	f.failConfig.Store(true)
	if _, err := Apply(context.Background(), f.p, f.k, pl); err == nil {
		t.Fatal("fixture did not stop apply")
	}
	f.api.mu.Lock()
	made := len(f.api.objs)
	f.api.mu.Unlock()
	if made == 0 {
		t.Fatal("fixture made no partial changes")
	}
	f.failConfig.Store(false)
	r, err := Remove(context.Background(), f.p, f.k)
	if err != nil || !r.OK {
		t.Fatalf("partial apply left %d objects but remove cannot recover: %v", made, err)
	}
}

func TestLeadSensorApplyRefusesRecordedUIDReplacement(t *testing.T) {
	f := newLeadFixture(t, "demo-web")
	pl := f.apply(t)
	f.api.mu.Lock()
	for _, o := range f.api.objs {
		if o["kind"] == "ConfigMap" {
			o["metadata"].(map[string]any)["uid"] = "replacement-uid"
			break
		}
	}
	f.api.mu.Unlock()
	if _, err := Apply(context.Background(), f.p, f.k, pl); err == nil {
		t.Fatal("the old plan accepted a replacement of a recorded object")
	}
}

func TestLeadSensorRemoveWaitsForActualDeletion(t *testing.T) {
	f := newLeadFixture(t, "demo-web")
	f.apply(t)
	f.pendingDelete.Store(true)
	r, err := Remove(context.Background(), f.p, f.k)
	if err == nil && r.OK {
		t.Fatal("remove reported success while every resource remained pending deletion")
	}
	if _, err := os.Stat(f.p.Path(f.p.StateFile)); err != nil {
		t.Error("recovery state was removed before resources disappeared")
	}
}

func TestLeadSensorRemovePreservesUnrecordedNamespaceContents(t *testing.T) {
	f := newLeadFixture(t, "demo-web")
	f.apply(t)
	f.api.mu.Lock()
	f.api.objs["/api/v1/namespaces/e05-review/configmaps/customer-owned"] = map[string]any{
		"apiVersion": "v1", "kind": "ConfigMap", "metadata": map[string]any{"name": "customer-owned", "namespace": "e05-review", "uid": "foreign-object", "labels": map[string]any{"customer.owner": "team"}},
	}
	f.api.mu.Unlock()
	_, _ = Remove(context.Background(), f.p, f.k)
	if f.namespaceDeletes.Load() != 0 {
		t.Fatal("remove requested namespace deletion while an unrecorded customer object remained")
	}
}

func TestLeadSensorCanReinstallAfterRemove(t *testing.T) {
	f := newLeadFixture(t, "demo-web")
	f.apply(t)
	if r, err := Remove(context.Background(), f.p, f.k); err != nil || !r.OK {
		t.Fatalf("fixture removal: %v", err)
	}
	pl, err := BuildPlan(context.Background(), f.p, f.k)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Apply(context.Background(), f.p, f.k, pl); err != nil {
		t.Fatalf("the same supported profile cannot reinstall after removal: %v", err)
	}
}
