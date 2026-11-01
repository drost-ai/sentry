package sensorctl

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/drost-ai/sentry/internal/apiclient"
	"github.com/drost-ai/sentry/internal/contract"
	"github.com/drost-ai/sentry/internal/testenv"
)

// fenceFixture is a fake API server with an interception hook, a real
// platform and a one-target profile (KSL-02 to KSL-05 checks).
type fenceFixture struct {
	api  *fakeAPI
	p    *Profile
	k    *Kube
	env  *testenv.Env
	hook atomic.Pointer[func(w http.ResponseWriter, r *http.Request) bool]
}

func newFenceFixture(t *testing.T) *fenceFixture {
	t.Helper()
	env := testenv.Start(t, testenv.Options{NoGateway: true})
	f := &fenceFixture{env: env, api: &fakeAPI{objs: map[string]map[string]any{}, nodes: []string{"node-a", "node-b"}, policies: map[string]string{}}}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if h := f.hook.Load(); h != nil && (*h)(w, r) {
			return
		}
		f.api.ServeHTTP(w, r)
	}))
	t.Cleanup(srv.Close)
	dir := t.TempDir()
	writeFile(t, filepath.Join(dir, "admin.token"), env.AdminToken, 0o600)
	writeFile(t, filepath.Join(dir, "verify.token"), env.Tokens["reader"], 0o600)
	writeFile(t, filepath.Join(dir, "audit-policy.yaml"), "apiVersion: audit.k8s.io/v1\nkind: Policy\nrules:\n  - level: Metadata\n", 0o600)
	raw := map[string]any{
		"format": ProfileFormat, "installation": "e05-fence", "namespace": "e05-fence",
		"kubernetes": map[string]any{"kubeconfig": "fixture.json", "context": "fence"},
		"platform":   map[string]any{"url": strings.Replace(env.PlatformURL(), "http://", "https://", 1), "admin_token_file": "admin.token", "verify_token_file": "verify.token"},
		"image":      map[string]any{"reference": "example.invalid/sentry@sha256:" + strings.Repeat("1", 64), "pull_policy": "Never"},
		"tetragon":   map[string]any{"version": "v1.7.1", "export_dir": "/var/run/cilium/tetragon", "metrics_port": 2112, "policies": map[string]string{}},
		"audit": map[string]any{"log_dir": "/var/log/kubernetes/audit", "log_file": "audit.log", "policy_file": "audit-policy.yaml", "apiserver_version": "v1.36.4",
			"node_selector": map[string]string{"node-role.kubernetes.io/control-plane": ""}},
		"targets":       []any{map[string]any{"target": "demo-web", "namespaces": []string{"e05-app-a"}, "planes": []string{"process", "inventory", "audit"}}},
		"node_selector": map[string]string{"e05": "on"}, "state_file": "sensor-state.json",
	}
	b, _ := json.Marshal(raw)
	writeFile(t, filepath.Join(dir, "profile.json"), string(b), 0o600)
	p, err := LoadProfile(filepath.Join(dir, "profile.json"))
	if err != nil {
		t.Fatal(err)
	}
	p.Platform.URL = env.PlatformURL()
	f.p = p
	f.k = &Kube{Server: srv.URL, Context: "fence", CAFingerprint: strings.Repeat("b", 64), http: srv.Client(), token: "kube-admin-token"}
	return f
}

func (f *fenceFixture) intercept(h func(w http.ResponseWriter, r *http.Request) bool) {
	f.hook.Store(&h)
}

func (f *fenceFixture) apply(t *testing.T) *Plan {
	t.Helper()
	pl, err := BuildPlan(context.Background(), f.p, f.k)
	if err != nil {
		t.Fatal(err)
	}
	if r, err := Apply(context.Background(), f.p, f.k, pl); err != nil || !r.OK {
		t.Fatalf("apply: %v", err)
	}
	return pl
}

func (f *fenceFixture) obj(path string) map[string]any {
	f.api.mu.Lock()
	defer f.api.mu.Unlock()
	return f.api.objs[path]
}

// secretToken is the audit source's token as its Secret holds it (node
// agents hold no token file: they enroll).
func (f *fenceFixture) secretToken(t *testing.T) string {
	t.Helper()
	data := f.obj(secretPath(f.p, secretAuditTokens))["data"].(map[string]any)
	keys := make([]string, 0, len(data))
	for k := range data {
		keys = append(keys, k)
	}
	if len(keys) == 0 {
		t.Fatal("no node token")
	}
	sort.Strings(keys)
	raw, _ := base64.StdEncoding.DecodeString(data[keys[0]].(string))
	return string(raw)
}

func authenticates(token string, env *testenv.Env) bool {
	return apiclient.New(env.PlatformURL(), token, nil).Do(context.Background(), "GET", "/v1/whoami", nil, nil) == nil
}

// A planned Secret that someone else owns, or one with the
// installation's labels its state never recorded, refuses the plan
// before anything changes; its data is never read.
func TestSensorPlanRefusesForeignAndUnrecordedSecrets(t *testing.T) {
	f := newFenceFixture(t)
	path := secretPath(f.p, secretSpoolKey)
	var dataRead atomic.Bool
	f.intercept(func(w http.ResponseWriter, r *http.Request) bool {
		if r.Method == "GET" && r.URL.Path == path && !strings.Contains(r.Header.Get("Accept"), "as=PartialObjectMetadata") {
			dataRead.Store(true)
		}
		return false
	})
	f.api.mu.Lock()
	f.api.objs[path] = map[string]any{"apiVersion": "v1", "kind": "Secret", "metadata": map[string]any{"name": secretSpoolKey, "namespace": "e05-fence", "uid": "theirs"}, "data": map[string]any{"k": "dg=="}}
	f.api.mu.Unlock()
	if _, err := BuildPlan(context.Background(), f.p, f.k); err == nil || !strings.Contains(err.Error(), "Secret "+secretSpoolKey) || !strings.Contains(err.Error(), "not owned") {
		t.Fatalf("a foreign Secret was accepted: %v", err)
	}
	f.api.mu.Lock()
	f.api.objs[path]["metadata"].(map[string]any)["labels"] = map[string]any{"app.kubernetes.io/managed-by": "drostctl", "drost.ai/installation": "e05-fence"}
	f.api.mu.Unlock()
	if _, err := BuildPlan(context.Background(), f.p, f.k); err == nil || !strings.Contains(err.Error(), "never recorded") {
		t.Fatalf("an unrecorded Secret with the installation's labels was adopted: %v", err)
	}
	if dataRead.Load() {
		t.Fatal("planning read a Secret's data")
	}
}

// Rotation refuses before any credential changes when a recorded Secret
// was replaced: the agents keep working credentials.
func TestSensorRotateRefusesReplacedSecretBeforeRotating(t *testing.T) {
	f := newFenceFixture(t)
	f.apply(t)
	token := f.secretToken(t)
	f.api.mu.Lock()
	f.api.objs[secretPath(f.p, secretAuditTokens)]["metadata"].(map[string]any)["uid"] = "replacement"
	f.api.mu.Unlock()
	if _, err := Rotate(context.Background(), f.p, f.k); err == nil || !strings.Contains(err.Error(), "not the recorded object") {
		t.Fatalf("rotation accepted a replaced Secret: %v", err)
	}
	if !authenticates(token, f.env) {
		t.Fatal("a refused rotation still rotated a credential")
	}
	st, _ := LoadState(f.p)
	if st.Operation == nil || st.Operation.Kind != "rotate" || st.Operation.Status != OpFailed {
		t.Fatalf("the refused rotation is not recorded: %+v", st.Operation)
	}
}

// Rotation refuses a recorded producer whose principal is not that
// source's sensor credential (a tampered or stale state).
func TestSensorRotateRefusesPrincipalBoundElsewhere(t *testing.T) {
	f := newFenceFixture(t)
	f.apply(t)
	st, _ := LoadState(f.p)
	st.Producers[0].PrincipalID = f.env.Principals["reader"].PrincipalID
	if err := saveState(f.p, st); err != nil {
		t.Fatal(err)
	}
	if _, err := Rotate(context.Background(), f.p, f.k); err == nil || !strings.Contains(err.Error(), "bound to role reader") {
		t.Fatalf("rotation accepted a principal of another binding: %v", err)
	}
	if !authenticates(f.env.Tokens["reader"], f.env) {
		t.Fatal("the reader's credential was rotated")
	}
}

// A kubeconfig context that now reaches another cluster refuses every
// lifecycle command.
func TestSensorContextDriftRefusesEveryCommand(t *testing.T) {
	f := newFenceFixture(t)
	pl := f.apply(t)
	f.api.mu.Lock()
	f.api.kubeSystemUID = "11111111-2222-4333-8444-555555555555"
	f.api.mu.Unlock()
	ctx := context.Background()
	if _, err := BuildPlan(ctx, f.p, f.k); !errors.Is(err, ErrContextDrift) {
		t.Fatalf("plan: %v", err)
	}
	if _, err := Apply(ctx, f.p, f.k, pl); !errors.Is(err, ErrContextDrift) {
		t.Fatalf("apply: %v", err)
	}
	if _, err := Rotate(ctx, f.p, f.k); !errors.Is(err, ErrContextDrift) {
		t.Fatalf("rotate: %v", err)
	}
	if _, err := Remove(ctx, f.p, f.k); !errors.Is(err, ErrContextDrift) {
		t.Fatalf("remove: %v", err)
	}
	if _, err := Verify(ctx, f.p, f.k, 0); !errors.Is(err, ErrContextDrift) {
		t.Fatalf("verify: %v", err)
	}
	if len(f.obj("/api/v1/namespaces/e05-fence")) == 0 {
		t.Fatal("a refused command changed the cluster")
	}
}

// An apply interrupted mid-way records every step it took and resumes
// with a new plan, keeping the credentials and spool key it created.
func TestSensorInterruptedApplyResumes(t *testing.T) {
	f := newFenceFixture(t)
	ctx := context.Background()
	pl, err := BuildPlan(ctx, f.p, f.k)
	if err != nil {
		t.Fatal(err)
	}
	f.intercept(func(w http.ResponseWriter, r *http.Request) bool {
		if r.Method == "POST" && strings.HasSuffix(r.URL.Path, "/daemonsets") {
			w.WriteHeader(http.StatusServiceUnavailable)
			fmt.Fprint(w, `{}`)
			return true
		}
		return false
	})
	if _, err := Apply(ctx, f.p, f.k, pl); err == nil {
		t.Fatal("the fixture did not interrupt apply")
	}
	st, err := LoadState(f.p)
	if err != nil || st == nil || st.Operation == nil || st.Operation.Status != OpFailed || !strings.Contains(st.Operation.Error, "DaemonSet") {
		t.Fatalf("interrupted state: %v %+v", err, st)
	}
	ds := st.object("/apis/apps/v1/namespaces/e05-fence/daemonsets/sentry-sensor")
	if ds == nil || !ds.OutcomeUnknown || len(st.Producers) != 3 {
		t.Fatalf("the interrupted step is not recorded: %+v", st)
	}
	token := f.secretToken(t)
	key := f.obj(secretPath(f.p, secretSpoolKey))["data"]
	f.hook.Store(nil)
	pl2, err := BuildPlan(ctx, f.p, f.k)
	if err != nil {
		t.Fatal(err)
	}
	if r, err := Apply(ctx, f.p, f.k, pl2); err != nil || !r.OK {
		t.Fatalf("resume: %v", err)
	}
	if f.secretToken(t) != token || fmt.Sprint(f.obj(secretPath(f.p, secretSpoolKey))["data"]) != fmt.Sprint(key) {
		t.Fatal("resuming replaced a credential or the spool key")
	}
	st, _ = LoadState(f.p)
	if st.Operation.Status != OpComplete || st.object("/apis/apps/v1/namespaces/e05-fence/daemonsets/sentry-sensor").UID == "" {
		t.Fatalf("resumed state: %+v", st)
	}
}

// A create whose response was lost (the object exists, the answer was a
// server error) is recorded as an unknown outcome and adopted by the next
// plan by its labels, not refused as unrecorded.
func TestSensorUnknownOutcomeIsAdopted(t *testing.T) {
	f := newFenceFixture(t)
	ctx := context.Background()
	pl, err := BuildPlan(ctx, f.p, f.k)
	if err != nil {
		t.Fatal(err)
	}
	f.intercept(func(w http.ResponseWriter, r *http.Request) bool {
		if r.Method == "POST" && strings.HasSuffix(r.URL.Path, "/configmaps") {
			f.api.ServeHTTP(httptest.NewRecorder(), r) // created ...
			w.WriteHeader(http.StatusGatewayTimeout)   // ... but the answer is lost
			fmt.Fprint(w, `{}`)
			return true
		}
		return false
	})
	if _, err := Apply(ctx, f.p, f.k, pl); err == nil {
		t.Fatal("the fixture did not interrupt apply")
	}
	f.hook.Store(nil)
	pl2, err := BuildPlan(ctx, f.p, f.k)
	if err != nil {
		t.Fatalf("the unknown outcome was not adopted: %v", err)
	}
	cm := "/api/v1/namespaces/e05-fence/configmaps/sentry-sensor-config"
	if o := pl2.Facts.Ownership[cm]; o.State != OwnerOwned || o.UID == "" {
		t.Fatalf("ownership after an unknown outcome: %+v", o)
	}
	if r, err := Apply(ctx, f.p, f.k, pl2); err != nil || !r.OK {
		t.Fatalf("resume: %v", err)
	}
}

// Lifecycle commands that change anything hold the installation's lock.
func TestSensorLifecycleCommandsAreSerialized(t *testing.T) {
	f := newFenceFixture(t)
	pl := f.apply(t)
	unlock, err := lockState(f.p)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if _, err := Apply(ctx, f.p, f.k, pl); !errors.Is(err, ErrBusy) {
		t.Fatalf("apply: %v", err)
	}
	if _, err := Rotate(ctx, f.p, f.k); !errors.Is(err, ErrBusy) {
		t.Fatalf("rotate: %v", err)
	}
	if _, err := Remove(ctx, f.p, f.k); !errors.Is(err, ErrBusy) {
		t.Fatalf("remove: %v", err)
	}
	unlock()
	if _, err := Rotate(ctx, f.p, f.k); err != nil {
		t.Fatalf("rotate after the lock was released: %v", err)
	}
}

// Removal whose deletions are still in progress keeps the sources and
// credentials and its state; once the objects are gone, removing again
// completes.
func TestSensorRemoveResumesAfterPendingDeletion(t *testing.T) {
	f := newFenceFixture(t)
	f.apply(t)
	token := f.secretToken(t)
	f.intercept(func(w http.ResponseWriter, r *http.Request) bool {
		if r.Method == "DELETE" {
			w.WriteHeader(http.StatusAccepted)
			fmt.Fprint(w, `{}`)
			return true
		}
		return false
	})
	ctx := context.Background()
	if r, err := Remove(ctx, f.p, f.k); !errors.Is(err, ErrPendingDeletion) || r.OK {
		t.Fatalf("remove with pending deletions: %v", err)
	}
	st, _ := LoadState(f.p)
	if st.Removed || st.Operation.Status != OpPendingDeletion || len(st.Producers) != 3 || !authenticates(token, f.env) {
		t.Fatalf("pending removal retired sources or lost its state: %+v", st.Operation)
	}
	// The deletions complete (finalizers done).
	f.hook.Store(nil)
	f.api.mu.Lock()
	for path := range f.api.objs {
		if path != "/api/v1/namespaces/e05-fence" {
			delete(f.api.objs, path)
		}
	}
	f.api.mu.Unlock()
	if r, err := Remove(ctx, f.p, f.k); err != nil || !r.OK {
		t.Fatalf("resumed removal: %v", err)
	}
	if authenticates(token, f.env) {
		t.Fatal("a removed source's credential still authenticates")
	}
	var principals contract.PrincipalList
	f.env.AdminClient().Do(ctx, "GET", "/v1/admin/principals", nil, &principals)
	for _, pr := range principals.Principals {
		if pr.Role == contract.RoleSensor && pr.Status == "active" {
			t.Fatalf("sensor credential %s still active", pr.Name)
		}
	}
	if _, err := os.Stat(f.p.Path(f.p.StateFile)); err != nil {
		t.Fatal(err)
	}
}

// An installation applied before node agents enrolled recorded a Secret
// holding every node's token: the next plan lists it under deletes and
// apply deletes it (UID-checked) and confirms it is gone.
func TestSensorApplyDeletesTheDistributedNodeTokens(t *testing.T) {
	f := newFenceFixture(t)
	f.apply(t)
	path := secretPath(f.p, secretTokens)
	f.api.mu.Lock()
	f.api.objs[path] = map[string]any{"apiVersion": "v1", "kind": "Secret", "metadata": map[string]any{"name": secretTokens, "namespace": "e05-fence", "uid": "old-tokens",
		"labels": map[string]any{"app.kubernetes.io/managed-by": "drostctl", "drost.ai/installation": "e05-fence"}}, "data": map[string]any{"token-sn-x": "c3N0X3Nuc194"}}
	f.api.mu.Unlock()
	st, _ := LoadState(f.p)
	st.putObject(OwnedObject{Kind: "Secret", Namespace: "e05-fence", Name: secretTokens, Path: path, UID: "old-tokens"})
	if err := saveState(f.p, st); err != nil {
		t.Fatal(err)
	}
	pl, err := BuildPlan(context.Background(), f.p, f.k)
	if err != nil {
		t.Fatal(err)
	}
	if len(pl.Deletes) != 1 || pl.Deletes[0].Path != path {
		t.Fatalf("deletes %+v", pl.Deletes)
	}
	if r, err := Apply(context.Background(), f.p, f.k, pl); err != nil || !r.OK {
		t.Fatalf("apply: %v", err)
	}
	if f.obj(path) != nil {
		t.Fatal("the node token Secret is still there")
	}
	if st, _ := LoadState(f.p); st.object(path) != nil {
		t.Fatal("the deleted Secret is still recorded")
	}
}

// A state written by drostctl before v2 (its plans' ownership as bare
// strings, no operation record) loads, and the next plan adopts the
// objects it recorded.
func TestSensorV1StateLoads(t *testing.T) {
	f := newFenceFixture(t)
	f.apply(t)
	st, _ := LoadState(f.p)
	var objs []map[string]any
	for _, o := range st.Objects {
		objs = append(objs, map[string]any{"kind": o.Kind, "namespace": o.Namespace, "name": o.Name, "path": o.Path, "uid": o.UID})
	}
	var producers []map[string]any
	for _, op := range st.Producers {
		producers = append(producers, map[string]any{"target": op.Target, "producer": op.Producer, "node_uid": op.NodeUID, "node_name": op.NodeName, "kinds": op.Kinds, "secret": op.Secret, "principal_id": op.PrincipalID})
	}
	v1plan := map[string]any{"format": "drost.sentry.sensor-plan.v1", "installation": "e05-fence", "facts": map[string]any{"cluster": st.Cluster,
		"ownership": map[string]string{"/api/v1/namespaces/e05-fence": "owned", "/api/v1/namespaces/e05-fence/configmaps/sentry-sensor-config": "absent"}}, "digest": strings.Repeat("a", 64)}
	v1 := map[string]any{"format": "drost.sentry.sensor-state.v1", "installation": "e05-fence", "cluster": st.Cluster, "plan_digest": strings.Repeat("a", 64),
		"applied_at": st.AppliedAt, "changed_at": st.ChangedAt, "objects": objs, "producers": producers, "previous": v1plan, "current": v1plan}
	data, _ := json.Marshal(v1)
	if err := os.WriteFile(f.p.Path(f.p.StateFile), data, 0o600); err != nil {
		t.Fatal(err)
	}
	loaded, err := LoadState(f.p)
	if err != nil || loaded.Format != StateFormat || loaded.Current.Facts.Ownership["/api/v1/namespaces/e05-fence"].State != OwnerOwned {
		t.Fatalf("v1 state: %v %+v", err, loaded)
	}
	if _, err := BuildPlan(context.Background(), f.p, f.k); err != nil {
		t.Fatalf("plan over a v1 state: %v", err)
	}
}

// The agents' spools stay on the nodes when they stop, sealed with the
// spool keys (KSL2-02): remove keeps the key Secrets recorded, a reinstall
// adopts them unchanged, and a plan that drops the audit agent keeps its
// key. Only purge-keys deletes them (UID-checked), and only once the
// installation is removed; a reinstall after that generates new keys.
func TestSensorSpoolKeysOutliveRemovalUntilPurged(t *testing.T) {
	f := newFenceFixture(t)
	f.apply(t)
	ctx := context.Background()
	keyOf := func(name string) string {
		t.Helper()
		o := f.obj(secretPath(f.p, name))
		if o == nil {
			return ""
		}
		return o["data"].(map[string]any)["spool.key"].(string)
	}
	node, audit := keyOf(secretSpoolKey), keyOf(secretAuditKey)
	if node == "" || audit == "" || node == audit {
		t.Fatal("fixture keys")
	}
	if _, err := PurgeKeys(ctx, f.p, f.k); err == nil {
		t.Fatal("purge-keys deleted an applied installation's keys")
	}
	// A profile without the audit agent keeps its key.
	noAudit := *f.p
	noAudit.Audit = nil
	noAudit.Targets = append(noAudit.Targets[:0:0], f.p.Targets...)
	noAudit.Targets[0].Planes = []string{"process", "inventory"}
	pl, err := BuildPlan(ctx, &noAudit, f.k)
	if err != nil {
		t.Fatal(err)
	}
	for _, d := range pl.Deletes {
		if d.Kind == "Secret" && IsSpoolKey(d.Name) {
			t.Fatalf("plan deletes spool key %s", d.Name)
		}
	}
	if _, err := Apply(ctx, &noAudit, f.k, pl); err != nil {
		t.Fatal(err)
	}
	if keyOf(secretAuditKey) != audit {
		t.Fatal("dropping the audit agent replaced or deleted its spool key")
	}
	if r, err := Remove(ctx, &noAudit, f.k); err != nil || !r.OK {
		t.Fatalf("remove: %v", err)
	}
	if keyOf(secretSpoolKey) != node || keyOf(secretAuditKey) != audit {
		t.Fatal("remove deleted or changed a spool key")
	}
	if r, err := Remove(ctx, f.p, f.k); err == nil || r.OK {
		t.Fatal("a second remove succeeded")
	}
	// Reinstall: the keys are adopted, not generated.
	if r, err := Apply(ctx, f.p, f.k, mustPlan(t, f)); err != nil || !r.OK || !strings.Contains(strings.Join(r.Steps, "\n"), "existing spool key kept") {
		t.Fatalf("reinstall: %v %v", err, r)
	}
	if keyOf(secretSpoolKey) != node || keyOf(secretAuditKey) != audit {
		t.Fatal("reinstall replaced a spool key")
	}
	if r, err := Remove(ctx, f.p, f.k); err != nil || !r.OK {
		t.Fatalf("second remove: %v", err)
	}
	// A key replaced behind the installation's back is left alone.
	f.api.mu.Lock()
	f.api.objs[secretPath(f.p, secretAuditKey)]["metadata"].(map[string]any)["uid"] = "someone-elses"
	f.api.mu.Unlock()
	r, err := PurgeKeys(ctx, f.p, f.k)
	if err != nil || !r.OK {
		t.Fatalf("purge-keys: %v %v", err, r)
	}
	if f.obj(secretPath(f.p, secretSpoolKey)) != nil || f.obj(secretPath(f.p, secretAuditKey)) == nil {
		t.Fatal("purge-keys deleted the wrong keys")
	}
	st, _ := LoadState(f.p)
	for _, o := range st.Objects {
		if spoolKeySecret(o) {
			t.Fatalf("purged key still recorded: %s", o.Name)
		}
	}
	f.api.mu.Lock()
	delete(f.api.objs, secretPath(f.p, secretAuditKey))
	f.api.mu.Unlock()
	if r, err := Apply(ctx, f.p, f.k, mustPlan(t, f)); err != nil || !r.OK {
		t.Fatalf("reinstall after purge: %v", err)
	}
	if k := keyOf(secretSpoolKey); k == "" || k == node {
		t.Fatal("reinstall after purge did not generate a new key")
	}
}

func mustPlan(t *testing.T, f *fenceFixture) *Plan {
	t.Helper()
	pl, err := BuildPlan(context.Background(), f.p, f.k)
	if err != nil {
		t.Fatal(err)
	}
	return pl
}
