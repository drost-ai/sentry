package sensorctl

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/drost-ai/sentry/internal/apiclient"
	"github.com/drost-ai/sentry/internal/contract"
	"github.com/drost-ai/sentry/internal/satoken/satokentest"
	"github.com/drost-ai/sentry/internal/sensor/agent"
	"github.com/drost-ai/sentry/internal/testenv"
)

// fakeAPI is a Kubernetes API server for the lifecycle: discovery reads,
// server-side apply (UIDs kept across applies) and UID-conditioned
// deletes.
type fakeAPI struct {
	mu       sync.Mutex
	objs     map[string]map[string]any
	uids     int
	nodes    []string
	policies map[string]string // name -> spec JSON
	// kubeSystemUID names the cluster incarnation (a default when empty);
	// changing it is another cluster behind the same context.
	kubeSystemUID string
	// pods are the agent pods a list returns; with restarting, the first
	// pod's container has restarted once more at every list.
	pods       []map[string]any
	restarting bool
	restarts   int
	// issuer signs the cluster's service-account tokens (created on first
	// use).
	issuer *satokentest.Issuer
}

// saIssuer is the fake cluster's service-account token issuer.
func (f *fakeAPI) saIssuer() *satokentest.Issuer {
	if f.issuer == nil {
		f.issuer = satokentest.NewRSA("https://kubernetes.default.svc.cluster.local", "fake-sa-key")
	}
	return f.issuer
}

// projectedToken is the token the kubelet projects into a node agent pod
// on node (by name) of the fake cluster.
func (f *fakeAPI) projectedToken(namespace, node string, podUID string) string {
	f.mu.Lock()
	defer f.mu.Unlock()
	uid := ""
	for i, n := range f.nodes {
		if n == node {
			uid = fmt.Sprintf("%d0000000-0000-4000-8000-000000000000", i)
		}
	}
	pod := satokentest.Pod{Namespace: namespace, ServiceAccount: "sentry-sensor", PodName: "sentry-sensor-" + node, PodUID: podUID, NodeName: node, NodeUID: uid}
	return f.saIssuer().Token(pod, contract.SensorEnrollmentAudience, time.Now().Add(-time.Minute), 10*time.Minute, nil)
}

func (f *fakeAPI) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if r.Header.Get("Authorization") != "Bearer kube-admin-token" {
		w.WriteHeader(401)
		return
	}
	p := r.URL.Path
	switch {
	case r.Method == "GET" && p == "/.well-known/openid-configuration":
		fmt.Fprintf(w, `{"issuer":%q,"jwks_uri":"https://kubernetes.default.svc/openid/v1/jwks"}`, f.saIssuer().URL)
	case r.Method == "GET" && p == "/openid/v1/jwks":
		// As the API server: the key set only as application/jwk-set+json.
		if !strings.Contains(r.Header.Get("Accept"), "application/jwk-set+json") {
			w.WriteHeader(406)
			fmt.Fprint(w, `{"reason":"NotAcceptable","message":"Available representations: application/jwk-set+json"}`)
			return
		}
		json.NewEncoder(w).Encode(map[string]any{"keys": []contract.JWK{f.saIssuer().JWK()}})
	case r.Method == "GET" && p == "/version":
		fmt.Fprint(w, `{"gitVersion":"v1.36.4"}`)
	case r.Method == "GET" && p == "/api/v1/namespaces/kube-system":
		uid := f.kubeSystemUID
		if uid == "" {
			uid = "9d2643e6-2801-41b6-815c-f53dc14edde8"
		}
		fmt.Fprintf(w, `{"metadata":{"name":"kube-system","uid":%q}}`, uid)
	case r.Method == "GET" && p == "/api/v1/nodes":
		var items []string
		for i, n := range f.nodes {
			items = append(items, fmt.Sprintf(`{"metadata":{"name":%q,"uid":"%d0000000-0000-4000-8000-000000000000","labels":{"e05":"on"}},"status":{"nodeInfo":{"kernelVersion":"6.8.0","containerRuntimeVersion":"containerd://2.3.4"}}}`, n, i))
		}
		fmt.Fprintf(w, `{"items":[%s]}`, strings.Join(items, ","))
	case r.Method == "GET" && p == "/apis/apps/v1/daemonsets":
		fmt.Fprint(w, `{"items":[{"metadata":{"namespace":"tetragon","name":"tetragon"},"spec":{"template":{"spec":{"containers":[{"name":"tetragon","image":"quay.io/cilium/tetragon@sha256:afc9"}]}}}}]}`)
	case r.Method == "GET" && strings.HasSuffix(p, "/pods"):
		if f.restarting && len(f.pods) > 0 {
			f.restarts++
			f.pods[0]["status"] = map[string]any{"containerStatuses": []any{map[string]any{"restartCount": f.restarts}}}
		}
		json.NewEncoder(w).Encode(map[string]any{"items": f.pods})
	case r.Method == "GET" && strings.HasPrefix(p, "/apis/cilium.io/v1alpha1/tracingpolicies/"):
		spec, ok := f.policies[strings.TrimPrefix(p, "/apis/cilium.io/v1alpha1/tracingpolicies/")]
		if !ok {
			w.WriteHeader(404)
			return
		}
		fmt.Fprintf(w, `{"spec":%s}`, spec)
	case r.Method == "GET":
		o, ok := f.objs[p]
		if !ok {
			w.WriteHeader(404)
			fmt.Fprint(w, `{"reason":"NotFound"}`)
			return
		}
		json.NewEncoder(w).Encode(o)
	case r.Method == "PATCH" && r.Header.Get("Content-Type") == "application/apply-patch+yaml" && r.URL.Query().Get("fieldManager") == RotationManager:
		// Another field manager: its fields merge into the object.
		var patch map[string]any
		data, _ := io.ReadAll(r.Body)
		json.Unmarshal(data, &patch)
		obj, ok := f.objs[p]
		if !ok {
			w.WriteHeader(404)
			return
		}
		if want, _ := patch["metadata"].(map[string]any)["uid"].(string); want != obj["metadata"].(map[string]any)["uid"] {
			w.WriteHeader(422)
			fmt.Fprint(w, `{"reason":"Invalid","message":"metadata.uid: field is immutable"}`)
			return
		}
		merge(obj, patch)
		json.NewEncoder(w).Encode(obj)
	case r.Method == "POST" && r.URL.Query().Get("fieldManager") == FieldManager:
		// Create-only: an existing object of the name is a conflict.
		var obj map[string]any
		data, _ := io.ReadAll(r.Body)
		json.Unmarshal(data, &obj)
		md := obj["metadata"].(map[string]any)
		path := p + "/" + md["name"].(string)
		if _, ok := f.objs[path]; ok {
			w.WriteHeader(409)
			fmt.Fprint(w, `{"reason":"AlreadyExists","message":"already exists"}`)
			return
		}
		f.uids++
		md["uid"] = fmt.Sprintf("uid-%d", f.uids)
		f.objs[path] = obj
		w.WriteHeader(201)
		json.NewEncoder(w).Encode(obj)
	case r.Method == "PATCH" && r.Header.Get("Content-Type") == "application/apply-patch+yaml" && r.URL.Query().Get("fieldManager") == FieldManager:
		var obj map[string]any
		data, _ := io.ReadAll(r.Body)
		json.Unmarshal(data, &obj)
		old, ok := f.objs[p]
		if !ok {
			w.WriteHeader(404)
			fmt.Fprint(w, `{"reason":"NotFound"}`)
			return
		}
		// The UID is immutable: an applied UID other than the object's is
		// refused, as the API server does.
		uid := old["metadata"].(map[string]any)["uid"].(string)
		if want, _ := obj["metadata"].(map[string]any)["uid"].(string); want != "" && want != uid {
			w.WriteHeader(422)
			fmt.Fprint(w, `{"reason":"Invalid","message":"metadata.uid: field is immutable"}`)
			return
		}
		obj["metadata"].(map[string]any)["uid"] = uid
		f.objs[p] = obj
		json.NewEncoder(w).Encode(obj)
	case r.Method == "DELETE":
		o, ok := f.objs[p]
		if !ok {
			w.WriteHeader(404)
			return
		}
		var opts struct {
			Preconditions struct {
				UID string `json:"uid"`
			} `json:"preconditions"`
		}
		json.NewDecoder(r.Body).Decode(&opts)
		if opts.Preconditions.UID != o["metadata"].(map[string]any)["uid"] {
			w.WriteHeader(409)
			fmt.Fprint(w, `{"reason":"Conflict","message":"precondition failed: UID"}`)
			return
		}
		delete(f.objs, p)
		fmt.Fprint(w, `{}`)
	default:
		w.WriteHeader(405)
	}
}

func merge(dst, src map[string]any) {
	for k, v := range src {
		if sm, ok := v.(map[string]any); ok {
			if dm, ok := dst[k].(map[string]any); ok {
				merge(dm, sm)
				continue
			}
		}
		dst[k] = v
	}
}

func writeFile(t *testing.T, path, data string, mode os.FileMode) {
	t.Helper()
	if err := os.WriteFile(path, []byte(data), mode); err != nil {
		t.Fatal(err)
	}
}

// TestSensorLifecycle runs plan, apply, re-apply, drift, upgrade and
// removal against a fake API server and a real platform.
func TestSensorLifecycle(t *testing.T) {
	var offset atomic.Int64
	env := testenv.Start(t, testenv.Options{NoGateway: true, PlatformClock: func() time.Time { return time.Now().Add(time.Duration(offset.Load())) }})
	ctx := context.Background()
	api := &fakeAPI{objs: map[string]map[string]any{}, nodes: []string{"node-a", "node-b"},
		policies: map[string]string{"e05-file-observe": `{"kprobes":[{"call":"do_sys_openat2"}]}`, "e05-net-observe": `{"kprobes":[{"call":"tcp_connect"}]}`}}
	srv := httptest.NewTLSServer(api)
	defer srv.Close()
	dir := t.TempDir()
	ca := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw})
	kc := map[string]any{"current-context": "e05", "contexts": []any{map[string]any{"name": "e05", "context": map[string]any{"cluster": "c", "user": "u"}}},
		"clusters": []any{map[string]any{"name": "c", "cluster": map[string]any{"server": srv.URL, "certificate-authority-data": base64.StdEncoding.EncodeToString(ca)}}},
		"users":    []any{map[string]any{"name": "u", "user": map[string]any{"token": "kube-admin-token"}}}}
	kcData, _ := json.Marshal(kc)
	writeFile(t, filepath.Join(dir, "kubeconfig.json"), string(kcData), 0o600)
	writeFile(t, filepath.Join(dir, "admin.token"), env.AdminToken, 0o600)
	writeFile(t, filepath.Join(dir, "verify.token"), env.Tokens["reader"], 0o600)
	readerGrant := contract.GrantSpec{Principal: env.Principals["reader"].PrincipalID, Targets: []string{"demo-web"}, Capabilities: []string{}, Modes: []string{},
		Constraints: contract.GrantConstraints{MaxDurationSeconds: 900, MaxConcurrentActions: 1, MaxActionsPerHour: 1, MaxImpactFraction: 0.1, OnInsufficientBaseline: "deny",
			MinEvidenceDurability: contract.DurabilityLocalDurable, MaxEvidenceAgeSeconds: 600, MaxPredicateConditions: 4}}
	if err := env.AdminClient().Do(ctx, "POST", "/v1/admin/grants", readerGrant, nil); err != nil {
		t.Fatal(err)
	}
	writeFile(t, filepath.Join(dir, "audit-policy.yaml"), "apiVersion: audit.k8s.io/v1\nkind: Policy\nrules:\n  - level: Metadata\n", 0o600)
	profile := func(image string, planes string) *Profile {
		raw := fmt.Sprintf(`{"format":"drost.sentry.sensor-profile.v1","installation":"e05-qual",
			"kubernetes":{"kubeconfig":"kubeconfig.json","context":"e05"},
			"platform":{"url":%q,"admin_token_file":"admin.token","verify_token_file":"verify.token"},
			"namespace":"e05-sentry-sensor","image":{"reference":%q,"pull_policy":"Never"},
			"tetragon":{"version":"v1.7.1","export_dir":"/var/run/cilium/tetragon","metrics_port":2112,"policies":{"e05-file-observe":"file","e05-net-observe":"flow"},"file_probe_dir":"/e05-scratch"},
			"pod_log_root":"/var/log/pods",
			"audit":{"log_dir":"/var/log/kubernetes/audit","log_file":"audit.log","policy_file":"audit-policy.yaml","apiserver_version":"v1.36.4","node_selector":{"node-role.kubernetes.io/control-plane":""}},
			"targets":[{"target":"demo-web","namespaces":["e05-app-a"],"planes":[%s]}],
			"node_selector":{"e05":"on"},"state_file":"sensor-state.json"}`, strings.Replace(env.PlatformURL(), "http://", "https://", 1), image, planes)
		path := filepath.Join(dir, "profile.json")
		writeFile(t, path, raw, 0o600)
		p, err := LoadProfile(path)
		if err != nil {
			t.Fatal(err)
		}
		// The test platform speaks plain HTTP; the profile insists on https.
		p.Platform.URL = env.PlatformURL()
		return p
	}
	const img1 = "e05-sentry-sensor@sha256:" + "1111111111111111111111111111111111111111111111111111111111111111"
	const img2 = "e05-sentry-sensor@sha256:" + "2222222222222222222222222222222222222222222222222222222222222222"
	all := `"process","file","flow","log","inventory","audit"`
	p := profile(img1, all)
	k, err := LoadKubeconfig(p.Path(p.Kubernetes.Kubeconfig), p.Kubernetes.Context)
	if err != nil {
		t.Fatal(err)
	}

	plan, err := BuildPlan(ctx, p, k)
	if err != nil {
		t.Fatal(err)
	}
	if len(plan.Sources) != 3 || plan.Facts.Cluster == "" || len(plan.Facts.Nodes) != 2 || plan.Digest == "" {
		t.Fatalf("plan: %d sources, facts %+v", len(plan.Sources), plan.Facts)
	}
	kinds := map[string]int{}
	for _, o := range plan.Objects {
		kinds[o.Kind]++
		if strings.Contains(fmt.Sprint(o.Body), "sst_") {
			t.Fatal("a credential reached the plan")
		}
	}
	if kinds["DaemonSet"] != 1 || kinds["Deployment"] != 1 || kinds["ClusterRole"] != 2 || kinds["Secret"] != 0 {
		t.Fatalf("plan objects %v", kinds)
	}
	// The agents seal records under the platform's installation, not the
	// profile's (which names drostctl's objects).
	for _, o := range plan.Objects {
		if o.Kind == "ConfigMap" {
			var cfg agentConfig
			json.Unmarshal([]byte(o.Body["data"].(map[string]any)["agent.json"].(string)), &cfg)
			if cfg.Installation != env.Store().Installation() || plan.Facts.PlatformInstallation != env.Store().Installation() {
				t.Fatalf("agent installation %q, platform %q", cfg.Installation, env.Store().Installation())
			}
		}
	}

	// An enforcing policy or a foreign object refuses the plan.
	api.policies["e05-net-observe"] = `{"kprobes":[{"call":"tcp_connect","selectors":[{"matchActions":[{"action":"Sigkill"}]}]}]}`
	if _, err := BuildPlan(ctx, p, k); err == nil || !strings.Contains(err.Error(), "enforcement") {
		t.Fatalf("an enforcing policy was accepted: %v", err)
	}
	api.policies["e05-net-observe"] = `{"kprobes":[{"call":"tcp_connect"}]}`
	api.objs["/api/v1/namespaces/e05-sentry-sensor/configmaps/sentry-sensor-config"] = map[string]any{"metadata": map[string]any{"uid": "theirs", "labels": map[string]any{}}}
	if _, err := BuildPlan(ctx, p, k); err == nil || !strings.Contains(err.Error(), "not owned") {
		t.Fatalf("a foreign object was adopted: %v", err)
	}
	delete(api.objs, "/api/v1/namespaces/e05-sentry-sensor/configmaps/sentry-sensor-config")

	rep, err := Apply(ctx, p, k, plan)
	if err != nil || !rep.OK {
		t.Fatalf("apply: %v %v", err, rep)
	}
	// No node credential is distributed: node agents enroll. Only the audit
	// agent's own credential is in a Secret, mounted by it alone.
	if _, ok := api.objs["/api/v1/namespaces/e05-sentry-sensor/secrets/sentry-sensor-tokens"]; ok {
		t.Fatal("a Secret of node credentials was created")
	}
	audit := api.objs["/api/v1/namespaces/e05-sentry-sensor/secrets/sentry-sensor-audit-token"]["data"].(map[string]any)
	key := api.objs["/api/v1/namespaces/e05-sentry-sensor/secrets/sentry-sensor-spool-key"]["data"].(map[string]any)["spool.key"]
	if len(audit) != 1 || key == nil {
		t.Fatalf("secrets: %d audit tokens, key %v", len(audit), key != nil)
	}
	var enrollments contract.SensorEnrollmentList
	env.AdminClient().Do(ctx, "GET", "/v1/admin/sensor-enrollments", nil, &enrollments)
	if len(enrollments.Enrollments) != 1 || enrollments.Enrollments[0].Binding != "e05-qual" || enrollments.Enrollments[0].Issuer != api.saIssuer().URL ||
		enrollments.Enrollments[0].ServiceAccount != "sentry-sensor" || enrollments.Enrollments[0].Namespace != "e05-sentry-sensor" {
		t.Fatalf("enrollment: %+v", enrollments)
	}
	stData, _ := os.ReadFile(p.Path(p.StateFile))
	info, _ := os.Stat(p.Path(p.StateFile))
	if strings.Contains(string(stData), "sst_") || info.Mode().Perm() != 0o600 {
		t.Fatalf("state file holds a credential or is not owner-only (%v)", info.Mode())
	}
	var sources contract.SensorSourceList
	env.AdminClient().Do(ctx, "GET", "/v1/admin/sensor-sources?target=demo-web", nil, &sources)
	if len(sources.Sources) != 3 {
		t.Fatalf("platform sources: %d", len(sources.Sources))
	}

	// Verification counts only evidence produced after the change: a
	// rolled-out workload whose planes were verified before it does not
	// pass; heartbeats with probes after it do, once every plane held its
	// window with evidence inside it, and no window holds while the
	// sources keep stating loss (partial).
	for path, o := range api.objs {
		switch {
		case strings.HasSuffix(path, "/daemonsets/sentry-sensor"):
			o["metadata"].(map[string]any)["generation"] = 1
			o["status"] = map[string]any{"observedGeneration": 1, "desiredNumberScheduled": 2, "updatedNumberScheduled": 2, "numberAvailable": 2}
		case strings.HasSuffix(path, "/deployments/sentry-sensor-audit"):
			o["metadata"].(map[string]any)["generation"] = 1
			o["status"] = map[string]any{"observedGeneration": 1, "updatedReplicas": 1, "availableReplicas": 1, "replicas": 1}
		}
	}
	st0, _ := LoadState(p)
	// Each node's agent enrolls with its pod's projected token and receives
	// its own node's credential only.
	nodeTokens := map[string]string{}
	enroll := func(node, podUID string) {
		t.Helper()
		var res contract.SensorEnrollResult
		if err := apiclient.New(env.PlatformURL(), "", nil).Do(ctx, "POST", "/v1/sensor-enrollment",
			contract.SensorEnrollRequest{Binding: "e05-qual", Token: api.projectedToken("e05-sentry-sensor", node, podUID)}, &res); err != nil {
			t.Fatalf("enroll %s: %v", node, err)
		}
		if len(res.Credentials) != 1 || res.NodeName != node {
			t.Fatalf("node %s received %+v", node, res.Credentials)
		}
		nodeTokens[res.Credentials[0].Producer] = res.Credentials[0].Token
	}
	enroll("node-a", "a0000000-0000-4000-8000-00000000000a")
	enroll("node-b", "b0000000-0000-4000-8000-00000000000b")
	// Each producer numbers its records contiguously, as an agent does: a
	// skipped sequence is a stated loss.
	seqs := map[string]uint64{}
	post := func(src Source, rec contract.SensorRecord) {
		t.Helper()
		seqs[src.Producer]++
		c := apiclient.New(env.PlatformURL(), nodeTokens[src.Producer], nil)
		epoch := "epochabcdefghijklm"
		c.Do(ctx, "POST", "/v1/sensor-producer/epochs", contract.ProducerEpochRequest{Epoch: epoch}, nil)
		now := time.Now().UTC()
		rec.Format = contract.FormatSensorRecord
		rec.Identity = contract.EvidenceIdentity{Installation: env.Store().Installation(), Target: src.Target, Producer: src.Producer, Epoch: epoch, Sequence: seqs[src.Producer]}
		rec.Source = contract.SensorSourceInfo{Collector: "sentry-sensor", CollectorVersion: "test", PolicyRevision: strings.Repeat("a", 64), NativeID: rec.Kind}
		rec.Scope = contract.SensorScope{Cluster: plan.Facts.Cluster, NodeUID: src.NodeUID, NodeName: src.NodeName}
		rec.Times = contract.SensorTimes{OccurredClock: contract.ClockUnknown, ObservedAt: now, SealedAt: now}
		rec.Completeness = contract.Completeness{Status: contract.CompletenessComplete}
		var receipt contract.ProducerBatchReceipt
		if err := c.Do(ctx, "POST", "/v1/sensor-producer/record-batches", contract.SensorBatch{Format: contract.FormatSensorBatch, Records: []contract.SensorRecord{rec}}, &receipt); err != nil || receipt.Results[0].Status != contract.BatchCommitted {
			t.Fatalf("%s of %s: %v %+v", rec.Kind, src.Producer, err, receipt)
		}
	}
	heartbeat := func(src Source, probeAt time.Time) {
		t.Helper()
		hb := contract.SensorRecord{Kind: contract.SensorHeartbeat, Heartbeat: &contract.SensorHeartbeatInfo{IntervalSeconds: 10}}
		pa := probeAt.UTC()
		planes := []string{"process", "file", "flow", "log", "inventory"}
		if src.NodeUID == "" {
			planes = []string{"audit"}
		}
		for _, pl := range planes {
			ps := contract.PlaneStatus{Plane: pl, State: contract.SourceAvailable, CounterEpoch: "epoch0001", LossKnown: true}
			if pl != "inventory" {
				ps.ProbeVerifiedAt = &pa
			}
			hb.Heartbeat.Planes = append(hb.Heartbeat.Planes, ps)
		}
		post(src, hb)
	}
	// gap states one lost process event.
	gap := func(src Source) {
		t.Helper()
		now := time.Now().UTC()
		post(src, contract.SensorRecord{Kind: contract.SensorGap, Gap: &contract.SensorGapInfo{Plane: "process", Reason: contract.GapKernelDrop, FirstAt: now, LastAt: now, Count: 1, CountKnown: true}})
	}
	var nodeSources []Source
	for _, s := range plan.Sources {
		if s.NodeUID != "" {
			nodeSources = append(nodeSources, s)
		}
	}
	for _, s := range nodeSources {
		heartbeat(s, st0.ChangedAt.Add(-time.Minute))
	}
	res, err := Verify(ctx, p, k, 0)
	if err != nil || res.OK {
		t.Fatalf("verify with probes from before the change: %v %+v", err, res)
	}
	for _, vs := range res.Sources {
		if vs.Node != "" && (vs.OK || !strings.Contains(vs.Planes["process"], "no probe verified since the change")) {
			t.Fatalf("stale probe accepted: %+v", vs)
		}
	}
	verifyWindow, verifyPoll = time.Second, 50*time.Millisecond
	defer func() { verifyWindow, verifyPoll = 60*time.Second, 3*time.Second }()
	// verifyWhile runs verify while the sources state a heartbeat (and,
	// with lossy, the node sources a gap) every 150 ms; with restarting,
	// verify finds an agent container restarted again at every reading.
	api.mu.Lock()
	api.pods = []map[string]any{{"metadata": map[string]any{"uid": "a1"}, "status": map[string]any{"containerStatuses": []any{map[string]any{"restartCount": 0}}}}}
	api.mu.Unlock()
	verifyWhile := func(sources []Source, lossy, restarting bool) *VerifyResult {
		t.Helper()
		api.mu.Lock()
		api.restarting = restarting
		api.mu.Unlock()
		defer func() {
			api.mu.Lock()
			api.restarting = false
			api.mu.Unlock()
		}()
		done := make(chan *VerifyResult, 1)
		go func() {
			res, err := Verify(ctx, p, k, 3*time.Second)
			if err != nil {
				t.Error(err)
			}
			done <- res
		}()
		for {
			select {
			case res := <-done:
				return res
			case <-time.After(150 * time.Millisecond):
				for _, s := range sources {
					heartbeat(s, time.Now())
					if lossy && s.NodeUID != "" {
						gap(s)
					}
				}

			}
		}
	}
	res = verifyWhile(nodeSources, false, false)
	for _, vs := range res.Sources {
		if vs.Node != "" && (!vs.OK || !strings.Contains(vs.Planes["process"], "stable")) {
			t.Fatalf("fresh probes not accepted: %+v", vs)
		}
		if vs.Node == "" && vs.OK {
			t.Fatal("the audit source passed without any evidence")
		}
	}
	if res.OK || res.Status != VerifyUnverified {
		t.Fatalf("verification without audit evidence: %s", res.Status)
	}
	for _, s := range plan.Sources {
		if s.NodeUID == "" {
			raw, _ := base64.StdEncoding.DecodeString(audit[firstKey(audit)].(string))
			nodeTokens[s.Producer] = string(raw)
		}
	}
	if res = verifyWhile(plan.Sources, false, false); !res.OK || res.Status != VerifyHealthy {
		t.Fatalf("every source held its window: %s %+v", res.Status, res.Sources)
	}
	if res = verifyWhile(plan.Sources, false, true); res.OK || res.Status != VerifyPartial || !strings.Contains(fmt.Sprint(res.Sources), "last by a rollout step or an agent restart") {
		t.Fatalf("restarting agents: %s %+v", res.Status, res.Sources)
	}
	res = verifyWhile(plan.Sources, true, false)
	if res.OK || res.Status != VerifyPartial {
		t.Fatalf("lossy sources: %s", res.Status)
	}
	for _, vs := range res.Sources {
		if vs.Node != "" && (vs.OK || !strings.Contains(vs.Planes["process"], "degraded")) {
			t.Fatalf("a lossy source held its window: %+v", vs)
		}
	}
	for _, s := range plan.Sources {
		if s.NodeUID == "" {
			delete(nodeTokens, s.Producer) // node credentials only, below
		}
	}

	// Re-planning after the apply decides the same; its ownership now
	// binds every created object's UID (so its digest differs), and
	// re-applying it keeps credentials and keys.
	again, err := BuildPlan(ctx, p, k)
	if err != nil || again.Digest == plan.Digest || fmt.Sprint(again.Sources) != fmt.Sprint(plan.Sources) || len(again.Objects) != len(plan.Objects) {
		t.Fatalf("re-plan: %v", err)
	}
	for path, o := range again.Facts.Ownership {
		if o.State != OwnerOwned || o.UID == "" {
			t.Fatalf("re-plan ownership of %s: %+v", path, o)
		}
	}
	if _, err := Apply(ctx, p, k, again); err != nil {
		t.Fatal(err)
	}
	audit2 := api.objs["/api/v1/namespaces/e05-sentry-sensor/secrets/sentry-sensor-audit-token"]["data"].(map[string]any)
	key2 := api.objs["/api/v1/namespaces/e05-sentry-sensor/secrets/sentry-sensor-spool-key"]["data"].(map[string]any)["spool.key"]
	if fmt.Sprint(audit2) != fmt.Sprint(audit) || key2 != key {
		t.Fatal("a re-apply replaced credentials or the spool key")
	}
	for producer, tok := range nodeTokens {
		if err := apiclient.New(env.PlatformURL(), tok, nil).Do(ctx, "GET", "/v1/whoami", nil, nil); err != nil {
			t.Fatalf("a re-apply invalidated the enrolled credential of %s", producer)
		}
	}

	// Rotation: a new audit token in its Secret, the old one refused, the
	// agents rolled (the node agents' re-enrollment rotates theirs), the
	// plan's fields untouched.
	oldToken, _ := base64.StdEncoding.DecodeString(audit2[firstKey(audit2)].(string))
	if rot, err := Rotate(ctx, p, k); err != nil || !rot.OK {
		t.Fatalf("rotate: %v %v", err, rot)
	}
	audit3 := api.objs["/api/v1/namespaces/e05-sentry-sensor/secrets/sentry-sensor-audit-token"]["data"].(map[string]any)
	if fmt.Sprint(audit3) == fmt.Sprint(audit2) || len(audit3) != 1 {
		t.Fatal("rotation did not replace the audit token")
	}
	if err := apiclient.New(env.PlatformURL(), string(oldToken), nil).Do(ctx, "GET", "/v1/whoami", nil, nil); err == nil {
		t.Fatal("a rotated-out token still authenticates")
	}
	before := map[string]string{}
	for k, v := range nodeTokens {
		before[k] = v
	}
	// The rolled agent's new pod enrolls once the old pod has been silent
	// for the platform's enrollment lease.
	offset.Add(int64(31 * time.Second))
	enroll("node-a", "a1000000-0000-4000-8000-00000000000a")
	for producer, tok := range before {
		works := apiclient.New(env.PlatformURL(), tok, nil).Do(ctx, "GET", "/v1/whoami", nil, nil) == nil
		if (nodeTokens[producer] != tok) == works {
			t.Fatalf("after the new pod enrolled, the old credential of %s works: %v", producer, works)
		}
	}
	dsAfter := fmt.Sprint(api.objs["/apis/apps/v1/namespaces/e05-sentry-sensor/daemonsets/sentry-sensor"])
	if !strings.Contains(dsAfter, "credentials-rotated-at") || !strings.Contains(dsAfter, img1) {
		t.Fatal("the DaemonSet was not rolled, or lost its plan fields")
	}

	// Drift: a node joined since the plan was reviewed.
	api.nodes = append(api.nodes, "node-c")
	if _, err := Apply(ctx, p, k, plan); !errors.Is(err, ErrDrift) {
		t.Fatalf("drift: %v", err)
	}
	api.nodes = api.nodes[:2]

	// Upgrade: a new image keeps producers; the previous plan is kept.
	p2 := profile(img2, all)
	up, err := BuildPlan(ctx, p2, k)
	if err != nil || up.Digest == plan.Digest {
		t.Fatalf("upgrade plan: %v", err)
	}
	if _, err := Apply(ctx, p2, k, up); err != nil {
		t.Fatal(err)
	}
	st, _ := LoadState(p2)
	if st.Previous == nil || st.Previous.Digest != again.Digest || len(st.Producers) != 3 {
		t.Fatalf("state after upgrade: previous %v, %d producers", st.Previous != nil, len(st.Producers))
	}
	ds := api.objs["/apis/apps/v1/namespaces/e05-sentry-sensor/daemonsets/sentry-sensor"]
	if !strings.Contains(fmt.Sprint(ds), img2) {
		t.Fatal("the DaemonSet was not upgraded")
	}

	// A plane change is a new producer: the old one is retired and its
	// credential revoked.
	p3 := profile(img2, `"process","flow","inventory","audit"`)
	changed, err := BuildPlan(ctx, p3, k)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Apply(ctx, p3, k, changed); err != nil {
		t.Fatal(err)
	}
	env.AdminClient().Do(ctx, "GET", "/v1/admin/sensor-sources?target=demo-web", nil, &sources)
	retired := 0
	for _, s := range sources.Sources {
		if s.RetiredAt != nil {
			retired++
		}
	}
	if len(sources.Sources) != 5 || retired != 2 {
		t.Fatalf("sources after a plane change: %d, %d retired", len(sources.Sources), retired)
	}

	// Removal deletes exactly the recorded objects, keeps the namespace
	// (it may hold objects the installation does not own), the spool keys
	// (the nodes keep the spools sealed with them) and evidence, and
	// leaves a removed state.
	rm, err := Remove(ctx, p3, k)
	if err != nil || !rm.OK {
		t.Fatalf("remove: %v %v", err, rm)
	}
	for path := range api.objs {
		if path == "/api/v1/namespaces/e05-sentry-sensor" || path == secretPath(p, secretSpoolKey) || path == secretPath(p, secretAuditKey) {
			continue
		}
		if strings.Contains(path, "e05-sentry-sensor") || strings.Contains(path, "drost-sentry-sensor") {
			t.Fatalf("left behind: %s", path)
		}
	}
	if _, ok := api.objs["/api/v1/namespaces/e05-sentry-sensor"]; !ok {
		t.Fatal("removal deleted the namespace")
	}
	if st, err := LoadState(p); err != nil || st == nil || !st.Removed || len(st.Producers) != 0 || len(st.Objects) != 3 {
		t.Fatalf("state after removal: %v %+v", err, st)
	}
	for _, name := range []string{secretSpoolKey, secretAuditKey} {
		if _, ok := api.objs[secretPath(p, name)]; !ok {
			t.Fatalf("removal deleted %s", name)
		}
	}
	if archived, _ := filepath.Glob(p.Path(p.StateFile) + ".removed-*"); len(archived) != 1 {
		t.Fatalf("archived states: %v", archived)
	}
	var principals contract.PrincipalList
	env.AdminClient().Do(ctx, "GET", "/v1/admin/principals", nil, &principals)
	for _, pr := range principals.Principals {
		if pr.Role == contract.RoleSensor && pr.Status != "revoked" {
			t.Fatalf("sensor credential %s still active", pr.Name)
		}
	}
	env.AdminClient().Do(ctx, "GET", "/v1/admin/sensor-enrollments", nil, &enrollments)
	if len(enrollments.Enrollments) != 0 {
		t.Fatalf("the enrollment outlived the removal: %+v", enrollments)
	}
}

// The node agent holds no credential: its DaemonSet mounts no token
// Secret, only a projected service-account token for the platform's
// audience, and its configuration enrolls instead of naming token files.
func TestRenderedNodeAgentHoldsNoCredential(t *testing.T) {
	p := &Profile{Format: ProfileFormat, Installation: "e05-qual", Namespace: "e05-sentry-sensor", dir: t.TempDir()}
	p.Platform.URL = "https://10.89.0.1:28490"
	p.Image.Reference, p.Image.PullPolicy = "e05-sentry-sensor@sha256:"+strings.Repeat("1", 64), "Never"
	p.Tetragon.Version, p.Tetragon.ExportDir, p.Tetragon.MetricsPort = "v1.7.1", "/var/run/cilium/tetragon", 2112
	p.Targets = append(p.Targets, struct {
		Target             string   `json:"target"`
		Namespaces         []string `json:"namespaces"`
		Planes             []string `json:"planes"`
		AuditNamespaces    []string `json:"audit_namespaces,omitempty"`
		AuditClusterScoped bool     `json:"audit_cluster_scoped,omitempty"`
	}{Target: "e05-app", Namespaces: []string{"e05-app-a"}, Planes: []string{"process", "inventory"}})
	var ds, cm map[string]any
	for _, o := range render(p, renderInput{PlatformInstallation: "e05-qual", Cluster: "kc_" + strings.Repeat("0", 32)}) {
		switch o.Kind {
		case "DaemonSet":
			ds = o.Body
		case "ConfigMap":
			cm = o.Body
		}
	}
	spec := ds["spec"].(map[string]any)["template"].(map[string]any)["spec"].(map[string]any)
	if cmd := spec["containers"].([]map[string]any)[0]["command"].([]string); len(cmd) != 1 || cmd[0] != "/sentry/sentry-sensor" {
		t.Fatalf("the node agent does not run the release image's agent: %v", cmd)
	}
	projected := false
	for _, v := range spec["volumes"].([]map[string]any) {
		if sec, ok := v["secret"].(map[string]any); ok && sec["secretName"] != secretSpoolKey {
			t.Fatalf("the node agent mounts Secret %v", sec["secretName"])
		}
		if pr, ok := v["projected"].(map[string]any); ok {
			sat := pr["sources"].([]map[string]any)[0]["serviceAccountToken"].(map[string]any)
			projected = sat["audience"] == contract.SensorEnrollmentAudience && sat["expirationSeconds"] == 600
		}
	}
	if !projected {
		t.Fatal("no projected token for the platform's audience")
	}
	var cfg agentConfig
	json.Unmarshal([]byte(cm["data"].(map[string]any)["agent.json"].(string)), &cfg)
	if cfg.Enrollment == nil || cfg.Enrollment.Binding != "e05-qual" || cfg.Targets[0].TokenFile != "" {
		t.Fatalf("agent configuration: enrollment %+v, token file %q", cfg.Enrollment, cfg.Targets[0].TokenFile)
	}
}

func firstKey(m map[string]any) string {
	for k := range m {
		return k
	}
	return ""
}

// TestRenderedAgentConfigs loads every agent configuration drostctl renders
// with the agent's own LoadConfig: the mirrored document stays the agent's.
func TestRenderedAgentConfigs(t *testing.T) {
	dir := t.TempDir()
	p := &Profile{Format: ProfileFormat, Installation: "e05-qual", Namespace: "e05-sentry-sensor", PodLogRoot: "/var/log/pods", dir: dir}
	p.Platform.URL = "https://10.89.0.1:28490"
	p.Image.Reference, p.Image.PullPolicy = "e05-sentry-sensor@sha256:"+strings.Repeat("1", 64), "Never"
	p.Tetragon.Version, p.Tetragon.ExportDir, p.Tetragon.MetricsPort = "v1.7.1", "/var/run/cilium/tetragon", 2112
	p.Tetragon.Policies = map[string]string{"e05-net-observe": "flow"}
	p.Audit = &AuditSource{LogDir: "/var/log/kubernetes/audit", LogFile: "audit.log", APIServerVersion: "v1.36.4", NodeSelector: map[string]string{"a": "b"}}
	p.Targets = append(p.Targets, struct {
		Target             string   `json:"target"`
		Namespaces         []string `json:"namespaces"`
		Planes             []string `json:"planes"`
		AuditNamespaces    []string `json:"audit_namespaces,omitempty"`
		AuditClusterScoped bool     `json:"audit_cluster_scoped,omitempty"`
	}{Target: "e05-app", Namespaces: []string{"e05-app-a"}, Planes: []string{"process", "flow", "log", "inventory", "audit"}})
	objs := render(p, renderInput{Policies: []Policy{{Name: "e05-net-observe", Plane: "flow", Spec: json.RawMessage(`{"kprobes":[]}`)}}, PlatformCA: []byte("ca"), AuditPolicy: []byte("policy"), PlatformInstallation: "e05-qual"})
	t.Setenv("NODE_NAME", "e05-conv-worker")
	t.Setenv("HOST_IP", "10.89.0.2")
	loaded := 0
	for _, o := range objs {
		if o.Kind != "ConfigMap" {
			continue
		}
		data := o.Body["data"].(map[string]any)
		path := filepath.Join(dir, o.Name+".json")
		writeFile(t, path, data["agent.json"].(string), 0o600)
		// Policy files named by the configuration are mounted next to it.
		for name, v := range data {
			if strings.HasPrefix(name, "policy-") || name == "audit-policy.yaml" {
				writeFile(t, filepath.Join(dir, name), v.(string), 0o600)
			}
		}
		raw, _ := os.ReadFile(path)
		fixed := strings.ReplaceAll(string(raw), confDir, dir)
		writeFile(t, path, fixed, 0o600)
		cfg, err := agent.LoadConfig(path)
		if err != nil {
			t.Fatalf("%s: %v\n%s", o.Name, err, fixed)
		}
		if _, err := cfg.PolicyRevision(); err != nil {
			t.Fatalf("%s policy revision: %v", o.Name, err)
		}
		loaded++
	}
	if loaded != 2 {
		t.Fatalf("agent configurations loaded: %d", loaded)
	}
}

// The EKS audit agent reads CloudWatch with the role its service account
// is annotated with: no host path, non-root, the spool on the operator's
// claim, and an agent configuration the agent itself accepts.
func TestRenderedCloudWatchAuditAgent(t *testing.T) {
	dir := t.TempDir()
	p := &Profile{Format: ProfileFormat, Installation: "e05-eks", Namespace: "drost-sentry", PodLogRoot: "/var/log/pods", dir: dir}
	p.Platform.URL = "https://sentry.internal:28490"
	p.Image.Reference, p.Image.PullPolicy = "registry.example/sentry-sensor@sha256:"+strings.Repeat("1", 64), "IfNotPresent"
	p.Tetragon.Version, p.Tetragon.ExportDir, p.Tetragon.MetricsPort = "v1.7.1", "/var/run/cilium/tetragon", 2112
	p.Audit = &AuditSource{APIServerVersion: "v1.33.5-eks-113cf36", CloudWatch: &CloudWatchSource{Region: "us-west-2", LogGroup: "/aws/eks/e05/cluster",
		Credentials: "web_identity", RoleARN: "arn:aws:iam::111122223333:role/drost-sentry-audit-reader", StateClaim: "sentry-audit-state", MaxRequestsPerSecond: 1}}
	p.Targets = append(p.Targets, struct {
		Target             string   `json:"target"`
		Namespaces         []string `json:"namespaces"`
		Planes             []string `json:"planes"`
		AuditNamespaces    []string `json:"audit_namespaces,omitempty"`
		AuditClusterScoped bool     `json:"audit_cluster_scoped,omitempty"`
	}{Target: "e05-app", Namespaces: []string{"e05-app-a"}, Planes: []string{"process", "audit"}})
	p.StateFile, p.Kubernetes.Kubeconfig = "state.json", "kubeconfig.json"
	p.Platform.AdminTokenFile, p.Platform.VerifyTokenFile = "admin.token", "verify.token"
	if err := p.Validate(); err != nil {
		t.Fatal(err)
	}
	objs := render(p, renderInput{PlatformInstallation: "e05-eks"})
	var sa, dep, cm map[string]any
	for _, o := range objs {
		switch {
		case o.Kind == "ServiceAccount" && o.Name == "sentry-sensor-audit":
			sa = o.Body
		case o.Kind == "Deployment" && o.Name == "sentry-sensor-audit":
			dep = o.Body
		case o.Kind == "ConfigMap" && o.Name == "sentry-sensor-audit-config":
			cm = o.Body
		}
	}
	if ann := sa["metadata"].(map[string]any)["annotations"].(map[string]any); ann["eks.amazonaws.com/role-arn"] != p.Audit.CloudWatch.RoleARN {
		t.Fatalf("service account annotations %v", ann)
	}
	raw, _ := json.Marshal(dep)
	for _, banned := range []string{"hostPath", `"runAsUser":0`, "tolerations", "audit-policy"} {
		if strings.Contains(string(raw), banned) {
			t.Fatalf("the CloudWatch audit Deployment has %s: %s", banned, raw)
		}
	}
	for _, want := range []string{`"claimName":"sentry-audit-state"`, `"runAsNonRoot":true`, `"fsGroup":65532`, `"fsGroupChangePolicy":"OnRootMismatch"`} {
		if !strings.Contains(string(raw), want) {
			t.Fatalf("the CloudWatch audit Deployment lacks %s: %s", want, raw)
		}
	}
	pod := dep["spec"].(map[string]any)["template"].(map[string]any)["spec"].(map[string]any)
	init := pod["initContainers"].([]map[string]any)[0]
	main := pod["containers"].([]map[string]any)[0]
	if init["image"] != main["image"] || !reflect.DeepEqual(init["args"], []string{"prepare-audit-spool-key"}) {
		t.Fatal("stock renderer did not select the same shipped init image")
	}
	for _, tc := range []struct {
		container map[string]any
		mounts    []map[string]any
	}{
		{init, []map[string]any{
			{"name": "spool-key", "mountPath": "/etc/drost-sentry/sensor-projected-key", "readOnly": true},
			{"name": "private-spool-key", "mountPath": keyDir},
			{"name": "state", "mountPath": stateDir},
		}},
		{main, []map[string]any{
			{"name": "state", "mountPath": stateDir},
			{"name": "config", "mountPath": confDir, "readOnly": true},
			{"name": "tokens", "mountPath": tokenDir, "readOnly": true},
			{"name": "private-spool-key", "mountPath": keyDir, "readOnly": true},
		}},
	} {
		if !reflect.DeepEqual(tc.container["volumeMounts"], tc.mounts) {
			t.Fatalf("unexpected private mount layout: %v", tc.container["volumeMounts"])
		}
	}
	volumes := pod["volumes"].([]map[string]any)
	if !reflect.DeepEqual(volumes[3], map[string]any{"name": "spool-key", "secret": map[string]any{
		"secretName": secretAuditKey, "defaultMode": 0o440}}) ||
		!reflect.DeepEqual(volumes[4], map[string]any{"name": "private-spool-key", "emptyDir": map[string]any{
			"medium": "Memory", "sizeLimit": "1Mi"}}) {
		t.Fatalf("audit key did not stay in its existing Secret and private memory volume: %v", volumes)
	}
	// The native API merges Volume entries by name. If POST's create
	// manager still owns secret, SSA from drostctl can retain it when
	// another VolumeSource field is added to the same entry.
	legacyKey := map[string]any{"name": "spool-key", "secret": map[string]any{
		"secretName": secretAuditKey, "defaultMode": 0o440}}
	mergeOtherManager := func(desired map[string]any) map[string]any {
		merged := map[string]any{}
		for k, v := range legacyKey {
			merged[k] = v
		}
		for k, v := range desired {
			merged[k] = v
		}
		return merged
	}
	if oldMerged := mergeOtherManager(map[string]any{"name": "spool-key", "emptyDir": map[string]any{"medium": "Memory"}}); oldMerged["secret"] == nil || oldMerged["emptyDir"] == nil {
		t.Fatal("the modeled legacy create-manager collision was not reproduced")
	}
	if merged := mergeOtherManager(volumes[3]); !reflect.DeepEqual(merged, legacyKey) {
		t.Fatalf("update changed the legacy Secret volume source: %v", merged)
	}
	path := filepath.Join(dir, "audit.json")
	writeFile(t, path, strings.ReplaceAll(cm["data"].(map[string]any)["agent.json"].(string), confDir, dir), 0o600)
	t.Setenv("HOST_IP", "")
	cfg, err := agent.LoadConfig(path)
	if err != nil {
		t.Fatal(err)
	}
	if cw := cfg.Audit.CloudWatch; cw == nil || cw.LogGroup != "/aws/eks/e05/cluster" || cw.Credentials != "web_identity" || cfg.Audit.LogFile != "" {
		t.Fatalf("agent audit config %+v", cfg.Audit)
	}
	// Without a claim or a pinned node the spool would not survive
	// rescheduling.
	p.Audit.CloudWatch.StateClaim = ""
	if err := p.Validate(); err == nil {
		t.Fatal("a CloudWatch audit agent without durable state validated")
	}
}
