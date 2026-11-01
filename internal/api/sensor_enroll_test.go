package api_test

import (
	"context"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/drost-ai/sentry/internal/apiclient"
	"github.com/drost-ai/sentry/internal/contract"
	"github.com/drost-ai/sentry/internal/satoken/satokentest"
	"github.com/drost-ai/sentry/internal/testenv"
)

const (
	enrollNodeA = "2e98199c-4708-415c-bb8f-fd7322eb5a14"
	enrollNodeB = "46bab59a-7686-4c3e-9a51-1b1d3ef0f5a2"
)

// A node agent enrolls with its pod's projected service-account token and
// receives the credentials of exactly its own node's sources registered
// through its binding; every enrollment rotates them, a replaced pod
// cannot take them back, and tokens of another audience, account, issuer
// or lifetime are refused.
func TestSensorEnrollmentIssuesOnlyTheNodesOwnCredentials(t *testing.T) {
	var offset atomic.Int64
	env := testenv.Start(t, testenv.Options{NoGateway: true, PlatformClock: func() time.Time { return time.Now().Add(time.Duration(offset.Load())) }})
	admin := env.AdminClient()
	ctx := context.Background()
	iss := satokentest.NewRSA("https://kubernetes.default.svc.cluster.local", "k1")
	binding := contract.SensorEnrollmentRequest{Cluster: sensorCluster, Issuer: iss.URL, Keys: []contract.JWK{iss.JWK()}, Namespace: "e05-sensor", ServiceAccount: "sentry-sensor"}
	var b contract.SensorEnrollment
	if err := admin.Do(ctx, "PUT", "/v1/admin/sensor-enrollments/e05-dctl", binding, &b); err != nil || b.Revision != 1 || b.Audience != contract.SensorEnrollmentAudience {
		t.Fatalf("register enrollment: %v %+v", err, b)
	}
	weak := binding
	weak.Keys = []contract.JWK{{Kty: "RSA", N: "AQAB", E: "AQAB"}}
	if err := admin.Do(ctx, "PUT", "/v1/admin/sensor-enrollments/weak", weak, nil); apiCode(err) != contract.ErrInvalidRequest {
		t.Fatalf("unusable keys accepted: %v", err)
	}
	other := binding
	other.ServiceAccount = "other-agent"
	if err := admin.Do(ctx, "PUT", "/v1/admin/sensor-enrollments/other", other, nil); err != nil {
		t.Fatal(err)
	}
	kinds := []string{contract.SensorProcessExec, contract.SensorProcessExit, contract.SensorGap, contract.SensorHeartbeat}
	register := func(producer, node, enrollment string) {
		t.Helper()
		req := contract.SensorSourceRequest{Target: testenv.Target, Producer: producer, Cluster: sensorCluster, NodeUID: node, NodeName: "n", Kinds: kinds, Enrollment: enrollment}
		if err := admin.Do(ctx, "POST", "/v1/admin/sensor-sources", req, nil); err != nil {
			t.Fatalf("register %s: %v", producer, err)
		}
		if err := admin.Do(ctx, "POST", "/v1/admin/principals", contract.CreatePrincipalRequest{Name: producer, Role: contract.RoleSensor, Target: testenv.Target, Producer: producer}, nil); err != nil {
			t.Fatalf("credential %s: %v", producer, err)
		}
	}
	register("sn-a", enrollNodeA, "e05-dctl")
	register("sn-b", enrollNodeB, "e05-dctl")
	register("sn-a-other", enrollNodeA, "other")
	register("sn-a-distributed", enrollNodeA, "")
	if err := admin.Do(ctx, "POST", "/v1/admin/sensor-sources", contract.SensorSourceRequest{Target: testenv.Target, Producer: "sn-x", Cluster: sensorCluster, NodeUID: enrollNodeA, Kinds: kinds, Enrollment: "absent"}, nil); apiCode(err) != contract.ErrConflict {
		t.Fatalf("a source of an unregistered enrollment: %v", err)
	}

	pod := func(uid, node, nodeUID string) satokentest.Pod {
		return satokentest.Pod{Namespace: "e05-sensor", ServiceAccount: "sentry-sensor", PodName: "sentry-sensor-" + uid[:5], PodUID: uid, NodeName: node, NodeUID: nodeUID}
	}
	enroll := func(token string) (contract.SensorEnrollResult, error) {
		var out contract.SensorEnrollResult
		err := apiclient.New(env.PlatformURL(), "", nil).Do(ctx, "POST", "/v1/sensor-enrollment", contract.SensorEnrollRequest{Binding: "e05-dctl", Token: token}, &out)
		return out, err
	}
	works := func(token string) bool {
		return apiclient.New(env.PlatformURL(), token, nil).Do(ctx, "GET", "/v1/whoami", nil, nil) == nil
	}
	now := time.Now()
	pod1 := pod("11111111-1111-4111-8111-111111111111", "node-a", enrollNodeA)
	res, err := enroll(iss.Token(pod1, contract.SensorEnrollmentAudience, now.Add(-time.Minute), 10*time.Minute, nil))
	if err != nil {
		t.Fatalf("enroll: %v", err)
	}
	if len(res.Credentials) != 1 || res.Credentials[0].Producer != "sn-a" || res.NodeUID != enrollNodeA || res.PodUID != pod1.PodUID || !works(res.Credentials[0].Token) {
		t.Fatalf("node A received %+v", res)
	}
	first := res.Credentials[0].Token
	podB := pod("33333333-3333-4333-8333-333333333333", "node-b", enrollNodeB)
	if res, err := enroll(iss.Token(podB, contract.SensorEnrollmentAudience, now.Add(-time.Minute), 10*time.Minute, nil)); err != nil || len(res.Credentials) != 1 || res.Credentials[0].Producer != "sn-b" {
		t.Fatalf("node B received %+v (%v)", res, err)
	}

	// Refused tokens.
	for name, tok := range map[string]string{
		"API server audience": iss.Token(pod1, "https://kubernetes.default.svc", now, 10*time.Minute, nil),
		"another account":     iss.Token(satokentest.Pod{Namespace: "e05-sensor", ServiceAccount: "default", PodName: "x", PodUID: pod1.PodUID, NodeName: "node-a", NodeUID: enrollNodeA}, contract.SensorEnrollmentAudience, now, 10*time.Minute, nil),
		"another issuer":      satokentest.NewRSA(iss.URL, "k1").Token(pod1, contract.SensorEnrollmentAudience, now, 10*time.Minute, nil),
		"long-lived":          iss.Token(pod1, contract.SensorEnrollmentAudience, now, 48*time.Hour, nil),
		"expired":             iss.Token(pod1, contract.SensorEnrollmentAudience, now.Add(-time.Hour), 10*time.Minute, nil),
	} {
		if _, err := enroll(tok); apiCode(err) != contract.ErrUnauthenticated {
			t.Errorf("%s: %v", name, err)
		}
	}
	if err := apiclient.New(env.PlatformURL(), "", nil).Do(ctx, "POST", "/v1/sensor-enrollment", contract.SensorEnrollRequest{Binding: "nope", Token: "a.b.c"}, nil); apiCode(err) != contract.ErrUnauthenticated {
		t.Fatalf("unknown binding: %v", err)
	}
	if !works(first) {
		t.Fatal("a refused enrollment rotated a credential")
	}

	// The pod that replaces pod1 on node A takes over once pod1 has been
	// silent for the lease; pod1's credential stops working and pod1 cannot
	// take it back.
	offset.Store(int64(31 * time.Second))
	now = now.Add(31 * time.Second)
	pod2 := pod("22222222-2222-4222-8222-222222222222", "node-a", enrollNodeA)
	res2, err := enroll(iss.Token(pod2, contract.SensorEnrollmentAudience, now, 10*time.Minute, nil))
	if err != nil || len(res2.Credentials) != 1 || works(first) || !works(res2.Credentials[0].Token) {
		t.Fatalf("replacement enrollment: %v %+v (old credential works: %v)", err, res2, works(first))
	}
	if _, err := enroll(iss.Token(pod1, contract.SensorEnrollmentAudience, now.Add(-time.Minute), 10*time.Minute, nil)); apiCode(err) != contract.ErrConflict {
		t.Fatalf("a replaced pod took the credential back: %v", err)
	}
	if res3, err := enroll(iss.Token(pod2, contract.SensorEnrollmentAudience, now.Add(time.Second), 10*time.Minute, nil)); err != nil || works(res2.Credentials[0].Token) || !works(res3.Credentials[0].Token) {
		t.Fatalf("re-enrollment by the same pod: %v", err)
	}

	// A retired source and a removed binding end enrollment.
	if err := admin.Do(ctx, "POST", "/v1/admin/sensor-sources/retire", contract.SensorSourceRetireRequest{Target: testenv.Target, Producer: "sn-b", Reason: "test"}, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := enroll(iss.Token(podB, contract.SensorEnrollmentAudience, now.Add(time.Second), 10*time.Minute, nil)); apiCode(err) != contract.ErrConflict {
		t.Fatalf("a retired source enrolled: %v", err)
	}
	if err := admin.Do(ctx, "DELETE", "/v1/admin/sensor-enrollments/e05-dctl", nil, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := enroll(iss.Token(pod2, contract.SensorEnrollmentAudience, now.Add(2*time.Second), 10*time.Minute, nil)); apiCode(err) != contract.ErrUnauthenticated {
		t.Fatalf("enrollment through a removed binding: %v", err)
	}
	var list contract.SensorEnrollmentList
	if err := admin.Do(ctx, "GET", "/v1/admin/sensor-enrollments", nil, &list); err != nil || len(list.Enrollments) != 1 || list.Enrollments[0].Binding != "other" {
		t.Fatalf("enrollments: %v %+v", err, list)
	}
}

// KS-19 KSL2-01: a node's enrolled pod is replaced only by another pod once
// it has shown no sign of life (its enrollment or its sources' deliveries,
// on the platform's clock) for the lease, and a replaced pod is fenced for
// good, whatever the issue times of its tokens: equal or later issue times
// do not let it regain the node. The node's own pod refreshes at any time.
// Fences survive a restart and a binding update, and end with the binding.
func TestSupersededSensorPodsAreFenced(t *testing.T) {
	var offset atomic.Int64
	clock := func() time.Time { return time.Now().Add(time.Duration(offset.Load())) }
	advance := func(d time.Duration) { offset.Add(int64(d)) }
	env := testenv.Start(t, testenv.Options{NoGateway: true, PlatformClock: clock})
	admin := env.AdminClient()
	ctx := context.Background()
	iss := satokentest.NewRSA("https://kubernetes.default.svc.cluster.local", "k1")
	binding := contract.SensorEnrollmentRequest{Cluster: sensorCluster, Issuer: iss.URL, Keys: []contract.JWK{iss.JWK()}, Namespace: "e05-sensor", ServiceAccount: "sentry-sensor"}
	if err := admin.Do(ctx, "PUT", "/v1/admin/sensor-enrollments/e05-dctl", binding, nil); err != nil {
		t.Fatal(err)
	}
	kinds := []string{contract.SensorProcessExec, contract.SensorGap, contract.SensorHeartbeat}
	if err := admin.Do(ctx, "POST", "/v1/admin/sensor-sources", contract.SensorSourceRequest{Target: testenv.Target, Producer: "sn-a", Cluster: sensorCluster, NodeUID: enrollNodeA, NodeName: "node-a", Kinds: kinds, Enrollment: "e05-dctl"}, nil); err != nil {
		t.Fatal(err)
	}
	if err := admin.Do(ctx, "POST", "/v1/admin/principals", contract.CreatePrincipalRequest{Name: "sn-a", Role: contract.RoleSensor, Target: testenv.Target, Producer: "sn-a"}, nil); err != nil {
		t.Fatal(err)
	}
	pod := func(uid string) satokentest.Pod {
		return satokentest.Pod{Namespace: "e05-sensor", ServiceAccount: "sentry-sensor", PodName: "sentry-sensor-" + uid[:5], PodUID: uid, NodeName: "node-a", NodeUID: enrollNodeA}
	}
	token := func(p satokentest.Pod, issued time.Time) string {
		return iss.Token(p, contract.SensorEnrollmentAudience, issued, 10*time.Minute, nil)
	}
	enroll := func(tok string) (contract.SensorEnrollResult, error) {
		var out contract.SensorEnrollResult
		err := apiclient.New(env.PlatformURL(), "", nil).Do(ctx, "POST", "/v1/sensor-enrollment", contract.SensorEnrollRequest{Binding: "e05-dctl", Token: tok}, &out)
		return out, err
	}
	refused := func(what string, err error, reason string) {
		t.Helper()
		if apiCode(err) != contract.ErrConflict || !strings.Contains(err.Error(), reason) {
			t.Fatalf("%s: %v", what, err)
		}
	}
	podA, podB, podC := pod("aaaaaaaa-1111-4111-8111-111111111111"), pod("bbbbbbbb-2222-4222-8222-222222222222"), pod("cccccccc-3333-4333-8333-333333333333")
	issued := clock().Add(-time.Second)

	resA, err := enroll(token(podA, issued))
	if err != nil {
		t.Fatalf("pod A: %v", err)
	}
	// Another pod with an identical token issue time does not replace a
	// live pod.
	_, err = enroll(token(podB, issued))
	refused("pod B while pod A is alive", err, "was alive")
	// Pod A's deliveries keep it alive.
	advance(20 * time.Second)
	cred := apiclient.New(env.PlatformURL(), resA.Credentials[0].Token, nil)
	if err := cred.Do(ctx, "POST", "/v1/sensor-producer/epochs", contract.ProducerEpochRequest{Epoch: sensorEpoch}, nil); err != nil {
		t.Fatal(err)
	}
	hb := contract.SensorRecord{Format: contract.FormatSensorRecord, Kind: contract.SensorHeartbeat,
		Identity:     contract.EvidenceIdentity{Installation: env.Store().Installation(), Target: testenv.Target, Producer: "sn-a", Epoch: sensorEpoch, Sequence: 1},
		Source:       contract.SensorSourceInfo{Collector: "sentry-sensor", CollectorVersion: "test", PolicyRevision: strings.Repeat("a", 64), NativeID: "hb-1"},
		Scope:        contract.SensorScope{Cluster: sensorCluster, NodeUID: enrollNodeA, NodeName: "node-a"},
		Times:        contract.SensorTimes{OccurredClock: contract.ClockUnknown, ObservedAt: clock(), SealedAt: clock()},
		Completeness: contract.Completeness{Status: contract.CompletenessComplete},
		Heartbeat:    &contract.SensorHeartbeatInfo{IntervalSeconds: 10, Planes: []contract.PlaneStatus{{Plane: contract.PlaneProcess, State: contract.SourceAvailable, CounterEpoch: "ctr00001", LossKnown: true}}, SpoolMaxBytes: 1 << 30}}
	var receipt contract.ProducerBatchReceipt
	if err := cred.Do(ctx, "POST", "/v1/sensor-producer/record-batches", contract.SensorBatch{Format: contract.FormatSensorBatch, Records: []contract.SensorRecord{hb}}, &receipt); err != nil || len(receipt.Results) != 1 || receipt.Results[0].Status != "committed" {
		t.Fatalf("pod A delivers: %v %+v", err, receipt)
	}
	advance(20 * time.Second) // 40 s after pod A enrolled, 20 s after its delivery
	_, err = enroll(token(podB, issued))
	refused("pod B 20 s after pod A's delivery", err, "was alive")
	// The node's own pod refreshes at any time, with any token.
	if _, err := enroll(token(podA, clock())); err != nil {
		t.Fatalf("pod A refreshes: %v", err)
	}
	advance(31 * time.Second)
	resB, err := enroll(token(podB, issued))
	if err != nil || resB.PodUID != podB.PodUID {
		t.Fatalf("pod B replaces a silent pod A: %v", err)
	}
	// Pod A is fenced: an equal, an older and a later token are refused.
	for name, at := range map[string]time.Time{"equal": issued, "older": issued.Add(-time.Minute), "later": clock()} {
		_, err := enroll(token(podA, at))
		refused("replaced pod A, "+name+" token", err, "was replaced")
	}
	// The fence survives a restart and a binding update.
	env.StopPlatform()
	env.StartPlatform()
	_, err = enroll(token(podA, clock()))
	refused("replaced pod A after a restart", err, "was replaced")
	if _, err := enroll(token(podB, clock())); err != nil {
		t.Fatalf("pod B refreshes after a restart: %v", err)
	}
	if err := admin.Do(ctx, "PUT", "/v1/admin/sensor-enrollments/e05-dctl", binding, nil); err != nil {
		t.Fatal(err)
	}
	_, err = enroll(token(podA, clock()))
	refused("replaced pod A after a binding update", err, "was replaced")
	// A third pod replaces pod B the same way; both earlier pods stay fenced.
	advance(31 * time.Second)
	if _, err := enroll(token(podC, clock())); err != nil {
		t.Fatalf("pod C replaces a silent pod B: %v", err)
	}
	for _, p := range []satokentest.Pod{podA, podB} {
		_, err := enroll(token(p, clock()))
		refused("replaced pod "+p.PodName, err, "was replaced")
	}
	// A binding removed and registered again starts without fences.
	if err := admin.Do(ctx, "DELETE", "/v1/admin/sensor-enrollments/e05-dctl", nil, nil); err != nil {
		t.Fatal(err)
	}
	if err := admin.Do(ctx, "PUT", "/v1/admin/sensor-enrollments/e05-dctl", binding, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := enroll(token(podA, clock())); err != nil {
		t.Fatalf("pod A through the binding registered again: %v", err)
	}
}
