package api_test

import (
	"context"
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
	env := testenv.Start(t, testenv.Options{NoGateway: true})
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

	// The pod that replaces pod1 on node A takes over; pod1's credential
	// stops working and its older token cannot take it back.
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
