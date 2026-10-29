package detect

import (
	"strings"
	"testing"
	"time"

	"github.com/drost-ai/sentry/internal/contract"
)

func sensorObs(kind string) contract.SensorObservation {
	at := time.Date(2026, 10, 29, 17, 0, 0, 0, time.UTC)
	return contract.SensorObservation{Kind: kind, Scope: contract.SensorScope{NodeUID: "node-1"},
		Workload: &contract.WorkloadRef{Attribution: contract.AttributionMetadata, Namespace: "app", PodUID: "pod-1", ContainerName: "c"},
		Times:    contract.SensorTimes{OccurredAt: &at, ObservedAt: at.Add(time.Second)}}
}

// TestSensorRules states what each sensor rule fires on and what it never
// fires on: runtime helpers, scanned processes, allowed opens, system
// identities' reads and unfinished audit stages.
func TestSensorRules(t *testing.T) {
	exec := func(binary string, edit func(*contract.ProcessSummary)) contract.SensorObservation {
		o := sensorObs(contract.SensorProcessExec)
		o.Process = &contract.ProcessSummary{ExecID: "e1", Binary: binary, BinaryName: binary[strings.LastIndex(binary, "/")+1:], Acquisition: contract.AcquireKernelEvent}
		if edit != nil {
			edit(o.Process)
		}
		return o
	}
	file := func(result string) contract.SensorObservation {
		o := sensorObs(contract.SensorFileAccess)
		o.File = &contract.FileSummary{Operation: contract.FileOpOpen, Path: "/data/x", Result: result, Errno: 13}
		return o
	}
	audit := func(user, verb, group, resource, sub, stage string) contract.SensorObservation {
		o := sensorObs(contract.SensorAudit)
		o.Workload = nil
		o.Audit = &contract.AuditSummary{Stage: stage, Verb: verb, Username: user, Object: contract.AuditObjectRef{APIGroup: group, Resource: resource, Subresource: sub, Namespace: "app"}}
		return o
	}
	withCode := func(o contract.SensorObservation, code int) contract.SensorObservation {
		o.Audit.ResponseCode = code
		return o
	}
	cases := []struct {
		name string
		obs  contract.SensorObservation
		want string
	}{
		{"shell", exec("/bin/sh", nil), "sensor.process.shell_in_workload/attempt"},
		{"ordinary binary", exec("/usr/bin/cat", nil), ""},
		{"writable path", exec("/tmp/x", nil), "sensor.process.exec_from_writable_path/consequence"},
		{"shell in a writable path", exec("/dev/shm/sh", nil), "sensor.process.shell_in_workload/attempt,sensor.process.exec_from_writable_path/consequence"},
		{"runtime helper", exec("/bin/sh", func(p *contract.ProcessSummary) { p.RuntimeHelper = true }), ""},
		{"scanned process", exec("/tmp/x", func(p *contract.ProcessSummary) { p.Acquisition = contract.AcquireProcScan }), ""},
		{"refused open", file(contract.FileResultRefused), "sensor.file.access_refused/attempt"},
		{"allowed open", file(contract.FileResultAllowed), ""},
		{"pod exec", audit("alice", "create", "", "pods", "exec", contract.AuditStageComplete), "sensor.audit.pod_exec_requested/attempt"},
		{"pod exec over a websocket", audit("alice", "get", "", "pods", "exec", contract.AuditStageStarted), "sensor.audit.pod_exec_requested/attempt"},
		{"pod exec session ended", withCode(audit("alice", "get", "", "pods", "exec", contract.AuditStageComplete), 101), ""},
		{"pod exec refused", withCode(audit("alice", "get", "", "pods", "exec", contract.AuditStageComplete), 403), "sensor.audit.pod_exec_requested/attempt"},
		{"secret watch started", audit("alice", "watch", "", "secrets", "", contract.AuditStageStarted), "sensor.audit.secret_read/reconnaissance"},
		{"secret watch ended", withCode(audit("alice", "watch", "", "secrets", "", contract.AuditStageComplete), 200), ""},
		{"pod exec received only", audit("alice", "create", "", "pods", "exec", contract.AuditStageReceived), ""},
		{"secret read", audit("alice", "get", "", "secrets", "", contract.AuditStageComplete), "sensor.audit.secret_read/reconnaissance"},
		{"system secret read", audit("system:serviceaccount:kube-system:x", "list", "", "secrets", "", contract.AuditStageComplete), ""},
		{"rbac change", audit("alice", "create", "rbac.authorization.k8s.io", "clusterrolebindings", "", contract.AuditStageComplete), "sensor.audit.rbac_changed/attempt"},
		{"rbac read", audit("alice", "get", "rbac.authorization.k8s.io", "roles", "", contract.AuditStageComplete), ""},
	}
	for _, c := range cases {
		if got := ruleIDs(EvaluateSensor(&SensorInput{Obs: c.obs})); got != c.want {
			t.Errorf("%s: rules %q, want %q", c.name, got, c.want)
		}
	}
}

func TestSensorSourceKeyAndHistoric(t *testing.T) {
	o := sensorObs(contract.SensorProcessExec)
	if k := SensorSourceKey(&o); k != "pod:pod-1" {
		t.Fatalf("pod key %s", k)
	}
	o.Workload = nil
	if k := SensorSourceKey(&o); k != "node:node-1" {
		t.Fatalf("node key %s", k)
	}
	o.Audit = &contract.AuditSummary{Username: strings.Repeat("u", 100)}
	if k := SensorSourceKey(&o); !strings.HasPrefix(k, "actor:") || len(k) != 64 {
		t.Fatalf("actor key %s", k)
	}
	if historic(&o) {
		t.Fatal("a one-second delivery is not historic")
	}
	late := o.Times.OccurredAt.Add(HistoricAfter + time.Second)
	o.Times.ObservedAt = late
	if !historic(&o) {
		t.Fatal("an event collected long after it occurred is historic")
	}
	o.Times.OccurredAt = nil
	if !historic(&o) {
		t.Fatal("an event without a source time is historic")
	}
}
