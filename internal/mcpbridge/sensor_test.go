package mcpbridge

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/drost-ai/sentry/internal/apiclient"
	"github.com/drost-ai/sentry/internal/contract"
	"github.com/drost-ai/sentry/internal/testenv"
)

// commitSensorRecords registers a node sensor source and commits an exec
// and a heartbeat through the sensor producer routes.
func commitSensorRecords(t *testing.T, env *testenv.Env) []string {
	t.Helper()
	ctx := context.Background()
	const node = "2e98199c-4708-415c-bb8f-fd7322eb5a14"
	cluster := contract.ClusterIncarnation(strings.Repeat("c", 64), "9d2643e6-2801-41b6-815c-f53dc14edde8")
	admin := env.AdminClient()
	if err := admin.Do(ctx, "POST", "/v1/admin/sensor-sources", contract.SensorSourceRequest{Target: testenv.Target, Producer: "sensor-n1", Cluster: cluster, NodeUID: node,
		Kinds: []string{contract.SensorProcessExec, contract.SensorHeartbeat}}, nil); err != nil {
		t.Fatal(err)
	}
	var issued contract.IssuedCredential
	if err := admin.Do(ctx, "POST", "/v1/admin/principals", contract.CreatePrincipalRequest{Name: "sensor-n1", Role: contract.RoleSensor, Target: testenv.Target, Producer: "sensor-n1"}, &issued); err != nil {
		t.Fatal(err)
	}
	sensor := apiclient.New(env.PlatformURL(), issued.Token, nil)
	const epoch = "0123456789abcdefgh"
	if err := sensor.Do(ctx, "POST", "/v1/sensor-producer/epochs", contract.ProducerEpochRequest{Epoch: epoch}, nil); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	occurred := now.Add(-time.Millisecond)
	base := func(seq uint64, kind string) contract.SensorRecord {
		return contract.SensorRecord{Format: contract.FormatSensorRecord, Kind: kind,
			Identity: contract.EvidenceIdentity{Installation: env.Store().Installation(), Target: testenv.Target, Producer: "sensor-n1", Epoch: epoch, Sequence: seq},
			Source:   contract.SensorSourceInfo{Collector: "tetragon", CollectorVersion: "v1.7.1", PolicyRevision: strings.Repeat("a", 64), NativeID: "n" + kind},
			Scope:    contract.SensorScope{Cluster: cluster, NodeUID: node, NodeName: "e05-conv-worker"},
			Times:    contract.SensorTimes{OccurredAt: &occurred, OccurredClock: contract.ClockNodeRealtime, ObservedAt: now, SealedAt: now}, Completeness: contract.Completeness{Status: contract.CompletenessComplete}}
	}
	exec := base(1, contract.SensorProcessExec)
	exec.Workload = &contract.WorkloadRef{Attribution: contract.AttributionMetadata, Namespace: "e05-app-a", PodUID: "28d64e45-61d4-4593-b454-95b142203ce4", PodName: "e05-client"}
	exec.Exec = &contract.ProcessExec{Process: contract.ProcessRef{ExecID: "e1", PID: 9, Binary: "/bin/sh"}, Acquisition: contract.AcquireKernelEvent, Argv: []byte("-c id \xff"), ArgvForm: contract.ArgvJoinedLossy}
	hb := base(2, contract.SensorHeartbeat)
	hb.Times.OccurredAt, hb.Times.OccurredClock = nil, contract.ClockUnknown
	hb.Heartbeat = &contract.SensorHeartbeatInfo{IntervalSeconds: 10, Planes: []contract.PlaneStatus{{Plane: contract.PlaneProcess, State: contract.SourceAvailable, CounterEpoch: "epoch0001", LossKnown: true}}}
	var receipt contract.ProducerBatchReceipt
	if err := sensor.Do(ctx, "POST", "/v1/sensor-producer/record-batches", contract.SensorBatch{Format: contract.FormatSensorBatch, Records: []contract.SensorRecord{exec, hb}}, &receipt); err != nil {
		t.Fatal(err)
	}
	var ids []string
	for _, r := range receipt.Results {
		if r.Status != contract.BatchCommitted {
			t.Fatalf("sensor record %+v", r)
		}
		ids = append(ids, r.EvidenceID)
	}
	return ids
}

// E05-A37/A38: the bridge's sensor tools answer as the HTTP API does,
// with the same pagination, coverage and audited raw reads, and the same
// refusals (cross-target, over-limit, raw reads without the grant).
func TestSensorToolsParity(t *testing.T) {
	if testing.Short() {
		t.Skip("platform")
	}
	b := newBridgeEnv(t)
	ctx := context.Background()
	ids := commitSensorRecords(t, b.env)

	_, cs := connect(t, b.config(t, "defender"))
	got, isErr := call(t, cs, "sentry_query_sensor_observations", map[string]any{"query": map[string]any{"kinds": []string{"process_exec"}}})
	if isErr {
		t.Fatalf("query: %v", got)
	}
	var viaHTTP contract.SensorObservationPage
	if err := b.env.Client("defender").Do(ctx, "POST", "/v1/sensor/observations/query", contract.SensorQuery{Target: testenv.Target, Kinds: []string{"process_exec"}, Limit: 7}, &viaHTTP); err != nil {
		t.Fatal(err)
	}
	mcpJSON, _ := json.Marshal(got["observations"])
	httpJSON, _ := json.Marshal(viaHTTP.Observations)
	var a, h any
	json.Unmarshal(mcpJSON, &a)
	json.Unmarshal(httpJSON, &h)
	if ja, jh := mustJSON(a), mustJSON(h); ja != jh || len(viaHTTP.Observations) != 1 {
		t.Fatalf("MCP and HTTP differ:\n%s\n%s", ja, jh)
	}
	if strings.Contains(string(mcpJSON), base64.StdEncoding.EncodeToString([]byte("-c id \xff"))) {
		t.Fatal("argv bytes reached the projection")
	}
	one, isErr := call(t, cs, "sentry_get_sensor_observation", map[string]any{"evidence_id": ids[0]})
	if isErr || one["evidence_id"] != ids[0] || one["kind"] != "process_exec" {
		t.Fatalf("get: %v", one)
	}
	cov, isErr := call(t, cs, "sentry_sensor_coverage", map[string]any{})
	if isErr || len(cov["sources"].([]any)) != 1 {
		t.Fatalf("coverage: %v", cov)
	}
	raw, isErr := call(t, cs, "sentry_read_raw_sensor_evidence", map[string]any{"evidence_id": ids[0], "reason": "parity check"})
	if isErr || raw["access_audit_id"] == "" {
		t.Fatalf("raw: %v", raw)
	}
	argv, _ := raw["record"].(map[string]any)["process_exec"].(map[string]any)["argv"].(string)
	if dec, _ := base64.StdEncoding.DecodeString(argv); string(dec) != "-c id \xff" {
		t.Fatalf("raw argv %q", dec)
	}
	// Refusals match the API's.
	if out, isErr := call(t, cs, "sentry_query_sensor_observations", map[string]any{"query": map[string]any{"limit": 8}}); !isErr || out["error"] != string(contract.ErrQueryTooLarge) {
		t.Fatalf("over-limit query: %v", out)
	}
	if out, isErr := call(t, cs, "sentry_query_sensor_observations", map[string]any{"query": map[string]any{"target": "other"}}); !isErr || out["http_status"] != float64(403) {
		t.Fatalf("cross-target query: %v", out)
	}
	if out, isErr := call(t, cs, "sentry_query_sensor_observations", map[string]any{"query": map[string]any{"node": "x"}}); !isErr || out["error"] != "bridge_error" {
		t.Fatalf("unknown query field: %v", out)
	}
	reader, _ := connect(t, b.config(t, "reader"))
	for _, tool := range reader.Tools() {
		if tool == "sentry_read_raw_sensor_evidence" {
			t.Fatal("a reader without evidence.raw_read gets the raw sensor tool")
		}
	}
}

func mustJSON(v any) string {
	data, _ := json.Marshal(v)
	return string(data)
}
