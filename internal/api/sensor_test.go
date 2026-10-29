package api_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/drost-ai/sentry/internal/apiclient"
	"github.com/drost-ai/sentry/internal/contract"
	"github.com/drost-ai/sentry/internal/testenv"
)

const (
	sensorNode  = "2e98199c-4708-415c-bb8f-fd7322eb5a14"
	sensorPod   = "28d64e45-61d4-4593-b454-95b142203ce4"
	sensorBoot  = "c1652f5a-7b36-4f26-8287-e1a0303a2f7e"
	sensorEpoch = "0123456789abcdefgh"
)

var sensorCluster = contract.ClusterIncarnation(strings.Repeat("c", 64), "9d2643e6-2801-41b6-815c-f53dc14edde8")

type sensorFixture struct {
	t      *testing.T
	env    *testenv.Env
	clock  *atomic.Int64
	sensor *apiclient.Client
	seq    uint64
}

func newSensorFixture(t *testing.T) *sensorFixture {
	t.Helper()
	clock := &atomic.Int64{}
	clock.Store(time.Now().UnixNano())
	env := testenv.Start(t, testenv.Options{NoGateway: true, PlatformClock: func() time.Time { return time.Unix(0, clock.Load()) }})
	f := &sensorFixture{t: t, env: env, clock: clock}
	admin := env.AdminClient()
	ctx := context.Background()
	// A sensor credential needs its registered source first.
	var issued contract.IssuedCredential
	if err := admin.Do(ctx, "POST", "/v1/admin/principals", contract.CreatePrincipalRequest{Name: "sensor-n1", Role: contract.RoleSensor, Target: testenv.Target, Producer: "sensor-n1"}, &issued); apiCode(err) != contract.ErrConflict {
		t.Fatalf("sensor credential without a source: %v", err)
	}
	var src contract.SensorSource
	req := contract.SensorSourceRequest{Target: testenv.Target, Producer: "sensor-n1", Cluster: sensorCluster, NodeUID: sensorNode, NodeName: "e05-conv-worker",
		Kinds: []string{contract.SensorProcessExec, contract.SensorProcessExit, contract.SensorGap, contract.SensorHeartbeat}}
	if err := admin.Do(ctx, "POST", "/v1/admin/sensor-sources", req, &src); err != nil {
		t.Fatalf("register source: %v", err)
	}
	if strings.Join(src.Planes, ",") != "process" {
		t.Fatalf("source planes %v", src.Planes)
	}
	// A producer's name cannot be taken by a sensor source.
	if err := admin.Do(ctx, "POST", "/v1/admin/sensor-sources", contract.SensorSourceRequest{Target: testenv.Target, Producer: testenv.Producer, Cluster: sensorCluster, NodeUID: sensorNode, Kinds: []string{contract.SensorProcessExec}}, nil); apiCode(err) != contract.ErrConflict {
		t.Fatalf("source with a producer's name: %v", err)
	}
	if err := admin.Do(ctx, "POST", "/v1/admin/principals", contract.CreatePrincipalRequest{Name: "sensor-n1", Role: contract.RoleSensor, Target: testenv.Target, Producer: "sensor-n1"}, &issued); err != nil {
		t.Fatalf("sensor credential: %v", err)
	}
	if !strings.HasPrefix(issued.Token, "sst_sns_") {
		t.Fatalf("sensor token prefix: %s", issued.Token[:8])
	}
	f.sensor = apiclient.New(env.PlatformURL(), issued.Token, nil)
	var ep contract.ProducerEpoch
	if err := f.sensor.Do(ctx, "POST", "/v1/sensor-producer/epochs", contract.ProducerEpochRequest{Epoch: sensorEpoch}, &ep); err != nil {
		t.Fatalf("sensor epoch: %v", err)
	}
	return f
}

func apiCode(err error) contract.ErrorCode {
	var apiErr *apiclient.Error
	if errors.As(err, &apiErr) {
		return contract.ErrorCode(apiErr.Body.Code)
	}
	return ""
}

func (f *sensorFixture) now() time.Time { return time.Unix(0, f.clock.Load()).UTC() }

func (f *sensorFixture) advance(d time.Duration) { f.clock.Add(int64(d)) }

func (f *sensorFixture) base(kind string) contract.SensorRecord {
	f.seq++
	f.advance(time.Millisecond)
	now := f.now()
	occurred := now.Add(-2 * time.Millisecond)
	return contract.SensorRecord{
		Format:       contract.FormatSensorRecord,
		Identity:     contract.EvidenceIdentity{Installation: f.env.Store().Installation(), Target: testenv.Target, Producer: "sensor-n1", Epoch: sensorEpoch, Sequence: f.seq},
		Kind:         kind,
		Source:       contract.SensorSourceInfo{Collector: "tetragon", CollectorVersion: "v1.7.1", PolicyRevision: strings.Repeat("a", 64), NativeID: "native-" + kind},
		Scope:        contract.SensorScope{Cluster: sensorCluster, NodeUID: sensorNode, NodeName: "e05-conv-worker", BootID: sensorBoot},
		Workload:     &contract.WorkloadRef{Attribution: contract.AttributionMetadata, Namespace: "e05-app-a", PodUID: sensorPod, PodName: "e05-client", ContainerID: "containerd://" + strings.Repeat("9", 64), ContainerName: "client"},
		Times:        contract.SensorTimes{OccurredAt: &occurred, OccurredClock: contract.ClockNodeRealtime, ObservedAt: now, SealedAt: now},
		Completeness: contract.Completeness{Status: contract.CompletenessComplete},
	}
}

func (f *sensorFixture) exec(execID string, argv []byte) contract.SensorRecord {
	r := f.base(contract.SensorProcessExec)
	r.Exec = &contract.ProcessExec{Process: contract.ProcessRef{ExecID: execID, PID: 20292, Binary: "/bin/echo"}, Parent: &contract.ProcessRef{ExecID: "parent-" + execID, PID: 20291, Binary: "/bin/sh"},
		Acquisition: contract.AcquireKernelEvent, Argv: argv, ArgvForm: contract.ArgvJoinedLossy}
	return r
}

func (f *sensorFixture) exit(execID string) contract.SensorRecord {
	r := f.base(contract.SensorProcessExit)
	status := int32(0)
	r.Exit = &contract.ProcessExit{Process: contract.ProcessRef{ExecID: execID, PID: 20292, Binary: "/bin/echo"}, Status: &status, OutcomeKnown: true}
	return r
}

func (f *sensorFixture) heartbeat(state string, probe bool, lost uint64) contract.SensorRecord {
	r := f.base(contract.SensorHeartbeat)
	r.Workload = nil
	now := f.now()
	ps := contract.PlaneStatus{Plane: contract.PlaneProcess, State: state, CounterEpoch: "ctr00001", EventsTotal: 10, LostTotal: lost, LossKnown: true, LastEventAt: &now}
	if probe {
		ps.ProbeVerifiedAt = &now
	}
	r.Heartbeat = &contract.SensorHeartbeatInfo{IntervalSeconds: 10, Planes: []contract.PlaneStatus{ps}, SpoolMaxBytes: 1 << 30}
	return r
}

func (f *sensorFixture) commit(recs ...contract.SensorRecord) contract.ProducerBatchReceipt {
	f.t.Helper()
	var out contract.ProducerBatchReceipt
	if err := f.sensor.Do(context.Background(), "POST", "/v1/sensor-producer/record-batches", contract.SensorBatch{Format: contract.FormatSensorBatch, Records: recs}, &out); err != nil {
		f.t.Fatalf("commit sensor batch: %v", err)
	}
	return out
}

func TestSensorRecordsEndToEnd(t *testing.T) {
	f := newSensorFixture(t)
	ctx := context.Background()
	env := f.env
	argv := []byte("--token=SENTINEL-7d1f \xff\xfe")
	execID := "ZTA1LWNvbnYtd29ya2VyOjMwMzI6MjAyOTI="
	batch := []contract.SensorRecord{f.heartbeat(contract.SourceAvailable, true, 0), f.exec(execID, argv), f.exit(execID)}
	rec := f.commit(batch...)
	for _, r := range rec.Results {
		if r.Status != contract.BatchCommitted {
			t.Fatalf("result %+v", r)
		}
	}
	execEvidence := rec.Results[1].EvidenceID

	// Retrying the same records yields the same identities as duplicates.
	again := f.commit(batch...)
	for i, r := range again.Results {
		if r.Status != contract.BatchDuplicate || r.EvidenceID != rec.Results[i].EvidenceID {
			t.Fatalf("retry %d: %+v", i, r)
		}
	}

	// Records outside the registered source are refused alone.
	other := f.exec("other-node-exec", nil)
	other.Exec.ArgvForm = contract.ArgvUnavailable
	other.Scope.NodeUID = "ff281594-90d9-4fce-96a6-7655a609c658"
	file := f.base(contract.SensorFileAccess)
	file.File = &contract.FileAccess{Process: contract.ProcessRef{ExecID: execID, PID: 1}, Operation: contract.FileOpOpen, Path: "/e05-scratch/x", PathKind: "process_supplied", Result: contract.FileResultAllowed}
	refused := f.commit(other, file)
	for i, want := range []string{"node_mismatch", "kind_not_registered"} {
		r := refused.Results[i]
		if r.Status != contract.BatchRejected || r.Error.Code != contract.ErrSensorScope || r.Error.Details["reason"] != want {
			t.Fatalf("out-of-scope record %d: %+v", i, r)
		}
	}

	// The sensor credential is only a sensor producer.
	if err := f.sensor.Do(ctx, "POST", "/v1/sensor/observations/query", contract.SensorQuery{Target: testenv.Target}, nil); apiCode(err) != contract.ErrForbiddenRole {
		t.Fatalf("sensor reading observations: %v", err)
	}
	if _, err := f.sensor.CommitRecordBatch(ctx, json.RawMessage(`{"format":"drost.sentry.producer-batch.v1","records":[]}`)); apiCode(err) != contract.ErrForbiddenRole {
		t.Fatalf("sensor using the producer plane: %v", err)
	}

	// A defender with projected and raw read on the target.
	admin := env.AdminClient()
	spec := contract.GrantSpec{Principal: env.Principals["defender"].PrincipalID, Targets: []string{testenv.Target}, Capabilities: []string{contract.CapRawRead, contract.CapAssessmentSubmit},
		Modes: []string{}, Constraints: contract.GrantConstraints{MaxDurationSeconds: 900, MaxConcurrentActions: 1, MaxActionsPerHour: 1, MaxImpactFraction: 0.1,
			OnInsufficientBaseline: "deny", MinEvidenceDurability: contract.DurabilityLocalDurable, MaxEvidenceAgeSeconds: 1800, MaxPredicateConditions: 4}}
	if err := admin.Do(ctx, "POST", "/v1/admin/grants", spec, nil); err != nil {
		t.Fatalf("grant: %v", err)
	}
	spec.Principal, spec.Capabilities = env.Principals["reader"].PrincipalID, []string{}
	if err := admin.Do(ctx, "POST", "/v1/admin/grants", spec, nil); err != nil {
		t.Fatalf("reader grant: %v", err)
	}
	defender, reader := env.Client("defender"), env.Client("reader")

	var page contract.SensorObservationPage
	if err := defender.Do(ctx, "POST", "/v1/sensor/observations/query", contract.SensorQuery{Target: testenv.Target, ExecID: execID}, &page); err != nil {
		t.Fatalf("query by exec: %v", err)
	}
	if len(page.Observations) != 2 || page.Observations[0].Kind != contract.SensorProcessExec || page.Observations[1].Kind != contract.SensorProcessExit {
		t.Fatalf("process lifetime query: %+v", page.Observations)
	}
	o := page.Observations[0]
	if o.Process.ArgvBytes != len(argv) || o.Durability.State != contract.DurabilityLocalDurable || o.Workload.PodUID != sensorPod {
		t.Fatalf("projection %+v", o)
	}
	raw, _ := json.Marshal(page)
	if bytes.Contains(raw, []byte("SENTINEL")) {
		t.Fatal("a projection disclosed argument bytes")
	}
	if err := defender.Do(ctx, "POST", "/v1/sensor/observations/query", contract.SensorQuery{Target: testenv.Target, Planes: []string{contract.PlaneProcess}, Kinds: []string{contract.SensorProcessExit}}, &page); err != nil || len(page.Observations) != 1 {
		t.Fatalf("plane/kind filter: %v %d", err, len(page.Observations))
	}

	// Raw read: audited, exact bytes; refused without the capability.
	var rawEv contract.SensorRawEvidence
	if err := defender.Do(ctx, "POST", "/v1/sensor/evidence/"+execEvidence+"/access", contract.RawAccessRequest{Reason: "investigate"}, &rawEv); err != nil {
		t.Fatalf("raw read: %v", err)
	}
	if !bytes.Equal(rawEv.Record.Exec.Argv, argv) || !rawEv.Verified || rawEv.AccessAudit == "" {
		t.Fatalf("raw record %+v", rawEv)
	}
	if err := reader.Do(ctx, "POST", "/v1/sensor/evidence/"+execEvidence+"/access", contract.RawAccessRequest{Reason: "x"}, nil); apiCode(err) != contract.ErrRawReadNotGranted {
		t.Fatalf("raw read without the capability: %v", err)
	}

	// HTTP-record routes refuse a sensor record explicitly.
	if err := defender.Do(ctx, "GET", "/v1/observations/"+execEvidence, nil, nil); apiCode(err) != contract.ErrSensorEvidence {
		t.Fatalf("legacy observation route: %v", err)
	}
	if err := defender.Do(ctx, "POST", "/v1/evidence/"+execEvidence+"/access", contract.RawAccessRequest{Reason: "x"}, nil); apiCode(err) != contract.ErrSensorEvidence {
		t.Fatalf("legacy raw route: %v", err)
	}

	// Sensor events are opt-in; an unfiltered (E01-E04) read never sees one.
	var events contract.EventPage
	if err := defender.Do(ctx, "GET", "/v1/events?limit=500", nil, &events); err != nil {
		t.Fatal(err)
	}
	for _, e := range events.Events {
		if strings.HasPrefix(e.Type, "sensor.") {
			t.Fatalf("unfiltered read returned %s", e.Type)
		}
	}
	if err := defender.Do(ctx, "GET", "/v1/events?limit=500&types="+url.QueryEscape("sensor.recorded,sensor.coverage_changed"), nil, &events); err != nil {
		t.Fatal(err)
	}
	recorded, coverage := 0, 0
	for _, e := range events.Events {
		switch e.Type {
		case contract.EventSensorRecorded:
			recorded++
		case contract.EventSensorCoverage:
			coverage++
		}
	}
	if recorded != 3 || coverage == 0 {
		t.Fatalf("opt-in sensor events: %d recorded, %d coverage", recorded, coverage)
	}

	// Coverage: verified while heartbeats arrive; stale when the source
	// stops; a gap record states the loss interval.
	var cov contract.SensorCoverage
	if err := defender.Do(ctx, "GET", "/v1/sensor/coverage?target="+testenv.Target, nil, &cov); err != nil {
		t.Fatal(err)
	}
	if len(cov.Sources) != 1 || cov.Sources[0].Planes[0].State != contract.CoverageVerified {
		t.Fatalf("coverage %+v", cov)
	}
	f.advance(contract.StaleAfter + time.Second)
	if err := defender.Do(ctx, "GET", "/v1/sensor/coverage?target="+testenv.Target, nil, &cov); err != nil {
		t.Fatal(err)
	}
	if p := cov.Sources[0].Planes[0]; p.State != contract.CoverageStale {
		t.Fatalf("a stopped source is not stale: %+v", p)
	}
	stopped := f.now().Add(-contract.StaleAfter)
	gap := f.base(contract.SensorGap)
	gap.Workload = nil
	gap.Gap = &contract.SensorGapInfo{Plane: contract.PlaneProcess, Reason: contract.GapCollectorRestart, FirstAt: stopped, LastAt: f.now(), Count: 0, CountKnown: false, Detail: "collector restarted"}
	f.commit(gap, f.heartbeat(contract.SourceAvailable, false, 0))
	if err := defender.Do(ctx, "GET", "/v1/sensor/coverage?target="+testenv.Target, nil, &cov); err != nil {
		t.Fatal(err)
	}
	p := cov.Sources[0].Planes[0]
	if p.Gaps != 1 || !p.LossUncertain || p.State == contract.CoverageStale {
		t.Fatalf("coverage after the gap: %+v", p)
	}

	// Another target's records are invisible to this grant.
	if err := defender.Do(ctx, "POST", "/v1/sensor/observations/query", contract.SensorQuery{Target: "other"}, nil); apiCode(err) != contract.ErrTargetOutOfScope && apiCode(err) != contract.ErrNoGrant {
		t.Fatalf("cross-target query: %v", err)
	}
}
