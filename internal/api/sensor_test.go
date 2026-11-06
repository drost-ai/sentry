package api_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/drost-ai/sentry/internal/apiclient"
	"github.com/drost-ai/sentry/internal/contract"
	"github.com/drost-ai/sentry/internal/store"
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

func newSensorFixture(t *testing.T, extraKinds ...string) *sensorFixture {
	return newSensorFixtureWithOptions(t, testenv.Options{}, extraKinds...)
}
func newSensorFixtureWithOptions(t *testing.T, opts testenv.Options, extraKinds ...string) *sensorFixture {
	t.Helper()
	clock := &atomic.Int64{}
	clock.Store(time.Now().UnixNano())
	opts.NoGateway = true
	opts.PlatformClock = func() time.Time { return time.Unix(0, clock.Load()) }
	env := testenv.Start(t, opts)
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
		Kinds: append([]string{contract.SensorProcessExec, contract.SensorProcessExit, contract.SensorGap, contract.SensorHeartbeat}, extraKinds...)}
	if err := admin.Do(ctx, "POST", "/v1/admin/sensor-sources", req, &src); err != nil {
		t.Fatalf("register source: %v", err)
	}
	if len(extraKinds) == 0 && strings.Join(src.Planes, ",") != "process" {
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
	// The history keeps the silent interval as stale (it is not carried
	// as the earlier state across the stop).
	silent := false
	for _, iv := range p.History {
		if iv.State == contract.CoverageStale && iv.To != nil && !iv.From.After(f.now()) {
			silent = true
		}
	}
	if !silent {
		t.Fatalf("coverage history lost the silent interval: %+v", p.History)
	}

	// Another target's records are invisible to this grant.
	if err := defender.Do(ctx, "POST", "/v1/sensor/observations/query", contract.SensorQuery{Target: "other"}, nil); apiCode(err) != contract.ErrTargetOutOfScope && apiCode(err) != contract.ErrNoGrant {
		t.Fatalf("cross-target query: %v", err)
	}
}

// TestSensorSignalsEscalateAndAreCitable is the platform side of the first
// vertical slice: a shell exec in a workload becomes a cited sensor signal,
// an escalation and an incident that states its scoped coverage; an
// external agent's assessment cites it; a refused open is its own signal.
func TestSensorSignalsEscalateAndAreCitable(t *testing.T) {
	f := newSensorFixture(t, contract.SensorFileAccess)
	ctx := context.Background()
	env := f.env
	f.commit(f.heartbeat(contract.SourceAvailable, true, 0))
	shell := f.exec("exec-shell-1", []byte("-c id"))
	shell.Exec.Process.Binary = "/bin/sh"
	rec := f.commit(shell)
	shellID := rec.Results[0].EvidenceID

	admin := env.AdminClient()
	spec := contract.GrantSpec{Principal: env.Principals["defender"].PrincipalID, Targets: []string{testenv.Target}, Capabilities: []string{contract.CapAssessmentSubmit},
		Modes: []string{}, Constraints: contract.GrantConstraints{MaxDurationSeconds: 900, MaxConcurrentActions: 1, MaxActionsPerHour: 5, MaxImpactFraction: 0.5,
			OnInsufficientBaseline: "deny", MinEvidenceDurability: contract.DurabilityLocalDurable, MaxEvidenceAgeSeconds: 600, MaxPredicateConditions: 4}}
	if err := admin.Do(ctx, "POST", "/v1/admin/grants", spec, nil); err != nil {
		t.Fatalf("grant: %v", err)
	}
	defender := env.Client("defender")

	// The escalation arrives through the ordinary journal.
	var incidentID string
	var revision int
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) && incidentID == "" {
		var page contract.EventPage
		if err := defender.Do(ctx, "GET", "/v1/events?limit=500&types=escalation.raised", nil, &page); err != nil {
			t.Fatal(err)
		}
		for _, e := range page.Events {
			var esc contract.EscalationEventData
			json.Unmarshal(e.Data, &esc)
			incidentID, revision = esc.IncidentID, esc.Revision
		}
		time.Sleep(100 * time.Millisecond)
	}
	if incidentID == "" {
		t.Fatal("no escalation for the shell exec")
	}
	var inc contract.IncidentRevision
	if err := defender.Do(ctx, "GET", "/v1/incidents/"+incidentID, nil, &inc); err != nil {
		t.Fatal(err)
	}
	if inc.RuleSetVersion != "drost.sentry.sensor-rules.v1" || inc.SourceKey != "pod:"+sensorPod || len(inc.Signals) != 1 || inc.Signals[0].RuleID != "sensor.process.shell_in_workload" || inc.Signals[0].Evidence[0] != shellID {
		t.Fatalf("incident %+v", inc)
	}
	scoped := strings.Join(inc.Uncertainties, ",")
	if !strings.Contains(scoped, "sensor_coverage_is_scoped_per_node_and_plane") || strings.Contains(scoped, "no_process_flow_kernel_or_audit_evidence_in_this_profile") {
		t.Fatalf("uncertainties %v", inc.Uncertainties)
	}
	// Only the process plane has a source here: the others are stated as
	// not covered.
	if strings.Contains(strings.Join(inc.UnavailablePlane, ","), "process") || !strings.Contains(strings.Join(inc.UnavailablePlane, ","), "audit") {
		t.Fatalf("unavailable planes %v", inc.UnavailablePlane)
	}

	// An external agent's assessment cites the sensor evidence.
	var as contract.Assessment
	req := contract.AssessmentRequest{Target: testenv.Target, IdempotencyKey: "sensor-assess-1", IncidentID: incidentID, IncidentRevision: revision, Citations: []string{shellID},
		Verdict: "benign", Confidence: "high", Summary: "qualification fixture shell", AgentName: "deterministic-test-client", AgentVersion: "1"}
	if err := defender.Do(ctx, "POST", "/v1/assessments", req, &as); err != nil {
		t.Fatalf("assessment citing sensor evidence: %v", err)
	}

	// A refused open is its own signal on the same pod incident.
	file := f.base(contract.SensorFileAccess)
	file.File = &contract.FileAccess{Process: contract.ProcessRef{ExecID: "exec-cat", PID: 7}, Operation: contract.FileOpOpen, Path: "/e05-scratch/locked", PathKind: "process_supplied", Result: contract.FileResultRefused, Errno: 13}
	if r := f.commit(file); r.Results[0].Status != "committed" {
		t.Fatalf("refused open record: %+v %+v", r.Results[0], r.Results[0].Error)
	}
	deadline = time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		defender.Do(ctx, "GET", "/v1/incidents/"+incidentID, nil, &inc)
		if len(inc.Signals) == 2 {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	if len(inc.Signals) != 2 {
		t.Fatalf("refused open signal: %+v", inc.Signals)
	}

	// An exec from a writable path is a consequence the kernel observed:
	// the incident does not call it an inference from response content.
	dropped := f.exec("exec-dropped", []byte("true"))
	dropped.Exec.Process.Binary = "/tmp/dropped"
	f.commit(dropped)
	deadline = time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) && inc.Severity != "high" {
		defender.Do(ctx, "GET", "/v1/incidents/"+incidentID, nil, &inc)
		time.Sleep(100 * time.Millisecond)
	}
	if inc.Severity != "high" || strings.Contains(strings.Join(inc.Uncertainties, ","), "consequence_inferred_from_response_content") {
		t.Fatalf("sensor consequence: severity %s uncertainties %v", inc.Severity, inc.Uncertainties)
	}

	// Citation freshness: a sensor record counts by its source occurrence
	// time; one that occurred long before collection, or states no source
	// time, never counts as fresh; a source clock ahead of collection never
	// makes evidence fresher than it was collected.
	old := f.exec("exec-old", []byte("old"))
	longAgo := old.Times.ObservedAt.Add(-store.HistoricAfter - time.Minute)
	old.Times.OccurredAt = &longAgo
	untimed := f.exec("exec-untimed", []byte("untimed"))
	untimed.Times.OccurredAt, untimed.Times.OccurredClock = nil, contract.ClockUnknown
	ahead := f.exec("exec-ahead", []byte("ahead"))
	future := ahead.Times.ObservedAt.Add(time.Hour)
	ahead.Times.OccurredAt = &future
	r := f.commit(old, untimed, ahead)
	err := env.Store().View(func(tx *store.Tx) error {
		ce, found, err := tx.CitedEvidence(shellID)
		if err != nil || !found || !ce.Sensor || ce.Target != testenv.Target || !ce.FreshAt.Equal(*shell.Times.OccurredAt) {
			t.Fatalf("fresh sensor citation %+v %v %v", ce, found, err)
		}
		for i, want := range []time.Time{{}, {}, ahead.Times.ObservedAt} {
			ce, found, err := tx.CitedEvidence(r.Results[i].EvidenceID)
			if err != nil || !found || !ce.FreshAt.Equal(want) {
				t.Fatalf("sensor citation %d freshness %v, want %v (%v %v)", i, ce.FreshAt, want, found, err)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

// A retired source keeps its records, leaves coverage, refuses new
// records, and its producer name is not reused.
func TestRetiredSensorSource(t *testing.T) {
	f := newSensorFixture(t)
	ctx := context.Background()
	env := f.env
	first := f.commit(f.heartbeat(contract.SourceAvailable, true, 0))
	admin := env.AdminClient()
	var src contract.SensorSource
	if err := admin.Do(ctx, "POST", "/v1/admin/sensor-sources/retire", contract.SensorSourceRetireRequest{Target: testenv.Target, Producer: "sensor-n1", Reason: "producer replaced"}, &src); err != nil || src.RetiredAt == nil {
		t.Fatalf("retire: %+v %v", src, err)
	}
	var again contract.SensorSource
	if err := admin.Do(ctx, "POST", "/v1/admin/sensor-sources/retire", contract.SensorSourceRetireRequest{Target: testenv.Target, Producer: "sensor-n1", Reason: "again"}, &again); err != nil || !again.RetiredAt.Equal(*src.RetiredAt) || again.RetiredReason != "producer replaced" {
		t.Fatalf("retire again: %+v %v", again, err)
	}
	var out contract.ProducerBatchReceipt
	err := f.sensor.Do(ctx, "POST", "/v1/sensor-producer/record-batches", contract.SensorBatch{Format: contract.FormatSensorBatch, Records: []contract.SensorRecord{f.exec("after-retire", []byte("x"))}}, &out)
	if err != nil || out.Results[0].Status != contract.BatchRejected || out.Results[0].Error.Details["reason"] != "source_retired" {
		t.Fatalf("record after retirement: %+v %v", out, err)
	}
	if err := admin.Do(ctx, "POST", "/v1/admin/sensor-sources", contract.SensorSourceRequest{Target: testenv.Target, Producer: "sensor-n1", Cluster: sensorCluster, NodeUID: sensorNode, NodeName: "e05-conv-worker",
		Kinds: []string{contract.SensorProcessExec, contract.SensorProcessExit, contract.SensorGap, contract.SensorHeartbeat}}, nil); apiCode(err) != contract.ErrConflict {
		t.Fatalf("re-registering a retired producer: %v", err)
	}
	defender := env.Client("defender")
	spec := contract.GrantSpec{Principal: env.Principals["defender"].PrincipalID, Targets: []string{testenv.Target}, Capabilities: []string{}, Modes: []string{},
		Constraints: contract.GrantConstraints{MaxDurationSeconds: 900, MaxConcurrentActions: 1, MaxActionsPerHour: 1, MaxImpactFraction: 0.1, OnInsufficientBaseline: "deny",
			MinEvidenceDurability: contract.DurabilityLocalDurable, MaxEvidenceAgeSeconds: 600, MaxPredicateConditions: 4}}
	if err := admin.Do(ctx, "POST", "/v1/admin/grants", spec, nil); err != nil {
		t.Fatal(err)
	}
	var cov contract.SensorCoverage
	if err := defender.Do(ctx, "GET", "/v1/sensor/coverage?target="+testenv.Target, nil, &cov); err != nil || len(cov.Sources) != 0 {
		t.Fatalf("coverage lists a retired source: %+v %v", cov.Sources, err)
	}
	var obs contract.SensorObservation
	if err := defender.Do(ctx, "GET", "/v1/sensor/observations/"+first.Results[0].EvidenceID, nil, &obs); err != nil {
		t.Fatalf("a retired source's record: %v", err)
	}
	var list contract.SensorSourceList
	if err := admin.Do(ctx, "GET", "/v1/admin/sensor-sources?target="+testenv.Target, nil, &list); err != nil || len(list.Sources) != 1 || list.Sources[0].RetiredAt == nil {
		t.Fatalf("source list: %+v %v", list, err)
	}
}

// A source that lacks a permission says so: its plane's coverage is
// denied with the reason, not a generic unavailable.
func TestDeniedSourceCoverage(t *testing.T) {
	f := newSensorFixture(t)
	ctx := context.Background()
	hb := f.heartbeat(contract.SourceDenied, false, 0)
	hb.Heartbeat.Planes[0].Reason = "pods list: kubernetes API 403 Forbidden"
	f.commit(hb)
	admin := f.env.AdminClient()
	spec := contract.GrantSpec{Principal: f.env.Principals["reader"].PrincipalID, Targets: []string{testenv.Target}, Capabilities: []string{}, Modes: []string{},
		Constraints: contract.GrantConstraints{MaxDurationSeconds: 900, MaxConcurrentActions: 1, MaxActionsPerHour: 1, MaxImpactFraction: 0.1, OnInsufficientBaseline: "deny",
			MinEvidenceDurability: contract.DurabilityLocalDurable, MaxEvidenceAgeSeconds: 600, MaxPredicateConditions: 4}}
	if err := admin.Do(ctx, "POST", "/v1/admin/grants", spec, nil); err != nil {
		t.Fatal(err)
	}
	var cov contract.SensorCoverage
	if err := f.env.Client("reader").Do(ctx, "GET", "/v1/sensor/coverage?target="+testenv.Target, nil, &cov); err != nil {
		t.Fatal(err)
	}
	p := cov.Sources[0].Planes[0]
	if p.State != contract.CoverageDenied || !strings.Contains(p.Reason, "403 Forbidden") {
		t.Fatalf("denied coverage: %+v", p)
	}
}

// A sensor batch may carry up to 500 records and its receipt has one
// result per record; the receipt's schema allowed only 256 results
// (indexes up to 255), so a full agent batch, sent when an agent drains a
// backlog, answered outside its own contract. Found by the Q-01 diagnostic
// workload; the environment's contract checker validates this response.
func TestFullSensorBatchReceiptKeepsItsContract(t *testing.T) {
	f := newSensorFixture(t)
	var recs []contract.SensorRecord
	for i := 0; i < contract.MaxSensorBatchRecords; i++ {
		recs = append(recs, f.exec(fmt.Sprintf("exec-full-%d", i), []byte("x")))
	}
	rec := f.commit(recs...)
	if len(rec.Results) != contract.MaxSensorBatchRecords || rec.Results[len(rec.Results)-1].Index != contract.MaxSensorBatchRecords-1 {
		t.Fatalf("receipt of %d records: %d results", len(recs), len(rec.Results))
	}
	for _, r := range rec.Results {
		if r.Status != contract.BatchCommitted {
			t.Fatalf("result %+v", r)
		}
	}
}
