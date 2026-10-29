package api_test

import (
	"context"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/drost-ai/sentry/internal/apiclient"
	"github.com/drost-ai/sentry/internal/contract"
	"github.com/drost-ai/sentry/internal/testenv"
)

// E05-A49: sensor records go through archive custody, preservation and
// routine retention like producer records: after retention expired every
// routine copy, the preserved sensor record is still read raw (same ID,
// same source bytes, source preserved) and the unpreserved one answers
// evidence_expired.
func TestSensorEvidencePreservedThroughRetention(t *testing.T) {
	var offset atomic.Int64
	env, reader, _ := setup(t, testenv.Options{Archive: "local", NoGateway: true, PlatformClock: func() time.Time { return time.Now().Add(time.Duration(offset.Load())) }})
	ctx := context.Background()
	admin := env.AdminClient()
	var cust contract.IssuedCredential
	if err := admin.Do(ctx, "POST", "/v1/admin/principals", contract.CreatePrincipalRequest{Name: "custodian", Role: contract.RoleCustodian}, &cust); err != nil {
		t.Fatal(err)
	}
	if err := admin.Do(ctx, "POST", "/v1/admin/grants", contract.GrantSpec{Principal: cust.Principal.PrincipalID, Targets: []string{"demo-web"},
		Capabilities: []string{contract.CapRetentionAdminister, contract.CapEvidenceHold}, Constraints: constraints()}, nil); err != nil {
		t.Fatal(err)
	}
	custodian := caller{t, env.PlatformURL(), cust.Token}
	if err := admin.Do(ctx, "POST", "/v1/admin/sensor-sources", contract.SensorSourceRequest{Target: "demo-web", Producer: "sn-custody", Cluster: sensorCluster, NodeUID: sensorNode,
		Kinds: []string{contract.SensorProcessExec, contract.SensorHeartbeat, contract.SensorGap}}, nil); err != nil {
		t.Fatal(err)
	}
	var issued contract.IssuedCredential
	if err := admin.Do(ctx, "POST", "/v1/admin/principals", contract.CreatePrincipalRequest{Name: "sn-custody", Role: contract.RoleSensor, Target: "demo-web", Producer: "sn-custody"}, &issued); err != nil {
		t.Fatal(err)
	}
	sensor := apiclient.New(env.PlatformURL(), issued.Token, nil)
	if err := sensor.Do(ctx, "POST", "/v1/sensor-producer/epochs", contract.ProducerEpochRequest{Epoch: sensorEpoch}, nil); err != nil {
		t.Fatal(err)
	}
	exec := func(seq uint64, argv string) contract.SensorRecord {
		now := env.Store().Now().UTC()
		return contract.SensorRecord{Format: contract.FormatSensorRecord, Kind: contract.SensorProcessExec,
			Identity:     contract.EvidenceIdentity{Installation: env.Store().Installation(), Target: "demo-web", Producer: "sn-custody", Epoch: sensorEpoch, Sequence: seq},
			Source:       contract.SensorSourceInfo{Collector: "tetragon", CollectorVersion: "v1.7.1", PolicyRevision: strings.Repeat("a", 64), NativeID: "n"},
			Scope:        contract.SensorScope{Cluster: sensorCluster, NodeUID: sensorNode},
			Workload:     &contract.WorkloadRef{Attribution: contract.AttributionMetadata, Namespace: "e05-app-a", PodUID: sensorPod},
			Times:        contract.SensorTimes{OccurredAt: &now, OccurredClock: contract.ClockNodeRealtime, ObservedAt: now, SealedAt: now},
			Completeness: contract.Completeness{Status: contract.CompletenessComplete},
			Exec:         &contract.ProcessExec{Process: contract.ProcessRef{ExecID: "e", PID: 1, Binary: "/bin/sh"}, Acquisition: contract.AcquireKernelEvent, Argv: []byte(argv), ArgvForm: contract.ArgvJoinedLossy}}
	}
	var out contract.ProducerBatchReceipt
	if err := sensor.Do(ctx, "POST", "/v1/sensor-producer/record-batches", contract.SensorBatch{Format: contract.FormatSensorBatch, Records: []contract.SensorRecord{exec(1, "-c keep"), exec(2, "-c drop")}}, &out); err != nil {
		t.Fatal(err)
	}
	keep, drop := out.Results[0].EvidenceID, out.Results[1].EvidenceID
	env.WaitFor("archive commitment", 30*time.Second, func() bool {
		return custodyOf(t, reader, keep).Archive.State == contract.ArchiveCommitted && custodyOf(t, reader, drop).Archive.State == contract.ArchiveCommitted
	})
	var job contract.PreservationJob
	r := custodian.do("POST", "/v1/preservation/jobs", contract.PreservationRequest{Target: "demo-web", EvidenceIDs: []string{keep}, Reason: "sensor evidence kept", IdempotencyKey: "preserve-sensor-1"})
	r.into(t, &job)
	if r.Status != 200 || len(job.Records) != 1 {
		t.Fatalf("preservation job %d %s", r.Status, r.Body)
	}
	env.WaitFor("preservation", 30*time.Second, func() bool {
		var got contract.PreservationJob
		custodian.do("GET", "/v1/preservation/jobs/"+job.JobID, nil).into(t, &got)
		return got.State == contract.PreservationComplete
	})
	policy := contract.RetentionPolicySpec{Format: contract.FormatRetentionPolicy, Target: "demo-web", Enabled: true, RawSeconds: 3600, DerivedSeconds: 10800,
		Scope: contract.RetentionScope{Installation: testenv.Installation, CatalogID: env.Store().CatalogID()}}
	var plan contract.RetentionPlan
	custodian.do("POST", "/v1/retention/plans", contract.RetentionPlanRequest{Policy: policy}).into(t, &plan)
	if r := custodian.do("PUT", "/v1/retention/policies/demo-web", contract.ApplyRetentionRequest{PlanID: plan.PlanID, Reason: "sensor evaluation"}); r.Status != 200 {
		t.Fatalf("apply retention %d %s", r.Status, r.Body)
	}
	offset.Store(int64(5 * time.Hour))
	env.WaitFor("routine expiry", 60*time.Second, func() bool { return custodyOf(t, reader, keep).Availability.ExpiredAt != nil })
	if st := custodyOf(t, reader, keep); st.Availability.State != contract.AvailabilityAvailable || len(st.Availability.Sources) != 1 || st.Availability.Sources[0] != contract.SourcePreserved {
		t.Fatalf("availability of the preserved sensor record %+v", st.Availability)
	}
	var raw contract.SensorRawEvidence
	r = reader.do("POST", "/v1/sensor/evidence/"+keep+"/access", contract.RawAccessRequest{Reason: "after routine expiry"})
	r.into(t, &raw)
	if r.Status != 200 || raw.EvidenceID != keep || raw.Record.Exec == nil || string(raw.Record.Exec.Argv) != "-c keep" {
		t.Fatalf("preserved sensor read %d %s", r.Status, r.Body)
	}
	env.WaitFor("unpreserved sensor expiry", 60*time.Second, func() bool {
		return reader.do("POST", "/v1/sensor/evidence/"+drop+"/access", contract.RawAccessRequest{Reason: "unselected"}).code() == contract.ErrEvidenceExpired
	})
}
