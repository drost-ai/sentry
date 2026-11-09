package platform_test

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/drost-ai/sentry/internal/apiclient"
	"github.com/drost-ai/sentry/internal/contract"
	"github.com/drost-ai/sentry/internal/platform"
	"github.com/drost-ai/sentry/internal/retention"
	"github.com/drost-ai/sentry/internal/store"
	"github.com/drost-ai/sentry/internal/testenv"
)

// E05-A49: sensor evidence through an online backup and a restore keeps
// its IDs up to the recovery point and loses what came after it
// explicitly; the producer state is the restored history's, so an agent
// that already discarded acknowledged records cannot have them pass the
// boundary: its next record carries records_before_this_one_not_in_custody
// and coverage marks the loss. Runs on the configured catalog backend
// (SENTRY_TEST_CATALOG=postgresql for PostgreSQL).
func TestSensorEvidenceThroughBackupAndRestore(t *testing.T) {
	sensorEvidenceThroughBackupAndRestore(t, false)
}
func TestGroupedSensorEvidenceThroughBackupAndRestore(t *testing.T) {
	sensorEvidenceThroughBackupAndRestore(t, true)
}
func TestSealedSensorEvidenceThroughBackupAndRestore(t *testing.T) {
	sensorEvidenceThroughBackupAndRestore(t, true, true)
}
func sensorEvidenceThroughBackupAndRestore(t *testing.T, grouped bool, sealed ...bool) {
	opts := testenv.Options{Archive: "none", NoGateway: true}
	if grouped {
		opts.GroupRetention = &store.GroupRetention{BucketSeconds: 1, RawSeconds: 60, DerivedSeconds: 60, JournalSeconds: 10, HistorySeconds: 10, Slots: 256, MaxRecords: 1000, MaxSources: 8, MaxProtectedRecords: 128, MaxProtectedBytes: 16 << 20}
	}
	structural := len(sealed) > 0 && sealed[0]
	if structural {
		opts.Catalog = "postgresql"
		opts.Archive = "local"
		opts.CustodyRuntime = platform.SealedCustodyV1
		opts.GroupRetention.CustodyMode = store.SealedGroupCustodyV1
		opts.GroupRetention.ArchiveClass = "routine"
		opts.Metadata = &retention.MetadataConfig{Journal: store.JournalLimits{RetainSeconds: 600, HardCapBytes: 1 << 30, ControlReserveBytes: 8 << 20}}
		opts.ArchiveTune = func(a *platform.ArchiveConfig) { a.ExperimentalIndexedWork = true; a.SegmentMaxAgeSeconds = 1 }
	}
	env := testenv.Start(t, opts)
	ctx := context.Background()
	const node = "2e98199c-4708-415c-bb8f-fd7322eb5a14"
	cluster := contract.ClusterIncarnation(strings.Repeat("c", 64), "9d2643e6-2801-41b6-815c-f53dc14edde8")
	admin := env.AdminClient()
	if err := admin.Do(ctx, "POST", "/v1/admin/sensor-sources", contract.SensorSourceRequest{Target: testenv.Target, Producer: "sn-recovery", Cluster: cluster, NodeUID: node,
		Kinds: []string{contract.SensorProcessExec, contract.SensorGap, contract.SensorHeartbeat}}, nil); err != nil {
		t.Fatal(err)
	}
	var issued contract.IssuedCredential
	if err := admin.Do(ctx, "POST", "/v1/admin/principals", contract.CreatePrincipalRequest{Name: "sn-recovery", Role: contract.RoleSensor, Target: testenv.Target, Producer: "sn-recovery"}, &issued); err != nil {
		t.Fatal(err)
	}
	for _, who := range []string{"reader", "defender"} {
		if err := admin.Do(ctx, "POST", "/v1/admin/grants", contract.GrantSpec{Principal: env.Principals[who].PrincipalID, Targets: []string{testenv.Target}, Capabilities: []string{},
			Constraints: contract.GrantConstraints{MaxDurationSeconds: 60, MaxEvidenceAgeSeconds: 60, MaxPredicateConditions: 1, OnInsufficientBaseline: "deny", MinEvidenceDurability: contract.DurabilityLocalDurable}}, nil); err != nil {
			t.Fatal(err)
		}
	}
	sensor := apiclient.New(env.PlatformURL(), issued.Token, nil)
	const epoch = "recoveryepoch00001"
	if err := sensor.Do(ctx, "POST", "/v1/sensor-producer/epochs", contract.ProducerEpochRequest{Epoch: epoch}, nil); err != nil {
		t.Fatal(err)
	}
	exec := func(seq uint64) contract.SensorRecord {
		now := time.Now().UTC()
		return contract.SensorRecord{Format: contract.FormatSensorRecord, Kind: contract.SensorProcessExec,
			Identity:     contract.EvidenceIdentity{Installation: env.Store().Installation(), Target: testenv.Target, Producer: "sn-recovery", Epoch: epoch, Sequence: seq},
			Source:       contract.SensorSourceInfo{Collector: "tetragon", CollectorVersion: "v1.7.1", PolicyRevision: strings.Repeat("a", 64), NativeID: "n"},
			Scope:        contract.SensorScope{Cluster: cluster, NodeUID: node},
			Workload:     &contract.WorkloadRef{Attribution: contract.AttributionMetadata, Namespace: "e05-app-a", PodUID: "28d64e45-61d4-4593-b454-95b142203ce4"},
			Times:        contract.SensorTimes{OccurredAt: &now, OccurredClock: contract.ClockNodeRealtime, ObservedAt: now, SealedAt: now},
			Completeness: contract.Completeness{Status: contract.CompletenessComplete},
			Exec:         &contract.ProcessExec{Process: contract.ProcessRef{ExecID: "e", PID: 1, Binary: "/bin/true"}, Acquisition: contract.AcquireKernelEvent, Argv: []byte("x"), ArgvForm: contract.ArgvJoinedLossy}}
	}
	commit := func(recs ...contract.SensorRecord) []string {
		t.Helper()
		var out contract.ProducerBatchReceipt
		send := func() bool {
			out = contract.ProducerBatchReceipt{}
			err := sensor.Do(ctx, "POST", "/v1/sensor-producer/record-batches", contract.SensorBatch{Format: contract.FormatSensorBatch, Records: recs}, &out)
			if e, ok := err.(*apiclient.Error); structural && ok && e.Body.Code == contract.ErrUnavailable && e.Body.Details["reason"] == "journal_accounting_pending" {
				return false // unchanged identities remain in the producer outbox
			}
			if err != nil {
				t.Fatal(err)
			}
			return true
		}
		if structural {
			env.WaitFor("restore journal admission ready", 15*time.Second, send)
		} else {
			send()
		}
		var ids []string
		for _, r := range out.Results {
			if r.Status != contract.BatchCommitted {
				t.Fatalf("record %+v", r)
			}
			ids = append(ids, r.EvidenceID)
		}
		return ids
	}
	before := commit(exec(1), exec(2), exec(3))
	if structural {
		env.WaitFor("real sealed custody before public backup", 15*time.Second, func() bool {
			for _, id := range before {
				var c contract.CustodyStatus
				if err := env.Client("reader").Do(ctx, "GET", "/v1/evidence/"+id+"/custody", nil, &c); err != nil {
					t.Fatal(err)
				}
				if c.Archive.State != contract.ArchiveCommitted {
					return false
				}
			}
			return true
		})
	}
	var m contract.BackupManifest
	if err := admin.Do(ctx, "POST", "/v1/admin/backups", contract.BackupRequest{Reason: "sensor recovery"}, &m); err != nil {
		t.Fatal(err)
	}
	// Acknowledged after the snapshot: the agent's spool deletes these.
	after := commit(exec(4), exec(5))
	cursor := drain(t, env)

	env.StopPlatform()
	path := restoreConfig(t, env)
	if rep, err := platform.Restore(ctx, m.Directory, path); err != nil || rep.Result != "restored" {
		t.Fatalf("restore %+v %v", rep, err)
	}
	cfg, err := platform.LoadConfig(path)
	if err != nil {
		t.Fatal(err)
	}
	env.PlatformCfg = cfg
	env.StartPlatform()
	reader := env.Client("reader")
	for _, id := range before {
		var o contract.SensorObservation
		if err := reader.Do(ctx, "GET", "/v1/sensor/observations/"+id, nil, &o); err != nil || o.EvidenceID != id {
			t.Fatalf("sensor evidence before the recovery point %s: %v", id, err)
		}
	}
	for _, id := range after {
		if err := reader.Do(ctx, "GET", "/v1/sensor/observations/"+id, nil, nil); err == nil {
			t.Fatalf("sensor evidence after the recovery point %s survived the restore", id)
		}
	}
	var state contract.ProducerState
	if err := sensor.Do(ctx, "GET", "/v1/sensor-producer/state", nil, &state); err != nil || len(state.Epochs) != 1 || state.Epochs[0].LastSequence != 3 {
		t.Fatalf("producer state after the restore: %+v %v", state, err)
	}
	if _, r := events(t, env, cursor); r.code() != contract.ErrCursorExpired {
		t.Fatalf("a cursor past the restore point: %d %s", r.status, r.body)
	}
	// The agent continues with its next sequence: the hole is stated.
	next := commit(exec(6))
	var o contract.SensorObservation
	if err := reader.Do(ctx, "GET", "/v1/sensor/observations/"+next[0], nil, &o); err != nil || !strings.Contains(strings.Join(o.Uncertainties, ","), contract.UncertainSequenceGap) {
		t.Fatalf("record after the hole: %+v %v", o.Uncertainties, err)
	}
	var cov contract.SensorCoverage
	if err := reader.Do(ctx, "GET", "/v1/sensor/coverage?target="+testenv.Target, nil, &cov); err != nil {
		t.Fatal(err)
	}
	for _, p := range cov.Sources[0].Planes {
		if p.Plane == contract.PlaneProcess && !p.LossUncertain {
			t.Fatalf("coverage after the hole: %+v", p)
		}
	}
	// A continuous record states no hole.
	cont := commit(exec(7))
	reader.Do(ctx, "GET", "/v1/sensor/observations/"+cont[0], nil, &o)
	if strings.Contains(strings.Join(o.Uncertainties, ","), contract.UncertainSequenceGap) {
		t.Fatal("a continuous record was said to follow a hole")
	}
}
