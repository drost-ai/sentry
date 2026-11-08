package archive_test

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/drost-ai/sentry/internal/archive"
	"github.com/drost-ai/sentry/internal/contract"
	"github.com/drost-ai/sentry/internal/store"
)

func sensorArchiveRecords(t *testing.T, e *env, n int) []string {
	return sensorArchiveRecordsForTarget(t, e, "demo-web", n)
}

func sensorArchiveRecordsForTarget(t *testing.T, e *env, target string, n int) []string {
	t.Helper()
	b := store.ProducerBinding{Principal: "pr_bbbbbbbbbbbbbbbbbbbbbbbbbb", Target: target, Producer: "sensor-bulk"}
	cluster := contract.ClusterIncarnation(strings.Repeat("c", 64), "9d2643e6-2801-41b6-815c-f53dc14edde8")
	const node = "2e98199c-4708-415c-bb8f-fd7322eb5a14"
	const epoch = "sensorarchive0001"
	if err := e.st.Update(func(tx *store.Tx) error {
		return tx.PutSensorSource(contract.SensorSource{Format: contract.FormatSensorSource, Target: b.Target, Producer: b.Producer, Cluster: cluster, NodeUID: node, Kinds: []string{contract.SensorProcessExec}, Planes: []string{contract.PlaneProcess}, CreatedAt: e.now()})
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := e.st.RegisterEpoch(b, epoch); err != nil {
		t.Fatal(err)
	}
	ids := make([]string, 0, n)
	for offset := 0; offset < n; offset += 64 {
		var records []*contract.SensorRecord
		for i := offset; i < min(offset+64, n); i++ {
			at := e.now()
			r := &contract.SensorRecord{Format: contract.FormatSensorRecord, Kind: contract.SensorProcessExec, Identity: contract.EvidenceIdentity{Installation: inst, Target: b.Target, Producer: b.Producer, Epoch: epoch, Sequence: uint64(i + 1)}, Source: contract.SensorSourceInfo{Collector: "tetragon", CollectorVersion: "test", PolicyRevision: strings.Repeat("a", 64), NativeID: fmt.Sprint(i)}, Scope: contract.SensorScope{Cluster: cluster, NodeUID: node}, Workload: &contract.WorkloadRef{Attribution: contract.AttributionMetadata, Namespace: "e05-app-a", PodUID: "28d64e45-61d4-4593-b454-95b142203ce4"}, Times: contract.SensorTimes{OccurredAt: &at, OccurredClock: contract.ClockNodeRealtime, ObservedAt: at, SealedAt: at}, Completeness: contract.Completeness{Status: contract.CompletenessComplete}, Exec: &contract.ProcessExec{Process: contract.ProcessRef{ExecID: fmt.Sprintf("exec-%d", i), PID: uint32(i + 1), Binary: "/bin/true"}, Acquisition: contract.AcquireKernelEvent, Argv: []byte("x"), ArgvForm: contract.ArgvJoinedLossy}}
			if err := r.Validate(); err != nil {
				t.Fatal(err)
			}
			records = append(records, r)
			ids = append(ids, r.Identity.EvidenceID())
		}
		results, err := e.st.CommitSensorRecords(b, records, []store.SensorHook{e.ar.ExtendSensor})
		if err != nil {
			t.Fatal(err)
		}
		for _, r := range results {
			if r.Err != nil || r.Receipt.Archive != contract.ArchivePending {
				t.Fatalf("sensor commit %+v", r)
			}
		}
	}
	return ids
}

func TestSensorArchiveCommitBatchesReadsAndPublishesEveryRecord(t *testing.T) {
	var e *env
	var before, reads uint64
	var traces []archive.SegmentTrace
	e = newEnv(t, "local", archive.Config{SegmentMaxAge: time.Second, Trace: func(tr archive.SegmentTrace) { reads = e.st.BackendReads() - before; traces = append(traces, tr) }})
	ids := sensorArchiveRecords(t, e, 600)
	projectionBefore := map[string][]byte{}
	if err := e.st.View(func(tx *store.Tx) error {
		for _, id := range ids {
			projectionBefore[id] = append([]byte(nil), tx.GetRaw("sensor_observations", id)...)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 3; i++ {
		e.commit(fmt.Sprintf("/mixed/%d", i), []byte("HTTP body"))
	}
	e.ar.Faults = &archive.Faults{BeforeCommit: func() error { before = e.st.BackendReads(); return nil }}
	e.advance(2 * time.Minute)
	if err := e.step(e.lease("bulk")); err != nil {
		t.Fatal(err)
	}
	if len(traces) != 1 || traces[0].Records != 603 {
		t.Fatalf("segment publication %+v", traces)
	}
	t.Logf("603 mixed records, %d commit backend reads", reads)
	if e.dsn != "" && reads > 100 {
		t.Fatalf("sensor archive commit still reads per record: %d", reads)
	}
	if err := e.st.View(func(tx *store.Tx) error {
		for _, id := range ids {
			if !bytes.Equal(projectionBefore[id], tx.GetRaw("sensor_observations", id)) {
				return fmt.Errorf("archive rewrote projection %s", id)
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	for _, id := range ids {
		c := e.custody(id)
		obs, found, err := e.st.SensorObservation(id)
		if c == nil || c.State != contract.ArchiveCommitted || err != nil || !found || obs.Durability.Archive != contract.ArchiveCommitted {
			t.Fatalf("custody/projection diverged: %+v %+v %v", c, obs, err)
		}
	}
	events, _, _, _, err := e.st.ReadEvents(0, 10000, 10000, func(v *contract.Event) bool { return v.Type == contract.EventSensorCustody })
	if err != nil || len(events) != 600 {
		t.Fatalf("sensor notifications %d %v", len(events), err)
	}
}

func TestArchiveCommitChunksRemainAtomicOnLateProjectionError(t *testing.T) {
	var traces int
	e := newEnv(t, "local", archive.Config{SegmentMaxAge: time.Second, Trace: func(archive.SegmentTrace) { traces++ }})
	ids := sensorArchiveRecords(t, e, 600)
	var badID string
	var original []byte
	injected := false
	e.ar.Faults = &archive.Faults{BeforeCommit: func() error {
		if injected {
			return nil
		}
		injected = true
		return e.st.Update(func(tx *store.Tx) error {
			c, err := archive.GetCustody(tx, ids[0])
			if err != nil {
				return err
			}
			seg, err := archive.GetSegment(tx, c.SegmentID)
			if err != nil {
				return err
			}
			badID = seg.Entries[300]
			original = append([]byte(nil), tx.GetRaw("sensor_observations", badID)...)
			if len(original) == 0 {
				t.Fatal("late projection fixture missing")
			}
			return tx.PutRaw("sensor_observations", badID, []byte("{"))
		})
	}}
	e.advance(2 * time.Minute)
	lease := e.lease("atomic")
	_ = e.step(lease)
	if !injected || traces != 0 {
		t.Fatalf("failed publication escaped: injected=%v traces=%d", injected, traces)
	}
	for _, id := range ids {
		if c := e.custody(id); c == nil || c.State != contract.ArchivePending {
			t.Fatalf("partial segment publication: %+v", c)
		}
	}
	events, _, _, _, err := e.st.ReadEvents(0, 10000, 10000, func(v *contract.Event) bool { return v.Type == contract.EventSensorCustody })
	if err != nil || len(events) != 0 {
		t.Fatalf("aborted notifications %d %v", len(events), err)
	}
	if err := e.st.Update(func(tx *store.Tx) error { return tx.PutRaw("sensor_observations", badID, original) }); err != nil {
		t.Fatal(err)
	}
	e.advance(time.Minute)
	if err := e.step(lease); err != nil {
		t.Fatal(err)
	}
	if traces != 1 {
		t.Fatalf("retry trace count %d", traces)
	}
	for _, id := range ids {
		if c := e.custody(id); c == nil || c.State != contract.ArchiveCommitted {
			t.Fatalf("retry did not commit: %+v", c)
		}
	}
}

func TestGroupedSensorArchivePublishesExactBatchedCustody(t *testing.T) {
	for _, summaries := range []bool{false, true} {
		t.Run(fmt.Sprint(summaries), func(t *testing.T) { testGroupedSensorArchivePublishesExactBatchedCustody(t, summaries) })
	}
}
func testGroupedSensorArchivePublishesExactBatchedCustody(t *testing.T, summaries bool) {
	var before, reads uint64
	var e *env
	e = newEnv(t, "local", archive.Config{SegmentMaxAge: time.Second, IndexedWork: true, Trace: func(archive.SegmentTrace) { reads = e.st.BackendReads() - before }})
	if err := e.st.ConfigureEvidenceGroups(store.GroupRetention{JournalSeconds: 600, HistorySeconds: 600, BucketSeconds: 10, RawSeconds: 60, DerivedSeconds: 60, Slots: 256, MaxRecords: 100000, MaxSources: 8, MaxProtectedRecords: 1024, MaxProtectedBytes: 128 << 20}); err != nil {
		t.Fatal(err)
	}
	if summaries {
		e.ar.EnableGroupSummariesExperiment()
	}
	ids := sensorArchiveRecords(t, e, 128)
	e.ar.Faults = &archive.Faults{BeforeCommit: func() error { before = e.st.BackendReads(); return nil }}
	// Existing fixture helpers drive real segment writes and verified commits.
	e.advance(2 * time.Second)
	if err := e.step(e.lease("grouped")); err != nil {
		t.Fatal(err)
	}
	seen := map[string]int{}
	events, _, _, _, err := e.st.ReadEvents(0, 500, 10000, nil)
	if err != nil {
		t.Fatal(err)
	}
	frames := 0
	for _, ev := range events {
		if ev.Type != contract.EventSensorCustodyBatch {
			continue
		}
		frames++
		var data contract.SensorCustodyBatchData
		if err := json.Unmarshal(ev.Data, &data); err != nil {
			t.Fatal(err)
		}
		for _, change := range data.Changes {
			if change.Transition == contract.CustodyCommitted {
				seen[change.EvidenceID]++
			}
		}
	}
	t.Logf("128 grouped records, %d commit read requests", reads)
	if e.dsn != "" && reads > 100 {
		t.Fatalf("grouped archive commit performs member index lookups: %d reads", reads)
	}
	if frames == 0 || frames >= len(ids) {
		t.Fatal("custody did not batch", frames)
	}
	if err := e.st.View(func(tx *store.Tx) error {
		for _, id := range ids {
			if seen[id] != 1 {
				t.Fatal("missing/duplicate custody", id, seen[id])
			}
			c, err := archive.GetCustody(tx, id)
			if err != nil {
				return err
			}
			if c == nil || c.State != contract.ArchiveCommitted {
				t.Fatal("false commitment", c)
			}
			g, err := tx.EvidenceGroupFor(id)
			if err != nil {
				return err
			}
			if g == nil || g.PendingCustody != 0 {
				t.Fatal("pending summary not discharged", g)
			}
		}
		return tx.ValidateJournalAccounting()
	}); err != nil {
		t.Fatal(err)
	}
}
