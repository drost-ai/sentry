package store

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/drost-ai/sentry/internal/contract"
)

func TestDetectionBatchesSensorTombstoneReads(t *testing.T) {
	e := newEnv(t)
	s := e.open(t, nil)
	defer s.Close()
	b := ProducerBinding{Target: binding.Target, Producer: "sensor-batch"}
	cluster := contract.ClusterIncarnation(strings.Repeat("a", 64), "9d2643e6-2801-41b6-815c-f53dc14edde8")
	const node = "2e98199c-4708-415c-bb8f-fd7322eb5a14"
	const epoch = "detectionepoch000aaa"
	if err := s.Update(func(tx *Tx) error {
		return tx.PutSensorSource(contract.SensorSource{Target: b.Target, Producer: b.Producer, Cluster: cluster, NodeUID: node, Kinds: []string{contract.SensorLogFragment}})
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.RegisterEpoch(b, epoch); err != nil {
		t.Fatal(err)
	}
	var recs []*contract.SensorRecord
	now := time.Now().UTC()
	data := []byte("ordinary log line")
	for i := 0; i < 64; i++ {
		r := &contract.SensorRecord{Format: contract.FormatSensorRecord, Identity: contract.EvidenceIdentity{Installation: testInstallation, Target: b.Target, Producer: b.Producer, Epoch: epoch, Sequence: uint64(i + 1)}, Kind: contract.SensorLogFragment,
			Source:   contract.SensorSourceInfo{Collector: "sentry-cri", CollectorVersion: "test", PolicyRevision: strings.Repeat("a", 64), NativeID: fmt.Sprintf("line-%d", i)},
			Workload: &contract.WorkloadRef{Attribution: contract.AttributionMetadata, Namespace: "app", PodUID: "28d64e45-61d4-4593-b454-95b142203ce4"},
			Scope:    contract.SensorScope{Cluster: cluster, NodeUID: node}, Times: contract.SensorTimes{OccurredAt: &now, OccurredClock: contract.ClockNodeRealtime, ObservedAt: now, SealedAt: now}, Completeness: contract.Completeness{Status: contract.CompletenessComplete},
			LogFrag: &contract.LogFragment{File: contract.LogFileRef{Path: "/var/log/pods/app/log/0.log", Device: 1, Inode: 1, Generation: "lg_" + strings.Repeat("a", 32), Offset: int64(i * len(data)), Length: int64(len(data))}, Stream: "stdout", Tag: "F", Timestamp: &now, Content: data, LastChunk: true, LineSHA256: digest(data)}}
		if err := r.Validate(); err != nil {
			t.Fatal(err)
		}
		recs = append(recs, r)
	}
	results, err := s.CommitSensorRecords(b, recs, nil)
	if err != nil {
		t.Fatal(err)
	}
	ids := []string{}
	for _, r := range results {
		if r.Err != nil {
			t.Fatal(r.Err)
		}
		ids = append(ids, r.Receipt.EvidenceID)
	}
	// Include real expired input: batching cannot omit the gap check.
	if err := s.Update(func(tx *Tx) error {
		if _, err := tx.ExpireRaw(ids[1], "test"); err != nil {
			return err
		}
		return tx.ExpireDerived(ids[1], "test")
	}); err != nil {
		t.Fatal(err)
	}
	before := s.BackendReads()
	if err := s.View(func(tx *Tx) error {
		tx.PrefetchDetection(ids, nil)
		for i, id := range ids {
			obs, found, err := tx.SensorObservation(id)
			if err != nil {
				return err
			}
			tomb, err := tx.RecordTombstone(id)
			if err != nil {
				return err
			}
			if i == 1 {
				if found || tomb == nil || tomb.DerivedExpiredAt == nil {
					t.Fatal("expired input changed")
				}
			} else if !found || obs.Kind != contract.SensorLogFragment || tomb != nil {
				t.Fatal("live input changed")
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	reads := s.BackendReads() - before
	t.Logf("64 sensor projections and tombstone checks: %d backend reads", reads)
	if e.postgres() && reads > 2 {
		t.Fatalf("sensor batch still reads tombstones individually: %d", reads)
	}
}
