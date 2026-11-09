package retention_test

import (
	"fmt"
	"strings"
	"testing"

	"github.com/drost-ai/sentry/internal/contract"
	"github.com/drost-ai/sentry/internal/store"
)

func admittedFixtureGroups(t *testing.T, e *env, count int) []store.EvidenceGroup {
	t.Helper()
	cfg := *e.st.GroupRetention()
	original := cfg
	cfg.MaxRecords = 1
	if err := e.st.ConfigureEvidenceGroups(cfg); err != nil {
		t.Fatal(err)
	}
	b := store.ProducerBinding{Principal: e.binding.Principal, Target: e.binding.Target, Producer: "lifecycle-fixture"}
	epoch := "fixturegroups0001"
	cluster := contract.ClusterIncarnation(strings.Repeat("c", 64), "9d2643e6-2801-41b6-815c-f53dc14edde8")
	node := "2e98199c-4708-415c-bb8f-fd7322eb5a14"
	if err := e.st.Update(func(tx *store.Tx) error {
		return tx.PutSensorSource(contract.SensorSource{Format: contract.FormatSensorSource, Target: b.Target, Producer: b.Producer, Cluster: cluster, NodeUID: node, Kinds: []string{contract.SensorProcessExec}, Planes: []string{contract.PlaneProcess}, CreatedAt: e.now()})
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := e.st.RegisterEpoch(b, epoch); err != nil {
		t.Fatal(err)
	}
	var records []*contract.SensorRecord
	for i := 1; i <= count; i++ {
		at := e.now()
		records = append(records, &contract.SensorRecord{Format: contract.FormatSensorRecord, Kind: contract.SensorProcessExec, Identity: contract.EvidenceIdentity{Installation: inst, Target: b.Target, Producer: b.Producer, Epoch: epoch, Sequence: uint64(i)}, Source: contract.SensorSourceInfo{Collector: "tetragon", CollectorVersion: "fixture", PolicyRevision: strings.Repeat("a", 64), NativeID: fmt.Sprint(i)}, Scope: contract.SensorScope{Cluster: cluster, NodeUID: node}, Times: contract.SensorTimes{OccurredAt: &at, OccurredClock: contract.ClockNodeRealtime, ObservedAt: at, SealedAt: at}, Completeness: contract.Completeness{Status: contract.CompletenessComplete}, Exec: &contract.ProcessExec{Process: contract.ProcessRef{ExecID: fmt.Sprint(i), PID: uint32(i), Binary: "/bin/true"}, Acquisition: contract.AcquireKernelEvent, Argv: []byte("fixture"), ArgvForm: contract.ArgvJoinedLossy}})
	}
	var groups []store.EvidenceGroup
	for start := 0; start < len(records); start += 64 {
		out, err := e.st.CommitSensorRecords(b, records[start:min(start+64, len(records))], nil)
		if err != nil {
			t.Fatal(err)
		}
		for _, r := range out {
			if r.Err != nil {
				t.Fatal(r.Err)
			}
			if err := e.st.View(func(tx *store.Tx) error {
				g, err := tx.EvidenceGroupFor(r.Receipt.EvidenceID)
				if err != nil {
					return err
				}
				groups = append(groups, *g)
				return nil
			}); err != nil {
				t.Fatal(err)
			}
		}
	}
	if err := e.st.ConfigureEvidenceGroups(original); err != nil {
		t.Fatal(err)
	}
	return groups
}
