package store

import (
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/drost-ai/sentry/internal/catalog"
	"github.com/drost-ai/sentry/internal/contract"
)

// Real public Store commit calls are parked before their committer starts,
// then released together. This deterministically exercises sensor -> HTTP in
// ONE backend transaction, including a failed sensor callback/savepoint.
func TestSensorAdmissionScopeDoesNotLeakToFollowingGroupedHTTP(t *testing.T) {
	for _, rejected := range []bool{false, true} {
		t.Run(map[bool]string{false: "committed", true: "rolled-back"}[rejected], func(t *testing.T) {
			e := newEnv(t)
			s := e.open(t, nil)
			defer s.Close()
			cfg := testGroupRetention()
			cfg.CustodyMode = SealedGroupCustodyV1
			cfg.ArchiveClass = "standard"
			if err := s.ConfigureEvidenceGroups(cfg); err != nil {
				t.Fatal(err)
			}
			r := layoutSensorRecord(1)
			if err := s.Update(func(tx *Tx) error {
				return tx.PutSensorSource(contract.SensorSource{Format: contract.FormatSensorSource, Target: layoutSensor.Target, Producer: layoutSensor.Producer, Cluster: r.Scope.Cluster, NodeUID: r.Scope.NodeUID, Kinds: []string{r.Kind}, Planes: []string{contract.PlaneProcess}, CreatedAt: time.Now().UTC()})
			}); err != nil {
				t.Fatal(err)
			}
			if _, err := s.RegisterEpoch(layoutSensor, layoutEpoch); err != nil {
				t.Fatal(err)
			}
			epoch := contract.NewEpoch()
			if _, err := s.RegisterEpoch(binding, epoch); err != nil {
				t.Fatal(err)
			}
			http := makeRecord(epoch, 1, "/scope", nil, nil, nil)
			var scopes []bool
			var txs []*Tx
			s.AddPrefetcher(func(tx *Tx, _ []string) {
				scopes = append(scopes, tx.NativeSensorAdmissionBatch())
				txs = append(txs, tx)
			})
			g := &s.groups[catalog.LaneControl]
			g.once.Do(func() {
				g.ch = make(chan *groupCall, groupQueue)
				g.stop = make(chan struct{})
				g.done = make(chan struct{})
			})
			var start sync.Once
			run := func() { start.Do(func() { go s.runGrouper(g, catalog.LaneControl) }) }
			defer run()
			type result struct {
				rows []CommitResult
				err  error
			}
			sensorDone, httpDone := make(chan result, 1), make(chan result, 1)
			injected := errors.New("sensor callback rollback")
			var hooks []SensorHook
			if rejected {
				hooks = []SensorHook{func(*Tx, *contract.SensorRecord, string, *contract.SensorObservation) error { return injected }}
			}
			go func() {
				rows, err := s.CommitSensorRecords(layoutSensor, []*contract.SensorRecord{r}, hooks)
				sensorDone <- result{rows, err}
			}()
			take := func() *groupCall {
				t.Helper()
				select {
				case call := <-g.ch:
					return call
				case <-time.After(5 * time.Second):
					t.Fatal("commit did not reach parked queue")
					return nil
				}
			}
			first := take()
			go func() {
				rows, err := s.CommitRecords(binding, []*contract.ProducerRecord{http}, project)
				httpDone <- result{rows, err}
			}()
			second := take()
			before := s.Commits()
			g.ch <- first
			g.ch <- second
			run()
			sensor, httpResult := <-sensorDone, <-httpDone
			if rejected {
				if !errors.Is(sensor.err, injected) {
					t.Fatal("sensor rollback not returned", sensor.err)
				}
			} else if sensor.err != nil || len(sensor.rows) != 1 || sensor.rows[0].Err != nil || sensor.rows[0].Receipt.JournalSeq == 0 {
				t.Fatal("sensor receipt", sensor)
			}
			if httpResult.err != nil || len(httpResult.rows) != 1 || httpResult.rows[0].Err != nil || httpResult.rows[0].Receipt.JournalSeq == 0 {
				t.Fatal("HTTP receipt", httpResult)
			}
			if s.Commits()-before != 1 || len(txs) != 2 || txs[0] != txs[1] {
				t.Fatal("not one actual grouped backend commit", s.Commits()-before, len(txs))
			}
			if len(scopes) != 2 || !scopes[0] || scopes[1] {
				t.Fatal("native sensor flag leaked into HTTP prefetch", scopes)
			}
			if txs[0].NativeSensorAdmissionBatch() {
				t.Fatal("batch scope remained set after callbacks returned")
			}
			if _, _, err := s.RawRecord(http.Identity.EvidenceID()); err != nil {
				t.Fatal("committed HTTP lost", err)
			}
			if _, _, err := s.RawSensorRecord(r.Identity.EvidenceID()); rejected && err == nil || !rejected && err != nil {
				t.Fatal("sensor outcome disagrees with grouped rollback", rejected, err)
			}
		})
	}
}
