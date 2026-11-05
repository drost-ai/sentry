package store

import (
	"context"
	"encoding/json"
	"errors"
	"reflect"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/drost-ai/sentry/internal/catalog/pgcat"
	"github.com/drost-ai/sentry/internal/contract"
	"github.com/drost-ai/sentry/internal/pgtest"
)

func TestSensorPreparationDoesNotHoldWriterAndRechecksSource(t *testing.T) {
	s := newEnv(t).open(t, nil)
	defer s.Close()
	commitSensor(t, s, 1)
	entered, release := make(chan struct{}), make(chan struct{})
	var once sync.Once
	unblock := func() { once.Do(func() { close(release) }) }
	defer unblock()
	s.faults = &Faults{BeforeSensorSeal: func() error { close(entered); <-release; return nil }}
	result := make(chan []CommitResult, 1)
	done := make(chan error, 1)
	go func() {
		r, err := s.CommitSensorRecords(layoutSensor, []*contract.SensorRecord{layoutSensorRecord(2)}, nil)
		result <- r
		done <- err
	}()
	<-entered
	changed := make(chan error, 1)
	go func() {
		changed <- s.Update(func(tx *Tx) error {
			source, err := tx.SensorSource(layoutSensor.Target, layoutSensor.Producer)
			if err != nil {
				return err
			}
			now := s.Now()
			source.RetiredAt = &now
			return tx.PutSensorSource(*source)
		})
	}()
	select {
	case err := <-changed:
		if err != nil {
			unblock()
			<-done
			t.Fatal(err)
		}
	case <-time.After(2 * time.Second):
		unblock()
		<-changed
		<-done
		t.Fatal("sensor encryption held the catalog writer")
	}
	unblock()
	r := <-result
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if len(r) != 1 || r[0].Err == nil || r[0].Receipt.EvidenceID != "" {
		t.Fatal("prepared bytes bypassed current source authority", r)
	}
	if _, found, err := s.SensorObservation(layoutSensorRecord(2).Identity.EvidenceID()); err != nil || found {
		t.Fatal("rejected preparation became visible", found, err)
	}
}
func TestPreparedSensorBatchKeepsPartialFailureAndExactReplay(t *testing.T) {
	s := newEnv(t).open(t, nil)
	defer s.Close()
	commitSensor(t, s, 1)
	a, bad, c := layoutSensorRecord(2), layoutSensorRecord(3), layoutSensorRecord(4)
	bad.Scope.Cluster = "another-cluster"
	before := s.JournalHead()
	out, err := s.CommitSensorRecords(layoutSensor, []*contract.SensorRecord{a, bad, c}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(out) != 3 || out[0].Err != nil || out[1].Err == nil || out[2].Err != nil {
		t.Fatal("partial result changed", out)
	}
	if out[1].Receipt.EvidenceID != "" || out[2].Receipt.JournalSeq != out[0].Receipt.JournalSeq+1 {
		t.Fatal("failed member left publication state", out)
	}
	after := s.JournalHead()
	if after != before+2 {
		t.Fatal("journal publication changed", before, after)
	}
	for _, rec := range []*contract.SensorRecord{a, c} {
		got, source, err := s.RawSensorRecord(rec.Identity.EvidenceID())
		if err != nil || source == "" || !reflect.DeepEqual(got, rec) {
			t.Fatal("prepared envelope changed", source, err)
		}
	}
	again, err := s.CommitSensorRecords(layoutSensor, []*contract.SensorRecord{a, c}, nil)
	if err != nil {
		t.Fatal(err)
	}
	for i, j := range []int{0, 2} {
		if again[i].Err != nil || !again[i].Receipt.Duplicate || again[i].Receipt.JournalSeq != out[j].Receipt.JournalSeq || again[i].Receipt.LocalDurableAt != out[j].Receipt.LocalDurableAt {
			t.Fatal("replay changed original receipt", again, out)
		}
	}
	noProblems(t, s)
}
func TestSensorPreparationFailureCommitsNothing(t *testing.T) {
	s := newEnv(t).open(t, nil)
	defer s.Close()
	commitSensor(t, s, 1)
	failure := errors.New("test: sensor preparation failed")
	before := s.JournalHead()
	s.faults = &Faults{BeforeSensorSeal: func() error { return failure }}
	out, err := s.CommitSensorRecords(layoutSensor, []*contract.SensorRecord{layoutSensorRecord(2), layoutSensorRecord(3)}, nil)
	if !errors.Is(err, failure) || out != nil {
		t.Fatal("failed preparation returned results", out, err)
	}
	after := s.JournalHead()
	if after != before {
		t.Fatal("failed preparation mutated journal", before, after)
	}
	for _, seq := range []uint64{2, 3} {
		if _, found, err := s.SensorObservation(layoutSensorRecord(seq).Identity.EvidenceID()); err != nil || found {
			t.Fatal("failed preparation became visible", seq, found, err)
		}
	}
}
func TestSensorEncryptionIsPreparedOnceAcrossRealRetry(t *testing.T) {
	env := newEnv(t)
	db := pgtest.Shared(t).NewDatabase(t)
	if _, err := pgcat.Migrate(context.Background(), pgcat.MigrateOptions{OwnerDSN: db.OwnerDSN, Schema: pgSchema, RuntimeRole: "sentry_runtime", AllowInsecureLocal: true}); err != nil {
		t.Fatal(err)
	}
	env.runtimeDSN = db.RuntimeDSN
	s := env.open(t, nil)
	defer s.Close()
	commitSensor(t, s, 1)
	rec := layoutSensorRecord(2)
	var seals atomic.Int64
	s.faults = &Faults{BeforeSensorSeal: func() error { seals.Add(1); return nil }}
	probe := db.FailCommitOnce(t, pgSchema, bucketRecords, []byte(rec.Identity.EvidenceID()), nil)
	attempts := 0
	out, err := s.CommitSensorRecords(layoutSensor, []*contract.SensorRecord{rec}, []SensorHook{func(tx *Tx, _ *contract.SensorRecord, id string, obs *contract.SensorObservation) error {
		attempts++
		obs.Uncertainties = append(obs.Uncertainties, "test_retry")
		return tx.Put("test_prepared_sensor", id, obs.Uncertainties)
	}})
	probe.Wait(t)
	if err != nil || len(out) != 1 || out[0].Err != nil {
		t.Fatal(out, err)
	}
	if attempts < 2 || seals.Load() != 1 {
		t.Fatal("mutable publication and immutable preparation share retry lifetime", attempts, seals.Load())
	}
	obs, found, err := s.SensorObservation(rec.Identity.EvidenceID())
	if err != nil || !found {
		t.Fatal(found, err)
	}
	count := 0
	for _, u := range obs.Uncertainties {
		if u == "test_retry" {
			count++
		}
	}
	if count != 1 {
		t.Fatal("aborted projection changes escaped", obs.Uncertainties)
	}
	raw, _, err := s.RawSensorRecord(rec.Identity.EvidenceID())
	if err != nil {
		t.Fatal(err)
	}
	want, _ := json.Marshal(rec)
	got, _ := json.Marshal(raw)
	if string(want) != string(got) {
		t.Fatal("retried publication changed raw evidence")
	}
}

func TestCloseDrainsSensorPreparationBeforeReleasingStore(t *testing.T) {
	e := newEnv(t)
	s := e.open(t, nil)
	commitSensor(t, s, 1)
	entered, release := make(chan struct{}), make(chan struct{})
	var once sync.Once
	unblock := func() { once.Do(func() { close(release) }) }
	defer unblock()
	s.faults = &Faults{BeforeSensorSeal: func() error { close(entered); <-release; return nil }}
	committed := make(chan error, 1)
	go func() {
		_, err := s.CommitSensorRecords(layoutSensor, []*contract.SensorRecord{layoutSensorRecord(2)}, nil)
		committed <- err
	}()
	<-entered
	closed := make(chan error, 1)
	go func() { closed <- s.Close() }()
	deadline := time.Now().Add(2 * time.Second)
	for {
		s.lifeMu.Lock()
		closing := s.closing
		s.lifeMu.Unlock()
		if closing {
			break
		}
		if time.Now().After(deadline) {
			unblock()
			<-committed
			<-closed
			t.Fatal("close did not begin")
		}
		time.Sleep(time.Millisecond)
	}
	select {
	case err := <-closed:
		unblock()
		<-committed
		t.Fatal("close escaped admitted sensor preparation", err)
	default:
	}
	unblock()
	if err := <-committed; !errors.Is(err, ErrStoreClosed) {
		t.Fatal("closing store accepted prepared publication", err)
	}
	if err := <-closed; err != nil {
		t.Fatal(err)
	}
	reopened := e.open(t, nil)
	defer reopened.Close()
	if _, found, err := reopened.SensorObservation(layoutSensorRecord(2).Identity.EvidenceID()); err != nil || found {
		t.Fatal("rejected shutdown publication survived reopen", found, err)
	}
}
