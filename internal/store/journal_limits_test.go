package store

import (
	"encoding/json"
	"errors"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/drost-ai/sentry/internal/contract"
)

func openJournalStore(t *testing.T, e env, l JournalLimits, count uint64, clock *atomic.Int64) *Store {
	t.Helper()
	s, err := e.tryOpen(Options{Dir: e.dir, KeyFile: e.keyFile, Installation: testInstallation, JournalRetention: count, JournalLimits: l, ProtectedConsumers: []string{"detector"}, Clock: func() time.Time { return time.Unix(0, clock.Load()).UTC() }})
	if err != nil {
		t.Fatal(err)
	}
	return s
}
func maintain(t *testing.T, s *Store, n, limit int) {
	t.Helper()
	for i := 0; i < n; i++ {
		if err := s.Update(func(tx *Tx) error { return tx.MaintainJournal(limit) }); err != nil {
			t.Fatal(err)
		}
	}
}
func journalBytes(t *testing.T, s *Store) uint64 {
	t.Helper()
	var n uint64
	if err := s.View(func(tx *Tx) error {
		return tx.ForEach(bucketJournal, "", "", func(_ string, raw []byte) error { n += uint64(len(raw)); return nil })
	}); err != nil {
		t.Fatal(err)
	}
	return n
}
func appendJournal(s *Store, kind string, size int) error {
	data, _ := json.Marshal(strings.Repeat("x", size))
	return s.Update(func(tx *Tx) error {
		_, err := tx.AppendEvent(contract.Event{Type: kind, Target: "demo-web", Subject: contract.Subject{Kind: "coverage", ID: "fixture"}, Data: data})
		return err
	})
}

func TestJournalCapacityProtectsInputAndLeavesControlsAvailable(t *testing.T) {
	e := newEnv(t)
	var clock atomic.Int64
	clock.Store(time.Now().UnixNano())
	s := openJournalStore(t, e, JournalLimits{RetainBytes: 1000, HardCapBytes: 4096}, 0, &clock)
	defer s.Close()
	if err := appendJournal(s, contract.EventObservationRecorded, 400); !retryableJournalError(err) {
		t.Fatalf("unaccounted input: %v", err)
	}
	maintain(t, s, 3, 2)
	count := 0
	for ; count < 30; count++ {
		err := appendJournal(s, contract.EventObservationRecorded, 400)
		if retryableJournalError(err) {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
	}
	if count == 0 || count == 30 {
		t.Fatal("admission ceiling did not apply")
	}
	before := s.JournalHead()
	maintain(t, s, 5, 2)
	js, err := s.JournalState()
	if err != nil {
		t.Fatal(err)
	}
	if js.Floor != 0 || js.ValueBytes > uint64(js.ProducerBudgetBytes) || js.ValueBytes != journalBytes(t, s) {
		t.Fatalf("protected input changed: %+v", js)
	}
	for i := 0; i < 4; i++ {
		if err := appendJournal(s, contract.EventGrantChanged, 1500); err != nil {
			t.Fatalf("control blocked: %v", err)
		}
	}
	js, _ = s.JournalState()
	if js.ProtectedOverage == 0 || !js.AdmissionPaused || js.Head != before+4 || js.ValueBytes != journalBytes(t, s) {
		t.Fatalf("control reserve accounting %+v", js)
	}
	if err := s.Update(func(tx *Tx) error { head, _ := tx.Head(); return tx.SetCheckpoint("detector", head) }); err != nil {
		t.Fatal(err)
	}
	maintain(t, s, 20, 2)
	js, _ = s.JournalState()
	if js.ValueBytes > 1000 || js.AdmissionPaused || js.ValueBytes != journalBytes(t, s) {
		t.Fatalf("journal did not recover: %+v", js)
	}
	if err := appendJournal(s, contract.EventObservationRecorded, 400); err != nil {
		t.Fatal(err)
	}
}

func TestJournalAccountingResumesAcrossRestart(t *testing.T) {
	e := newEnv(t)
	var clock atomic.Int64
	clock.Store(time.Now().UnixNano())
	s := openJournalStore(t, e, JournalLimits{}, 0, &clock)
	for i := 0; i < 12; i++ {
		if err := appendJournal(s, contract.EventCoverageChanged, 100); err != nil {
			t.Fatal(err)
		}
	}
	s.Close()
	l := JournalLimits{RetainBytes: 2000, HardCapBytes: 1 << 20}
	s = openJournalStore(t, e, l, 0, &clock)
	maintain(t, s, 2, 3) // clear the old index, then count only part of the journal
	if err := appendJournal(s, contract.EventGrantChanged, 100); err != nil {
		t.Fatal(err)
	}
	s.Close()
	s = openJournalStore(t, e, l, 0, &clock)
	defer s.Close()
	maintain(t, s, 12, 3)
	js, err := s.JournalState()
	if err != nil || !js.AccountingComplete || js.ValueBytes != journalBytes(t, s) || js.Head != 13 || js.Floor != 0 {
		t.Fatalf("resumed accounting %+v %v", js, err)
	}
}

func TestJournalUsesAgeCountAndByteFloorsWithClockRegression(t *testing.T) {
	e := newEnv(t)
	var clock atomic.Int64
	t0 := time.Now().UTC()
	clock.Store(t0.UnixNano())
	s := openJournalStore(t, e, JournalLimits{RetainSeconds: 30}, 100, &clock)
	defer s.Close()
	for _, offset := range []time.Duration{0, 100 * time.Second, -100 * time.Second} {
		clock.Store(t0.Add(offset).UnixNano())
		if err := appendJournal(s, contract.EventCoverageChanged, 100); err != nil {
			t.Fatal(err)
		}
	}
	clock.Store(t0.Add(time.Minute).UnixNano())
	s.Update(func(tx *Tx) error { return tx.SetCheckpoint("detector", 2) })
	maintain(t, s, 12, 2)
	js, _ := s.JournalState()
	if js.Floor != 2 {
		t.Fatalf("age floor bypassed protection or missed a later old event: %+v", js)
	}
	s.Update(func(tx *Tx) error { return tx.SetCheckpoint("detector", 3) })
	maintain(t, s, 4, 2)
	js, _ = s.JournalState()
	if js.Floor != 3 || js.ValueBytes != 0 {
		t.Fatalf("age floor did not finish: %+v", js)
	}
}

func TestJournalCapacityFailureRollsBackAnEntireProducerBatch(t *testing.T) {
	e := newEnv(t)
	var clock atomic.Int64
	clock.Store(time.Now().UnixNano())
	s := openJournalStore(t, e, JournalLimits{RetainBytes: 1000, HardCapBytes: 4096}, 0, &clock)
	defer s.Close()
	maintain(t, s, 3, 8)
	const epoch = "journalbatch0000aaaa"
	if _, err := s.RegisterEpoch(binding, epoch); err != nil {
		t.Fatal(err)
	}
	recs := []*contract.ProducerRecord{makeRecord(epoch, 1, "/one", nil, nil, nil), makeRecord(epoch, 2, "/two", nil, nil, nil)}
	projector := func(tx *Tx, r *contract.ProducerRecord, id string) (contract.Observation, error) {
		obs, err := project(tx, r, id)
		if err != nil {
			return obs, err
		}
		if r.Identity.Sequence == 2 {
			data, _ := json.Marshal(strings.Repeat("x", 6000))
			_, err = tx.AppendEvent(contract.Event{Type: contract.EventObservationRecorded, Target: r.Identity.Target, Subject: contract.Subject{Kind: "observation", ID: id}, Data: data})
		}
		return obs, err
	}
	before := s.JournalHead()
	out, err := s.CommitRecords(binding, recs, projector)
	if !retryableJournalError(err) || out != nil {
		t.Fatalf("transient capacity became permanent per-record outcomes: %+v %v", out, err)
	}
	if s.JournalHead() != before || journalBytes(t, s) != 0 {
		t.Fatal("failed batch changed journal/accounting")
	}
	if err := s.View(func(tx *Tx) error {
		for _, r := range recs {
			if tx.GetRaw(bucketRecords, r.Identity.EvidenceID()) != nil {
				return errors.New("partial record committed")
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}

func TestJournalAccountingValidationRejectsCorruptCounters(t *testing.T) {
	e := newEnv(t)
	var clock atomic.Int64
	clock.Store(time.Now().UnixNano())
	s := openJournalStore(t, e, JournalLimits{RetainBytes: 1000}, 0, &clock)
	defer s.Close()
	for i := 0; i < 6; i++ {
		if err := appendJournal(s, contract.EventCoverageChanged, 100); err != nil {
			t.Fatal(err)
		}
	}
	maintain(t, s, 2, 2)
	if err := s.View(func(tx *Tx) error { return tx.ValidateJournalAccounting() }); err != nil {
		t.Fatalf("partial accounting: %v", err)
	}
	maintain(t, s, 6, 2)
	if err := s.View(func(tx *Tx) error { return tx.ValidateJournalAccounting() }); err != nil {
		t.Fatal(err)
	}
	if err := s.Update(func(tx *Tx) error { return tx.journalByteDelta(1) }); err != nil {
		t.Fatal(err)
	}
	if err := s.View(func(tx *Tx) error { return tx.ValidateJournalAccounting() }); err == nil {
		t.Fatal("corrupt journal byte count accepted")
	}
}

func TestJournalPressureMakesRoomBelowTheSoftHorizon(t *testing.T) {
	e := newEnv(t)
	var clock atomic.Int64
	clock.Store(time.Now().UnixNano())
	s := openJournalStore(t, e, JournalLimits{RetainBytes: 3500, HardCapBytes: 4096}, 0, &clock)
	defer s.Close()
	maintain(t, s, 3, 16)
	if err := appendJournal(s, contract.EventObservationRecorded, 2700); err != nil {
		t.Fatal(err)
	}
	// This fits by itself, but not beside the retained event. The existing
	// bytes are below the soft target, so plain soft-horizon pruning stalls.
	if err := appendJournal(s, contract.EventObservationRecorded, 1200); !retryableJournalError(err) {
		t.Fatalf("expected capacity refusal: %v", err)
	}
	js, _ := s.JournalState()
	if js.ValueBytes >= 3500 || !js.RecentAdmissionRefusal || js.RefusedEventBytes == 0 {
		t.Fatalf("missing pressure below soft horizon: %+v", js)
	}
	maintain(t, s, 3, 16)
	js, _ = s.JournalState()
	if js.Floor != 0 {
		t.Fatal("pressure crossed the protected checkpoint")
	}
	if err := s.Update(func(tx *Tx) error { head, _ := tx.Head(); return tx.SetCheckpoint("detector", head) }); err != nil {
		t.Fatal(err)
	}
	maintain(t, s, 3, 16)
	if err := appendJournal(s, contract.EventObservationRecorded, 1200); err != nil {
		t.Fatalf("recovery stalled below soft horizon: %v", err)
	}
	clock.Add(int64(time.Minute))
	js, _ = s.JournalState()
	if js.RecentAdmissionRefusal {
		t.Fatal("process-local refusal diagnostic never cooled down")
	}
}

func TestJournalPressureAtExactBudgetReleasesSomeHistory(t *testing.T) {
	e := newEnv(t)
	var clock atomic.Int64
	clock.Store(time.Now().UnixNano())
	s := openJournalStore(t, e, JournalLimits{RetainBytes: 4096, HardCapBytes: 4096}, 0, &clock)
	defer s.Close()
	maintain(t, s, 3, 16)
	if err := appendJournal(s, contract.EventObservationRecorded, 400); err != nil {
		t.Fatal(err)
	}
	first := int(journalBytes(t, s))
	second := 3584 - first - (first - 400)
	if err := appendJournal(s, contract.EventObservationRecorded, second); err != nil {
		t.Fatal(err)
	}
	if journalBytes(t, s) != 3584 {
		t.Fatal("fixture does not fill the exact producer budget")
	}
	if err := s.Update(func(tx *Tx) error { return tx.checkJournalAdmission(0) }); !retryableJournalError(err) {
		t.Fatalf("preflight should refuse at budget: %v", err)
	}
	head := s.JournalHead()
	if err := s.Update(func(tx *Tx) error { return tx.SetCheckpoint("detector", head) }); err != nil {
		t.Fatal(err)
	}
	maintain(t, s, 3, 16)
	if journalBytes(t, s) >= 3584 {
		t.Fatal("zero-size preflight pressure never freed any room")
	}
}
