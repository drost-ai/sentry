package store

import (
	"github.com/drost-ai/sentry/internal/contract"
	"os"
	"os/exec"
	"reflect"
	"testing"
)

func boundedSettlement(through uint64, incarnation string, absent ...contract.AbsentInterval) contract.ProducerSettlement {
	r := settlement(through, contract.BoundedSettlementKey(through), incarnation, absent...)
	r.Format = contract.FormatProducerSettlementV2
	return r
}

func TestBoundedSettlementRetainsOnlyLatestReceipt(t *testing.T) {
	e := newEnv(t)
	s := e.open(t, nil)
	defer func() { s.Close() }()
	if _, err := s.RegisterEpoch(binding, replayEpoch); err != nil {
		t.Fatal(err)
	}
	var first, last contract.SettlementReceipt
	for n := uint64(1); n <= 32; n++ {
		r, err := s.Settle(binding, boundedSettlement(n, s.Incarnation(), absentRun(n, n, contract.AbsentLost)))
		if err != nil {
			t.Fatal(err)
		}
		if n == 1 {
			first = r
		}
		last = r
	}
	if err := s.View(func(tx *Tx) error {
		return tx.ForEach(bucketSettlementKeys, "", "", func(_ string, _ []byte) error { t.Error("v2 added permanent key history"); return nil })
	}); err != nil {
		t.Fatal(err)
	}
	req := boundedSettlement(32, s.Incarnation(), absentRun(32, 32, contract.AbsentLost))
	s.Close()
	s = e.open(t, nil)
	again, err := s.Settle(binding, req)
	want := last
	want.Duplicate = true
	if err != nil || !reflect.DeepEqual(again, want) {
		t.Fatalf("exact restart retry: %+v %v", again, err)
	}
	changed := req
	changed.Absent = []contract.AbsentInterval{absentRun(32, 32, contract.AbsentRejected)}
	if _, err := s.Settle(binding, changed); apiCode(err) != "idempotency_conflict" {
		t.Fatalf("latest key rebound: %v", err)
	}
	if got, err := s.Settle(binding, boundedSettlement(1, s.Incarnation(), absentRun(1, 1, contract.AbsentLost))); apiCode(err) != "conflict/settlement_receipt_unavailable" || got.Format != "" {
		t.Fatalf("fabricated retired receipt (%+v): %+v %v", first, got, err)
	}
	bad := boundedSettlement(33, s.Incarnation(), absentRun(33, 33, contract.AbsentLost))
	bad.IdempotencyKey = contract.BoundedSettlementKey(1)
	if _, err := s.Settle(binding, bad); apiCode(err) != "invalid_request" {
		t.Fatalf("noncanonical key accepted: %v", err)
	}
	if _, err := s.CommitRecord(binding, makeRecord(replayEpoch, 1, "/late", nil, nil, nil), project); apiCode(err) != "replay_below_floor" {
		t.Fatalf("closed history reopened: %v", err)
	}
}

func TestBoundedAndLegacySettlementNamespacesAndRestore(t *testing.T) {
	e := newEnv(t)
	s := e.open(t, nil)
	defer s.Close()
	s.RegisterEpoch(binding, replayEpoch)
	// The same spelling in v1 and v2 has explicitly separate meaning.
	legacy := settlement(1, contract.BoundedSettlementKey(2), s.Incarnation(), absentRun(1, 1, contract.AbsentLost))
	old, err := s.Settle(binding, legacy)
	if err != nil {
		t.Fatal(err)
	}
	bounded := boundedSettlement(2, s.Incarnation(), absentRun(2, 2, contract.AbsentLost))
	second, err := s.Settle(binding, bounded)
	if err != nil {
		t.Fatal(err)
	}
	got, err := s.Settle(binding, legacy)
	old.Duplicate = true
	if err != nil || !reflect.DeepEqual(got, old) {
		t.Fatalf("legacy retry changed: %+v %v", got, err)
	}
	got, err = s.Settle(binding, bounded)
	second.Duplicate = true
	if err != nil || !reflect.DeepEqual(got, second) {
		t.Fatalf("bounded retry changed: %+v %v", got, err)
	}
	if _, err := s.Settle(binding, settlement(3, "legacy-advance", s.Incarnation(), absentRun(3, 3, contract.AbsentLost))); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Settle(binding, bounded); apiCode(err) != "conflict/settlement_receipt_unavailable" {
		t.Fatalf("retired bounded key: %v", err)
	}
	if err := s.Update(func(tx *Tx) error {
		_, err := tx.BeginRestoreGeneration(RestorePoint{RestoreID: "rs_boundedrestore"})
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Settle(binding, bounded); apiCode(err) != "conflict/stale_incarnation" {
		t.Fatalf("stale history accepted: %v", err)
	}
	if _, err := s.Settle(binding, boundedSettlement(4, s.Incarnation(), absentRun(4, 4, contract.AbsentLost))); err != nil {
		t.Fatal(err)
	}
	// A foreign source cannot use an owner's registered epoch.
	foreign := binding
	foreign.Producer = "other-producer"
	if _, err := s.Settle(foreign, boundedSettlement(5, s.Incarnation(), absentRun(5, 5, contract.AbsentLost))); apiCode(err) != "conflict/epoch_unregistered" {
		t.Fatalf("foreign producer: %v", err)
	}
}

func TestBoundedSettlementStillVerifiesEverySequence(t *testing.T) {
	e := newEnv(t)
	s := e.open(t, nil)
	defer s.Close()
	s.RegisterEpoch(binding, replayEpoch)
	if _, err := s.CommitRecord(binding, makeRecord(replayEpoch, 1, "/bounded", nil, nil, nil), project); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Settle(binding, boundedSettlement(2, s.Incarnation())); apiCode(err) != "conflict/settlement_incomplete" {
		t.Fatalf("pending gap closed: %v", err)
	}
	if _, err := s.Settle(binding, boundedSettlement(2, s.Incarnation(), absentRun(1, 2, contract.AbsentLost))); apiCode(err) != "conflict/settlement_contradicts_commit" {
		t.Fatalf("commit contradicted: %v", err)
	}
	req := boundedSettlement(2, s.Incarnation(), absentRun(2, 2, contract.AbsentLost))
	if got, err := s.Settle(binding, req); err != nil || got.Committed != 1 || got.Absent != 1 {
		t.Fatalf("valid reconciliation %+v %v", got, err)
	}
}

func TestBoundedSettlementCannotBypassIncompleteLegacyHistory(t *testing.T) {
	e := newEnv(t)
	s := e.open(t, nil)
	defer s.Close()
	s.RegisterEpoch(binding, replayEpoch)
	if _, err := s.Settle(binding, settlement(1, "experimental-key", s.Incarnation(), absentRun(1, 1, contract.AbsentLost))); err != nil {
		t.Fatal(err)
	}
	if err := s.Update(func(tx *Tx) error {
		var ep epochEntry
		if _, err := tx.Get(bucketEpochs, epochKey(binding, replayEpoch), &ep); err != nil {
			return err
		}
		ep.Replay.KeyHistoryComplete = false
		ep.Replay.LastFormat = ""
		return tx.Put(bucketEpochs, epochKey(binding, replayEpoch), ep)
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Settle(binding, boundedSettlement(2, s.Incarnation(), absentRun(2, 2, contract.AbsentLost))); apiCode(err) != "conflict/settlement_history_unavailable" {
		t.Fatalf("v2 bypassed experimental history fence: %v", err)
	}
}

func TestBoundedSettlementOldBinaryRefusesFormat(t *testing.T) {
	bin := os.Getenv("SENTRY_LEAD_OLD_TEST_BINARY")
	if bin == "" {
		t.Skip("requires isolated schema7 predecessor")
	}
	e := newEnv(t)
	s := e.open(t, nil)
	s.RegisterEpoch(binding, replayEpoch)
	if _, err := s.Settle(binding, boundedSettlement(1, s.Incarnation(), absentRun(1, 1, contract.AbsentLost))); err != nil {
		s.Close()
		t.Fatal(err)
	}
	s.Close()
	cmd := exec.Command(bin, "-test.run=^TestLeadOldWriterRejectsNewReplayState$", "-test.count=1", "-test.timeout=30s")
	cmd.Env = append(os.Environ(), "SENTRY_LEAD_STATE_DIR="+e.dir, "SENTRY_LEAD_KEY_FILE="+e.keyFile, "SENTRY_LEAD_RUNTIME_DSN="+e.runtimeDSN)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("schema7 writer failed refusal: %v\n%s", err, out)
	}
}
