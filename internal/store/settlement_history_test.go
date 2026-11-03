package store

import (
	"testing"
)

func TestSettlementNoopKeysSurviveReopenAndRestore(t *testing.T) {
	e := newEnv(t)
	s := e.open(t, nil)
	defer func() { s.Close() }()
	s.RegisterEpoch(binding, replayEpoch)
	for _, seq := range []uint64{1, 2, 3} {
		if _, err := s.CommitRecord(binding, makeRecord(replayEpoch, seq, "/history", nil, nil, nil), project); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := s.Settle(binding, settlement(1, "history-key-1", s.Incarnation())); err != nil {
		t.Fatal(err)
	}
	noop := settlement(1, "history-noop", s.Incarnation())
	first, err := s.Settle(binding, noop)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.Settle(binding, settlement(2, "history-key-2", s.Incarnation())); err != nil {
		t.Fatal(err)
	}
	s.Close()
	s = e.open(t, nil)
	got, err := s.Settle(binding, noop)
	if err != nil || got.ReplayFloor != first.ReplayFloor || got.Revision != first.Revision || !got.Duplicate {
		t.Fatalf("no-op replay: %+v %v", got, err)
	}
	if _, err := s.Settle(binding, settlement(3, "history-noop", s.Incarnation())); apiCode(err) != "idempotency_conflict" {
		t.Fatalf("no-op key rebound: %v", err)
	}
	if err := s.Update(func(tx *Tx) error {
		_, err := tx.BeginRestoreGeneration(RestorePoint{RestoreID: "rs_keyhistory"})
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Settle(binding, noop); apiCode(err) != "conflict/stale_incarnation" {
		t.Fatalf("old history: %v", err)
	}
	fresh := settlement(2, "history-noop", s.Incarnation())
	if got, err := s.Settle(binding, fresh); err != nil || got.RestoreIncarnation != "rs_keyhistory" {
		t.Fatalf("fresh history namespace: %+v %v", got, err)
	}
}

func TestExperimentalSettlementHistoryDoesNotInventOldKeys(t *testing.T) {
	e := newEnv(t)
	s := e.open(t, nil)
	defer func() { s.Close() }()
	s.RegisterEpoch(binding, replayEpoch)
	for _, seq := range []uint64{1, 2} {
		if _, err := s.CommitRecord(binding, makeRecord(replayEpoch, seq, "/legacy-history", nil, nil, nil), project); err != nil {
			t.Fatal(err)
		}
	}
	req := settlement(1, "legacy-last-key", s.Incarnation())
	if _, err := s.Settle(binding, req); err != nil {
		t.Fatal(err)
	}
	if err := s.Update(func(tx *Tx) error {
		var ep epochEntry
		if _, err := tx.Get(bucketEpochs, epochKey(binding, replayEpoch), &ep); err != nil {
			return err
		}
		ep.Replay.KeyHistoryComplete = false
		if err := tx.Put(bucketEpochs, epochKey(binding, replayEpoch), ep); err != nil {
			return err
		}
		var keys []string
		if err := tx.ForEach(bucketSettlementKeys, "", "", func(k string, _ []byte) error { keys = append(keys, k); return nil }); err != nil {
			return err
		}
		for _, k := range keys {
			if err := tx.Delete(bucketSettlementKeys, k); err != nil {
				return err
			}
		}
		return tx.PutRaw(bucketMeta, "schema_version", []byte("3"))
	}); err != nil {
		t.Fatal(err)
	}
	s.Close()
	s = e.open(t, nil)
	if s.Recovery().UpgradedFrom != 3 {
		t.Fatalf("upgrade %+v", s.Recovery())
	}
	if got, err := s.Settle(binding, req); err != nil || !got.Duplicate || got.ReplayFloor != 1 {
		t.Fatalf("recoverable last result: %+v %v", got, err)
	}
	if _, err := s.Settle(binding, settlement(2, "legacy-unknown-key", s.Incarnation())); apiCode(err) != "conflict/settlement_history_unavailable" {
		t.Fatalf("invented legacy key history: %v", err)
	}
	state, err := s.ProducerState(binding)
	if err != nil || state.Epochs[0].ReplayFloor != 1 {
		t.Fatalf("legacy fence changed: %+v %v", state, err)
	}
	// New history is explicit; it can reconcile using its own key namespace.
	if err := s.Update(func(tx *Tx) error {
		_, err := tx.BeginRestoreGeneration(RestorePoint{RestoreID: "rs_legacyhistory"})
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Settle(binding, settlement(2, "legacy-unknown-key", s.Incarnation())); err != nil {
		t.Fatal(err)
	}
}
