package store

import (
	"errors"
	"github.com/drost-ai/sentry/internal/contract"
	"os"
	"os/exec"
	"testing"
)

func TestLeadSettlementRetrySurvivesLaterSettlement(t *testing.T) {
	e := newEnv(t)
	s := e.open(t, nil)
	defer s.Close()
	if _, err := s.RegisterEpoch(binding, replayEpoch); err != nil {
		t.Fatal(err)
	}
	for _, seq := range []uint64{1, 2, 3} {
		if _, err := s.CommitRecord(binding, makeRecord(replayEpoch, seq, "/settlement-retry", nil, nil, nil), project); err != nil {
			t.Fatal(err)
		}
	}
	first := settlement(1, "lead-key-0001", s.Incarnation())
	a, err := s.Settle(binding, first)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = s.Settle(binding, settlement(2, "lead-key-0002", s.Incarnation())); err != nil {
		t.Fatal(err)
	}
	again, err := s.Settle(binding, first)
	if err != nil || !again.Duplicate || again.Revision != a.Revision || again.ReplayFloor != a.ReplayFloor || !again.SettledAt.Equal(a.SettledAt) {
		t.Fatalf("retry of first committed settlement after another must return its receipt: first=%+v got=%+v err=%v", a, again, err)
	}
}

func TestLeadSettlementOldKeyCannotAuthorizeNewBody(t *testing.T) {
	e := newEnv(t)
	s := e.open(t, nil)
	defer s.Close()
	if _, err := s.RegisterEpoch(binding, replayEpoch); err != nil {
		t.Fatal(err)
	}
	for _, seq := range []uint64{1, 2, 3} {
		if _, err := s.CommitRecord(binding, makeRecord(replayEpoch, seq, "/key-binding", nil, nil, nil), project); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := s.Settle(binding, settlement(1, "lead-key-0001", s.Incarnation())); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Settle(binding, settlement(2, "lead-key-0002", s.Incarnation())); err != nil {
		t.Fatal(err)
	}
	got, err := s.Settle(binding, settlement(3, "lead-key-0001", s.Incarnation()))
	var ae *contract.APIError
	if !errors.As(err, &ae) || ae.Code != contract.ErrIdempotencyConflict {
		t.Fatalf("an older used key was rebound to a different settlement: receipt=%+v err=%v", got, err)
	}
}

func TestLeadOldBinaryRefusesSettledCatalog(t *testing.T) {
	bin := os.Getenv("SENTRY_LEAD_OLD_TEST_BINARY")
	if bin == "" {
		t.Skip("requires the isolated old-writer test binary")
	}
	e := newEnv(t)
	s := e.open(t, nil)
	if _, err := s.RegisterEpoch(binding, replayEpoch); err != nil {
		t.Fatal(err)
	}
	if _, err := s.CommitRecord(binding, makeRecord(replayEpoch, 1, "/before-floor", nil, nil, nil), project); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Settle(binding, settlement(2, "lead-downgrade-1", s.Incarnation(), absentRun(2, 2, contract.AbsentLost))); err != nil {
		t.Fatal(err)
	}
	if _, err := s.CommitRecord(binding, makeRecord(replayEpoch, 2, "/late", nil, nil, nil), project); apiCode(err) != "replay_below_floor" {
		t.Fatalf("new writer failed fixture fence: %v", err)
	}
	s.Close()
	cmd := exec.Command(bin, "-test.run=^TestLeadOldWriterRejectsNewReplayState$", "-test.count=1", "-test.timeout=30s")
	cmd.Env = append(os.Environ(), "SENTRY_LEAD_STATE_DIR="+e.dir, "SENTRY_LEAD_KEY_FILE="+e.keyFile, "SENTRY_LEAD_RUNTIME_DSN="+e.runtimeDSN)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("old binary must refuse state with an active replay fence:\n%s", out)
	}
}
