package store

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/drost-ai/sentry/internal/contract"
)

// E03 #1257 step 2 (docs/metadata-lifecycle.md sections 2.4, 2.5 and 4.2):
// the replay fence and producer settlement. These run on the configured
// catalog (SENTRY_TEST_CATALOG=postgresql for PostgreSQL).

const replayEpoch = "replayepoch0000aaaa1"

func apiCode(err error) string {
	var ae *contract.APIError
	if !errors.As(err, &ae) {
		return "not an API error: " + errOrNil(err)
	}
	if r := ae.Details["reason"]; r != "" {
		return string(ae.Code) + "/" + r
	}
	return string(ae.Code)
}

func errOrNil(err error) string {
	if err == nil {
		return "<nil>"
	}
	return err.Error()
}

func settlement(through uint64, key, incarnation string, absent ...contract.AbsentInterval) contract.ProducerSettlement {
	return contract.ProducerSettlement{Format: contract.FormatProducerSettlement, Epoch: replayEpoch, SettledThrough: through,
		IdempotencyKey: key, RestoreIncarnation: incarnation, Absent: absent}
}

func absentRun(from, to uint64, reason string) contract.AbsentInterval {
	return contract.AbsentInterval{From: from, To: to, Reason: reason}
}

// TestSettlementFencesOnlyItsVerifiedPrefix: a settlement closes only a
// prefix whose every sequence is committed or declared absent; after it,
// a declared-absent sequence is never committed (replay_below_floor, the
// versioned terminal-history answer), while a committed one keeps exact
// digest replay; sequences above the floor, out of order included, commit
// as before.
func TestSettlementFencesOnlyItsVerifiedPrefix(t *testing.T) {
	e := newEnv(t)
	s := e.open(t, nil)
	defer s.Close()
	if _, err := s.RegisterEpoch(binding, replayEpoch); err != nil {
		t.Fatal(err)
	}
	commit := func(seq uint64, uri string) (contract.RecordReceipt, error) {
		return s.CommitRecord(binding, makeRecord(replayEpoch, seq, uri, nil, nil, nil), project)
	}
	for _, seq := range []uint64{1, 2, 4} {
		if _, err := commit(seq, "/r"); err != nil {
			t.Fatal(err)
		}
	}
	inc := s.Incarnation()
	settle := func(p contract.ProducerSettlement) (contract.SettlementReceipt, error) { return s.Settle(binding, p) }

	// A hole the producer did not declare: perhaps still pending.
	if _, err := settle(settlement(4, "settle-0001", inc)); apiCode(err) != "conflict/settlement_incomplete" {
		t.Fatalf("an undeclared hole: %v", err)
	}
	// A committed sequence declared absent: the platform's commits win.
	if _, err := settle(settlement(4, "settle-0002", inc, absentRun(2, 3, contract.AbsentRejected))); apiCode(err) != "conflict/settlement_contradicts_commit" {
		t.Fatalf("a committed sequence declared absent: %v", err)
	}
	r, err := settle(settlement(4, "settle-0003", inc, absentRun(3, 3, contract.AbsentRejected)))
	if err != nil || r.ReplayFloor != 4 || r.Committed != 3 || r.Absent != 1 || r.Revision != 1 || r.Duplicate {
		t.Fatalf("settlement through 4: %+v %v", r, err)
	}

	// The declared-absent sequence never commits; the answer is terminal
	// history, not a receipt.
	_, err = commit(3, "/late")
	var ae *contract.APIError
	if !errors.As(err, &ae) || ae.Code != contract.ErrReplayBelowFloor || ae.Details["history_format"] != contract.FormatTerminalHistory || ae.Details["replay_floor"] != "4" {
		t.Fatalf("a resend of a declared-absent sequence: %v", err)
	}
	if code := contract.StatusFor(contract.ErrReplayBelowFloor); code != 409 {
		t.Fatalf("replay_below_floor status %d", code)
	}
	// A committed sequence below the floor keeps exact digest replay.
	if dup, err := commit(2, "/r"); err != nil || !dup.Duplicate || dup.JournalSeq == 0 {
		t.Fatalf("an exact resend below the floor: %+v %v", dup, err)
	}
	if _, err := commit(2, "/changed"); apiCode(err) != "identity_conflict" {
		t.Fatalf("a changed resend below the floor: %v", err)
	}

	// Above the floor nothing changed: out of order commits as before.
	for _, seq := range []uint64{7, 5} {
		if _, err := commit(seq, "/r"); err != nil {
			t.Fatalf("sequence %d above the floor: %v", seq, err)
		}
	}
	if _, err := settle(settlement(7, "settle-0004", inc)); apiCode(err) != "conflict/settlement_incomplete" {
		t.Fatalf("hole at 6: %v", err)
	}
	r, err = settle(settlement(7, "settle-0005", inc, absentRun(6, 6, contract.AbsentLost)))
	if err != nil || r.ReplayFloor != 7 || r.Committed != 2 || r.Absent != 1 || r.Revision != 2 {
		t.Fatalf("settlement through 7: %+v %v", r, err)
	}

	// A lost acknowledgement: the same request again gets the same receipt;
	// the same key with another body is refused.
	again, err := settle(settlement(7, "settle-0005", inc, absentRun(6, 6, contract.AbsentLost)))
	if err != nil || !again.Duplicate || again.Revision != 2 || again.ReplayFloor != 7 || again.Absent != 1 {
		t.Fatalf("a retried settlement: %+v %v", again, err)
	}
	if _, err := settle(settlement(7, "settle-0005", inc, absentRun(6, 6, contract.AbsentRejected))); apiCode(err) != "idempotency_conflict" {
		t.Fatalf("a reused key: %v", err)
	}
	// Never backwards.
	if _, err := settle(settlement(5, "settle-0006", inc)); apiCode(err) != "conflict/settlement_regression" {
		t.Fatalf("a regression: %v", err)
	}
	// A span beyond one request's bound.
	if _, err := settle(settlement(7+contract.MaxSettlementSpan+1, "settle-0007", inc, absentRun(8, 7+contract.MaxSettlementSpan+1, contract.AbsentLost))); apiCode(err) != "invalid_request" {
		t.Fatalf("an unbounded span: %v", err)
	}

	// The absent intervals are kept as source-asserted loss, and audited.
	got, err := s.SettledAbsent(binding, replayEpoch)
	if err != nil || len(got) != 2 || got[0] != absentRun(3, 3, contract.AbsentRejected) || got[1] != absentRun(6, 6, contract.AbsentLost) {
		t.Fatalf("absent intervals %+v %v", got, err)
	}
	audits := 0
	s.View(func(tx *Tx) error {
		return tx.ForEach(bucketAudit, "", "", func(_ string, raw []byte) error {
			var a contract.AuditEntry
			json.Unmarshal(raw, &a)
			if a.Operation == "producer.settlement" && a.Subject == replayEpoch {
				audits++
			}
			return nil
		})
	})
	if audits != 2 {
		t.Fatalf("settlement audits %d, want 2", audits)
	}
	// The producer reconciles from its state: the floor and the
	// incarnation.
	st, err := s.ProducerState(binding)
	if err != nil || len(st.Epochs) != 1 || st.Epochs[0].ReplayFloor != 7 || st.RestoreIncarnation != inc {
		t.Fatalf("producer state %+v %v", st, err)
	}
}

// TestSettlementScopeIncarnationAndHistory: a settlement is bound to its
// producer's own epoch and to the platform's restore incarnation; the
// floor survives a reopen and a later epoch's registration; a completed
// tombstone counts as committed; an epoch never settled keeps the
// original semantics.
func TestSettlementScopeIncarnationAndHistory(t *testing.T) {
	e := newEnv(t)
	s := e.open(t, nil)
	if _, err := s.RegisterEpoch(binding, replayEpoch); err != nil {
		t.Fatal(err)
	}
	commit := func(seq uint64) error {
		_, err := s.CommitRecord(binding, makeRecord(replayEpoch, seq, "/r", nil, nil, nil), project)
		return err
	}
	for seq := uint64(1); seq <= 3; seq++ {
		if err := commit(seq); err != nil {
			t.Fatal(err)
		}
	}
	// Sequence 2 expires completely: its tombstone keeps no identity or
	// digest, but its key is the ID its identity derives, so it is
	// committed history.
	id2 := contract.EvidenceIdentity{Installation: testInstallation, Target: binding.Target, Producer: binding.Producer, Epoch: replayEpoch, Sequence: 2}.EvidenceID()
	if err := s.Update(func(tx *Tx) error {
		if _, err := tx.ExpireRaw(id2, "retention_policy"); err != nil {
			return err
		}
		return tx.ExpireDerived(id2, "retention_policy")
	}); err != nil {
		t.Fatal(err)
	}

	// Another producer cannot settle this epoch.
	other := ProducerBinding{Principal: "pr_cccccccccccccccccccccccccc", Target: binding.Target, Producer: "gw-2"}
	if _, err := s.Settle(other, settlement(3, "settle-x001", s.Incarnation())); apiCode(err) != "conflict/epoch_unregistered" {
		t.Fatalf("a settlement from another source: %v", err)
	}
	r, err := s.Settle(binding, settlement(3, "settle-0001", s.Incarnation()))
	if err != nil || r.ReplayFloor != 3 || r.Committed != 3 {
		t.Fatalf("settlement through 3 over a tombstone: %+v %v", r, err)
	}
	// A restore begins a new incarnation: a settlement issued before it
	// is refused, naming the current one.
	pre := s.Incarnation()
	if err := s.Update(func(tx *Tx) error {
		_, err := tx.BeginRestoreGeneration(RestorePoint{RestoreID: "rs_replaytest"})
		return err
	}); err != nil {
		t.Fatal(err)
	}
	_, err = s.Settle(binding, settlement(4, "settle-0002", pre, absentRun(4, 4, contract.AbsentAbandoned)))
	var ae *contract.APIError
	if apiCode(err) != "conflict/stale_incarnation" || !errors.As(err, &ae) || ae.Details["restore_incarnation"] != "rs_replaytest" {
		t.Fatalf("a pre-restore settlement: %v", err)
	}
	if r, err := s.Settle(binding, settlement(4, "settle-0003", "rs_replaytest", absentRun(4, 4, contract.AbsentAbandoned))); err != nil || r.ReplayFloor != 4 || r.RestoreIncarnation != "rs_replaytest" {
		t.Fatalf("a settlement naming the restore: %+v %v", r, err)
	}

	// The floor persists, and registering a newer epoch (which demotes
	// this one) or this one again keeps it.
	s.Close()
	s = e.open(t, nil)
	defer s.Close()
	for _, ep := range []string{"replayepoch0000bbbb2", replayEpoch} {
		if _, err := s.RegisterEpoch(binding, ep); err != nil {
			t.Fatal(err)
		}
	}
	if err := commit(4); apiCode(err) != "replay_below_floor" {
		t.Fatalf("an abandoned sequence after a reopen and new epochs: %v", err)
	}
	st, err := s.ProducerState(binding)
	if err != nil || len(st.Epochs) != 2 {
		t.Fatalf("producer state %+v %v", st, err)
	}
	for _, ep := range st.Epochs {
		if ep.Epoch == replayEpoch && (ep.ReplayFloor != 4 || ep.Current) {
			t.Fatalf("the settled epoch after a newer one: %+v", ep)
		}
		if ep.Epoch != replayEpoch && (ep.ReplayFloor != 0 || !ep.Current) {
			t.Fatalf("the new epoch: %+v", ep)
		}
	}
	// The new epoch was never settled: holes and late arrivals behave as
	// they always did.
	newEp := "replayepoch0000bbbb2"
	for _, seq := range []uint64{9, 1} {
		if _, err := s.CommitRecord(binding, makeRecord(newEp, seq, "/r", nil, nil, nil), project); err != nil {
			t.Fatalf("an unsettled epoch's sequence %d: %v", seq, err)
		}
	}
	noProblems(t, s)
}

// TestSensorSettlementFences: the sensor producer path has the same fence.
func TestSensorSettlementFences(t *testing.T) {
	e := newEnv(t)
	s := e.open(t, nil)
	defer s.Close()
	commitSensor(t, s, 1)
	commitSensor(t, s, 3)
	p := settlement(3, "settle-s001", s.Incarnation(), absentRun(2, 2, contract.AbsentRejected))
	p.Epoch = layoutEpoch
	if r, err := s.Settle(layoutSensor, p); err != nil || r.ReplayFloor != 3 || r.Absent != 1 {
		t.Fatalf("sensor settlement: %+v %v", r, err)
	}
	res, err := s.CommitSensorRecords(layoutSensor, []*contract.SensorRecord{layoutSensorRecord(2)}, nil)
	if err != nil || len(res) != 1 || apiCode(res[0].Err) != "replay_below_floor" {
		t.Fatalf("a resend of a declared-absent sensor sequence: %v %+v", err, res)
	}
	res, err = s.CommitSensorRecords(layoutSensor, []*contract.SensorRecord{layoutSensorRecord(1)}, nil)
	if err != nil || res[0].Err != nil || !res[0].Receipt.Duplicate {
		t.Fatalf("an exact sensor resend below the floor: %v %+v", err, res)
	}
}

// TestSettlementRequestsAreValidated: malformed declarations never reach
// the catalog.
func TestSettlementRequestsAreValidated(t *testing.T) {
	for name, p := range map[string]contract.ProducerSettlement{
		"wrong format":      {Format: "x", Epoch: replayEpoch, SettledThrough: 3, IdempotencyKey: "settle-v001"},
		"zero prefix":       settlement(0, "settle-v002", ""),
		"reversed interval": settlement(5, "settle-v003", "", absentRun(3, 2, contract.AbsentLost)),
		"overlapping":       settlement(9, "settle-v004", "", absentRun(2, 4, contract.AbsentLost), absentRun(4, 6, contract.AbsentLost)),
		"unordered":         settlement(9, "settle-v005", "", absentRun(5, 6, contract.AbsentLost), absentRun(2, 3, contract.AbsentLost)),
		"beyond the prefix": settlement(5, "settle-v006", "", absentRun(4, 6, contract.AbsentLost)),
		"an unknown reason": settlement(5, "settle-v007", "", absentRun(4, 4, "forgot")),
		"a malformed epoch": {Format: contract.FormatProducerSettlement, Epoch: "Bad", SettledThrough: 3, IdempotencyKey: "settle-v008"},
		"too many intervals": func() contract.ProducerSettlement {
			p := settlement(1000, "settle-v009", "")
			for i := uint64(0); i <= contract.MaxAbsentIntervals; i++ {
				p.Absent = append(p.Absent, absentRun(2*i+1, 2*i+1, contract.AbsentLost))
			}
			return p
		}(),
	} {
		if err := p.Validate(); err == nil || !strings.HasPrefix(apiCode(err), "invalid_request") {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestSettlementReturnsBoundedMissingMembershipWithoutAdvancing(t *testing.T) {
	e := newEnv(t)
	s := e.open(t, nil)
	defer s.Close()
	if _, err := s.RegisterEpoch(binding, replayEpoch); err != nil {
		t.Fatal(err)
	}
	for _, seq := range []uint64{1, 4, 7} {
		if _, err := s.CommitRecord(binding, makeRecord(replayEpoch, seq, "/r", nil, nil, nil), project); err != nil {
			t.Fatal(err)
		}
	}
	_, err := s.Settle(binding, settlement(8, "missing-ranges", s.Incarnation()))
	var ae *contract.APIError
	if !errors.As(err, &ae) || ae.Details["sequence"] != "2" || ae.Details["missing_intervals"] != `[{"from_sequence":2,"to_sequence":3},{"from_sequence":5,"to_sequence":6},{"from_sequence":8,"to_sequence":8}]` {
		t.Fatalf("membership details: %v", err)
	}
	state, err := s.ProducerState(binding)
	if err != nil || state.Epochs[0].ReplayFloor != 0 {
		t.Fatalf("failed settlement advanced: %+v %v", state, err)
	}
}
