package action_test

import (
	"errors"
	"testing"
	"time"

	"github.com/drost-ai/sentry/internal/contract"
)

// receiptWorld authorizes one enforce deny with the gateway stopped, so the
// test drives every executor receipt itself.
type receiptWorld struct {
	*world
	exec contract.Principal
	act  contract.Action
}

func newReceiptWorld(t *testing.T) *receiptWorld {
	w := newWorld(t, nil, nil)
	w.env.StopGateway()
	r, act := w.attempt(t, attempt{token: w.tok("defender"), grant: w.g1, deny: denyPredicate()})
	if r.status != 201 {
		t.Fatalf("action: %d %s", r.status, r.body)
	}
	return &receiptWorld{world: w, exec: w.env.Principals["gw-1-executor"], act: act}
}

func (w *receiptWorld) ack(t *testing.T, rev uint64, results ...contract.PolicyApplyResult) error {
	t.Helper()
	if results == nil {
		results = []contract.PolicyApplyResult{}
	}
	now := time.Now().UTC()
	_, err := w.env.Platform.Actions.Ack(w.exec, contract.ExecutorAck{Format: contract.FormatExecutorAck, Target: "demo-web", SetRevision: rev, AppliedAt: now, GatewayClock: now, Results: results})
	return err
}

func applied(a contract.Action) contract.PolicyApplyResult {
	return contract.PolicyApplyResult{PolicyID: a.PolicyID, Revision: a.PolicyRevision, ActionID: a.ActionID, Result: "applied"}
}

func (w *receiptWorld) state(t *testing.T, id string) string {
	t.Helper()
	a, err := w.env.Platform.Actions.Get(w.env.Principals["defender"], id)
	if err != nil {
		t.Fatal(err)
	}
	return a.State
}

func (w *receiptWorld) events(t *testing.T, id string) int {
	t.Helper()
	ev, err := w.env.Platform.Actions.Events(w.env.Principals["defender"], id)
	if err != nil {
		t.Fatal(err)
	}
	return len(ev)
}

func (w *receiptWorld) ackedSet() uint64 {
	for _, st := range w.env.Platform.Actions.Executors() {
		if st.Principal == w.exec.PrincipalID {
			return st.AckedSet
		}
	}
	return 0
}

func isStale(err error) bool {
	var apiErr *contract.APIError
	return errors.As(err, &apiErr) && apiErr.Code == contract.ErrStaleRevision
}

// PF-12 LEAD-02: a receipt for a set revision from before a control was
// removed cannot confirm the removal, and receipts never move backward.
func TestStaleAckCannotConfirmRevocation(t *testing.T) {
	w := newReceiptWorld(t)
	svc := w.env.Platform.Actions
	old, err := svc.Dispatch(w.exec)
	if err != nil {
		t.Fatal(err)
	}
	if err := w.ack(t, old.SetRevision, applied(w.act)); err != nil {
		t.Fatal(err)
	}
	// A second control produces a newer set, which is acknowledged.
	other := &contract.RequestPredicate{Route: &contract.RouteSelector{RouteID: "root"}, Headers: []contract.FieldCondition{{Name: "x-other", Op: "present"}}}
	r, second := w.attempt(t, attempt{token: w.tok("defender-2"), grant: w.g2, deny: other})
	if r.status != 201 {
		t.Fatalf("second action: %d %s", r.status, r.body)
	}
	current, err := svc.Dispatch(w.exec)
	if err != nil {
		t.Fatal(err)
	}
	if err := w.ack(t, current.SetRevision, applied(w.act), applied(second)); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.Revoke(w.env.Principals["defender"], w.act.ActionID, "test revoke"); err != nil {
		t.Fatal(err)
	}
	// Replaying a receipt older than the last accepted one is refused and
	// changes nothing.
	before := w.events(t, w.act.ActionID)
	if err := w.ack(t, old.SetRevision); !isStale(err) {
		t.Fatalf("stale receipt for set %d after set %d: %v", old.SetRevision, current.SetRevision, err)
	}
	if got := w.state(t, w.act.ActionID); got != contract.StateRevoking || w.events(t, w.act.ActionID) != before || w.ackedSet() != current.SetRevision {
		t.Fatalf("stale receipt changed state: %s, acked set %d", got, w.ackedSet())
	}
	// A duplicate of the last accepted receipt still predates the removal.
	if err := w.ack(t, current.SetRevision, applied(w.act), applied(second)); err != nil {
		t.Fatal(err)
	}
	if got := w.state(t, w.act.ActionID); got != contract.StateRevoking {
		t.Fatalf("receipt for set %d (which still contained the policy) confirmed removal: %s", current.SetRevision, got)
	}
	removal, err := svc.Dispatch(w.exec)
	if err != nil {
		t.Fatal(err)
	}
	if err := w.ack(t, removal.SetRevision, applied(second)); err != nil {
		t.Fatal(err)
	}
	if got := w.state(t, w.act.ActionID); got != contract.StateReverted {
		t.Fatalf("receipt for removal set %d: %s", removal.SetRevision, got)
	}
	if got := w.state(t, second.ActionID); got != contract.StateApplied {
		t.Fatalf("unrevoked control changed: %s", got)
	}
}

// A per-policy result counts only if the acknowledged revision contained
// that exact action and policy revision; duplicate receipts are idempotent.
func TestAckResultsAreBoundToTheAcknowledgedSnapshot(t *testing.T) {
	w := newReceiptWorld(t)
	svc := w.env.Platform.Actions
	set, err := svc.Dispatch(w.exec)
	if err != nil {
		t.Fatal(err)
	}
	// The last revision the gateway acknowledged before it stopped never
	// contained the action: an "applied" claim for it proves nothing.
	prior := w.ackedSet()
	if prior >= set.SetRevision {
		t.Fatalf("setup: acknowledged %d, action set %d", prior, set.SetRevision)
	}
	if err := w.ack(t, prior, applied(w.act)); err != nil {
		t.Fatal(err)
	}
	if got := w.state(t, w.act.ActionID); got != contract.StateDispatched {
		t.Fatalf("result outside the acknowledged snapshot changed state to %s", got)
	}
	wrongRev := applied(w.act)
	wrongRev.Revision++
	if err := w.ack(t, set.SetRevision, wrongRev); err != nil {
		t.Fatal(err)
	}
	if got := w.state(t, w.act.ActionID); got != contract.StateDispatched {
		t.Fatalf("result for another policy revision changed state to %s", got)
	}
	if err := w.ack(t, set.SetRevision, applied(w.act)); err != nil {
		t.Fatal(err)
	}
	n := w.events(t, w.act.ActionID)
	if got := w.state(t, w.act.ActionID); got != contract.StateApplied {
		t.Fatalf("bound result: %s", got)
	}
	for i := 0; i < 3; i++ {
		if err := w.ack(t, set.SetRevision, applied(w.act)); err != nil {
			t.Fatal(err)
		}
	}
	if w.events(t, w.act.ActionID) != n {
		t.Fatal("duplicate receipts appended ledger events")
	}
	// The prior revision is now older than the accepted receipt.
	if err := w.ack(t, prior); !isStale(err) {
		t.Fatalf("receipt moved backward: %v", err)
	}
	if w.ackedSet() != set.SetRevision {
		t.Fatalf("acknowledged revision moved to %d", w.ackedSet())
	}
}

// A gateway restarted with a pending receipt older than the last accepted
// one (its cache predates a newer acknowledged set) drops that receipt and
// resynchronizes instead of retrying it.
func TestGatewayDropsObsoleteReceiptAndResyncs(t *testing.T) {
	w := newReceiptWorld(t)
	svc := w.env.Platform.Actions
	w.env.StartGateway()
	w.env.WaitFor("control applied", 10*time.Second, func() bool {
		return w.state(t, w.act.ActionID) == contract.StateApplied || w.state(t, w.act.ActionID) == contract.StateVerified
	})
	cached := w.ackedSet()
	w.env.StopGateway()
	if _, err := svc.Revoke(w.env.Principals["defender"], w.act.ActionID, "test revoke"); err != nil {
		t.Fatal(err)
	}
	latest, err := svc.Dispatch(w.exec)
	if err != nil {
		t.Fatal(err)
	}
	// Another executor process for the same principal acknowledged the newer
	// set while this gateway was down.
	if err := w.ack(t, latest.SetRevision); err != nil {
		t.Fatal(err)
	}
	if latest.SetRevision <= cached || w.state(t, w.act.ActionID) != contract.StateReverted {
		t.Fatalf("setup: cached %d latest %d, state %s", cached, latest.SetRevision, w.state(t, w.act.ActionID))
	}
	r, next := w.attempt(t, attempt{token: w.tok("defender"), grant: w.g1, deny: denyPredicate()})
	if r.status != 201 {
		t.Fatalf("next action: %d %s", r.status, r.body)
	}
	w.env.StartGateway()
	w.env.WaitFor("next control applied", 10*time.Second, func() bool {
		s := w.state(t, next.ActionID)
		return s == contract.StateApplied || s == contract.StateVerified
	})
	if w.ackedSet() <= latest.SetRevision {
		t.Fatalf("acknowledged revision is %d after the gateway resynchronized past %d", w.ackedSet(), latest.SetRevision)
	}
}
