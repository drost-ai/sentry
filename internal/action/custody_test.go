package action_test

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/drost-ai/sentry/internal/archive"
	"github.com/drost-ai/sentry/internal/contract"
	"github.com/drost-ai/sentry/internal/platform"
	"github.com/drost-ai/sentry/internal/store"
	"github.com/drost-ai/sentry/internal/testenv"
)

func (w *world) archiveState(id string) string {
	obs, _, _ := w.env.Store().Observation(id)
	return obs.Durability.Archive
}

// reassessments returns the action.reassessment_requested events by
// action ID.
func (w *world) reassessments() map[string]contract.ReassessmentEventData {
	out := map[string]contract.ReassessmentEventData{}
	for _, ev := range w.env.Events(contract.EventReassessmentRequested) {
		var d contract.ReassessmentEventData
		json.Unmarshal(ev.Data, &d)
		out[d.ActionID] = d
	}
	return out
}

// appendCustody appends a custody revision as the reconciler does.
func (w *world) appendCustody(t *testing.T, id, state, transition string) {
	t.Helper()
	if err := w.env.Store().Update(func(tx *store.Tx) error {
		c, err := archive.GetCustody(tx, id)
		if err != nil {
			return err
		}
		return archive.AppendRevision(tx, c, state, transition, "", "test: "+transition)
	}); err != nil {
		t.Fatal(err)
	}
}

func notActive(a contract.Action) bool { return !contract.IsActiveState(a.State) }

// E03-A24 (SC-09): two standing grants over the same locally durable,
// still pending evidence lead to different outcomes without any per-action
// approval; the pending-age bound lapses into a withdrawal; commitment
// later satisfies the committed-only grant, and the withdrawn control is
// never reinstated.
func TestTwoGrantsOverTheSameLocalEvidence(t *testing.T) {
	w := newWorldWith(t, testenv.Options{Archive: "local", ArchiveTune: func(a *platform.ArchiveConfig) { a.SegmentMaxAgeSeconds = 12 }},
		func(g *contract.GrantSpec) { g.Constraints.MaxArchivePendingSeconds = 5 },
		func(g *contract.GrantSpec) { g.Constraints.MinEvidenceDurability = contract.ArchiveCommitted })
	if s := w.archiveState(w.attackID); s != contract.ArchivePending {
		t.Fatalf("attack evidence is %s", s)
	}
	r1, a1 := w.attempt(t, attempt{token: w.tok("defender"), grant: w.g1, deny: denyPredicate()})
	if r1.status != 201 || a1.State != contract.StateAuthorized {
		t.Fatalf("local_durable grant over pending evidence: %d %s", r1.status, r1.body)
	}
	r2, _ := w.attempt(t, attempt{token: w.tok("defender-2"), grant: w.g2, deny: denyPredicate()})
	if r2.status != 403 || r2.code() != contract.ErrEvidenceDurability || !strings.Contains(string(r2.body), "waits for archive commitment") {
		t.Fatalf("committed-only grant over pending evidence: %d %s", r2.status, r2.body)
	}
	// The pending bound elapses before the archive commits: the platform
	// withdraws the control and asks the agent to reassess.
	w.env.WaitFor("pending-age withdrawal", 20*time.Second, func() bool { return notActive(w.action(t, a1.ActionID)) })
	if w.archiveState(w.attackID) != contract.ArchivePending {
		t.Fatal("the archive committed before the bound; the test needs a longer segment age")
	}
	a1 = w.action(t, a1.ActionID)
	if !strings.Contains(a1.EndReason, "waited") {
		t.Fatalf("withdrawal reason %q", a1.EndReason)
	}
	re, ok := w.reassessments()[a1.ActionID]
	if !ok || re.Owner != w.env.Principals["defender"].PrincipalID || len(re.EvidenceIDs) != 1 || re.EvidenceIDs[0] != w.attackID {
		t.Fatalf("reassessment %+v", re)
	}
	// While still pending past the bound, the first grant refuses too.
	if r, _ := w.attempt(t, attempt{token: w.tok("defender"), grant: w.g1, deny: denyPredicate()}); r.status != 403 || r.code() != contract.ErrEvidenceDurability {
		t.Fatalf("over-age attempt: %d %s", r.status, r.body)
	}
	w.env.WaitFor("archive commitment", 30*time.Second, func() bool { return w.archiveState(w.attackID) == contract.ArchiveCommitted })
	r3, a3 := w.attempt(t, attempt{token: w.tok("defender-2"), grant: w.g2, deny: denyPredicate()})
	if r3.status != 201 || a3.State != contract.StateAuthorized {
		t.Fatalf("committed-only grant after commitment: %d %s", r3.status, r3.body)
	}
	if a := w.action(t, a1.ActionID); contract.IsActiveState(a.State) {
		t.Fatal("commitment reinstated a withdrawn control")
	}
	// A new request under the first grant is authorized afresh.
	if r, a := w.attempt(t, attempt{token: w.tok("defender"), grant: w.g1, deny: denyPredicate()}); r.status != 201 || a.ActionID == a1.ActionID {
		t.Fatalf("fresh request: %d %s", r.status, r.body)
	}
}

// E03-A25 (SC-09): overdue and confirmed loss withdraw the controls whose
// grants no longer accept the evidence; recovery reinstates nothing and
// leaves expiry unchanged; new action needs a new request.
func TestCustodyChangesWithdrawControlsWithoutResurrection(t *testing.T) {
	w := newWorldWith(t, testenv.Options{Archive: "local", ArchiveTune: func(a *platform.ArchiveConfig) { a.SegmentMaxAgeSeconds = 3600 }},
		func(g *contract.GrantSpec) { no := false; g.Constraints.AllowArchiveOverdue = &no },
		func(g *contract.GrantSpec) { g.Constraints.RequireCompleteCapture = true })
	strict := w.tok("defender")
	r1, a1 := w.attempt(t, attempt{token: strict, grant: w.g1, deny: denyPredicate()})
	second := &contract.RequestPredicate{Route: &contract.RouteSelector{RouteID: "search"}, Headers: []contract.FieldCondition{{Name: "x-synthetic-scanner", Op: "equals", Value: "1"}}}
	r2, a2 := w.attempt(t, attempt{token: w.tok("defender-2"), grant: w.g2, deny: second})
	if r1.status != 201 || r2.status != 201 {
		t.Fatalf("authorize: %d %s / %d %s", r1.status, r1.body, r2.status, r2.body)
	}
	expires := *a2.ExpiresAt
	// Overdue: only the grant that refuses overdue evidence withdraws.
	w.appendCustody(t, w.attackID, contract.ArchiveOverdue, contract.CustodyOverdue)
	w.env.WaitFor("overdue withdrawal", 20*time.Second, func() bool { return notActive(w.action(t, a1.ActionID)) })
	if a := w.action(t, a1.ActionID); !strings.Contains(a.EndReason, "overdue") {
		t.Fatalf("overdue withdrawal reason %q", a.EndReason)
	}
	time.Sleep(1500 * time.Millisecond)
	if a := w.action(t, a2.ActionID); !contract.IsActiveState(a.State) {
		t.Fatalf("overdue withdrew a control whose grant accepts it: %s", a.EndReason)
	}
	// Confirmed loss never qualifies.
	w.appendCustody(t, w.attackID, contract.ArchiveLost, contract.CustodyLost)
	w.env.WaitFor("loss withdrawal", 20*time.Second, func() bool { return notActive(w.action(t, a2.ActionID)) })
	if a := w.action(t, a2.ActionID); !strings.Contains(a.EndReason, "confirmed_lost") || !a.ExpiresAt.Equal(expires) {
		t.Fatalf("loss withdrawal %q, expiry %v (was %v)", a.EndReason, a.ExpiresAt, expires)
	}
	if r, _ := w.attempt(t, attempt{token: w.tok("defender-2"), grant: w.g2, deny: second}); r.code() != contract.ErrEvidenceDurability {
		t.Fatalf("citing lost evidence: %d %s", r.status, r.body)
	}
	re := w.reassessments()
	if _, ok := re[a1.ActionID]; !ok {
		t.Fatal("no reassessment for the overdue withdrawal")
	}
	if _, ok := re[a2.ActionID]; !ok {
		t.Fatal("no reassessment for the loss withdrawal")
	}
	// Recovery: nothing is reinstated and expiry is unchanged.
	w.appendCustody(t, w.attackID, contract.ArchivePending, contract.CustodyRecovered)
	time.Sleep(1500 * time.Millisecond)
	for _, id := range []string{a1.ActionID, a2.ActionID} {
		if a := w.action(t, id); contract.IsActiveState(a.State) {
			t.Fatalf("recovery reinstated %s", id)
		}
	}
	if a := w.action(t, a2.ActionID); !a.ExpiresAt.Equal(expires) {
		t.Fatal("recovery changed a withdrawn control's expiry")
	}
	// New action needs a new request under current authority.
	if r, a := w.attempt(t, attempt{token: w.tok("defender-2"), grant: w.g2, deny: second}); r.status != 201 || a.ActionID == a2.ActionID {
		t.Fatalf("fresh request after recovery: %d %s", r.status, r.body)
	}
}

// E03 SC-09: require_complete_capture refuses incomplete evidence with its
// own code; grants without the E03 fields keep their E01/E02 meaning.
func TestCompleteCaptureCondition(t *testing.T) {
	w := newWorldWith(t, testenv.Options{Archive: "none"}, nil, func(g *contract.GrantSpec) { g.Constraints.RequireCompleteCapture = true })
	// A client aborts an upload: the capture is incomplete.
	conn, err := net.Dial("tcp", w.env.GatewayAddr)
	if err != nil {
		t.Fatal(err)
	}
	fmt.Fprintf(conn, "POST /upload HTTP/1.1\r\nHost: demo-web.example\r\nContent-Length: 100000\r\n\r\n")
	conn.Write(bytes.Repeat([]byte("a"), 5000))
	time.Sleep(200 * time.Millisecond)
	conn.(*net.TCPConn).CloseWrite()
	conn.Close()
	var gap string
	for _, id := range w.env.WaitTransactions(12, 10*time.Second) {
		if obs, _, _ := w.env.Store().Observation(id); obs.Completeness.Status == contract.CompletenessIncomplete {
			gap = id
		}
	}
	if gap == "" {
		t.Fatal("the aborted upload is not an incomplete capture")
	}
	if r, _ := w.attempt(t, attempt{token: w.tok("defender-2"), grant: w.g2, deny: denyPredicate(), citations: []string{gap}}); r.code() != contract.ErrEvidenceIncomplete {
		t.Fatalf("incomplete evidence: %d %s", r.status, r.body)
	}
	if r, _ := w.attempt(t, attempt{token: w.tok("defender"), grant: w.g1, deny: denyPredicate(), citations: []string{gap}}); r.code() == contract.ErrEvidenceIncomplete {
		t.Fatal("a grant without require_complete_capture refused incomplete evidence")
	}
}

// E03-A25 (SC-09): a grant revision that adds a custody condition the
// cited evidence fails withdraws the control at once, with a
// reassessment request; grants that keep their E01/E02 fields are
// unaffected.
func TestTightenedGrantWithdrawsOnCustody(t *testing.T) {
	w := newWorldWith(t, testenv.Options{Archive: "local", ArchiveTune: func(a *platform.ArchiveConfig) { a.SegmentMaxAgeSeconds = 3600 }}, nil, nil)
	r1, a1 := w.attempt(t, attempt{token: w.tok("defender"), grant: w.g1, deny: denyPredicate()})
	second := &contract.RequestPredicate{Route: &contract.RouteSelector{RouteID: "search"}, Headers: []contract.FieldCondition{{Name: "x-synthetic-scanner", Op: "equals", Value: "1"}}}
	r2, a2 := w.attempt(t, attempt{token: w.tok("defender-2"), grant: w.g2, deny: second})
	if r1.status != 201 || r2.status != 201 {
		t.Fatalf("authorize: %d %s / %d %s", r1.status, r1.body, r2.status, r2.body)
	}
	w.revise(t, w.g1, func(s *contract.GrantSpec) { s.Constraints.MinEvidenceDurability = contract.ArchiveCommitted })
	if a := w.action(t, a1.ActionID); contract.IsActiveState(a.State) || !strings.Contains(a.EndReason, "waits for archive commitment") {
		t.Fatalf("tightened grant: %s %q", a.State, a.EndReason)
	}
	if _, ok := w.reassessments()[a1.ActionID]; !ok {
		t.Fatal("no reassessment for the tightened grant")
	}
	if a := w.action(t, a2.ActionID); !contract.IsActiveState(a.State) {
		t.Fatalf("an unrelated grant's control was withdrawn: %q", a.EndReason)
	}
}
