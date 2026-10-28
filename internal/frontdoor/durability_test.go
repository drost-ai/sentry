package frontdoor

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/drost-ai/sentry/internal/emergency"
)

var errDiskFull = errors.New("no space left on device (test)")

// failWrites makes the state file write, the audit append, or both fail
// until the returned function restores them.
func failWrites(t *testing.T, state, audit bool) func() {
	t.Helper()
	ws, aw := writeState, auditWrite
	if state {
		writeState = func(string, persisted) error { return errDiskFull }
	}
	if audit {
		auditWrite = func(f *os.File, b []byte) (int, error) {
			// A torn partial entry, as a full disk leaves it.
			f.Write(b[:len(b)/2])
			return len(b) / 2, errDiskFull
		}
	}
	restore := func() { writeState, auditWrite = ws, aw }
	t.Cleanup(restore)
	return restore
}

func (h *harness) savedState() persisted {
	h.t.Helper()
	p, err := loadState(filepath.Join(h.dir, "state", "state.json"))
	if err != nil {
		h.t.Fatal(err)
	}
	return p
}

func (h *harness) auditKinds() []string {
	h.t.Helper()
	file, _ := os.ReadFile(filepath.Join(h.dir, "state", "audit.jsonl"))
	entries, err := h.receiptVerifier().VerifyChain(bytes.Split(bytes.TrimSuffix(file, []byte("\n")), []byte("\n")), "")
	if err != nil {
		h.t.Fatalf("audit chain: %v", err)
	}
	var kinds []string
	for _, e := range entries {
		kinds = append(kinds, e.Kind)
	}
	return kinds
}

func (h *harness) openReceipt(receipt string) emergency.Closure {
	h.t.Helper()
	var cl emergency.Closure
	if err := h.receiptVerifier().Open(emergency.ClosurePrefix, receipt, &cl); err != nil {
		h.t.Fatalf("receipt: %v", err)
	}
	return cl
}

// An open restoration retired while its state cannot be written closes at
// once, but the operator gets ErrPending, not a receipt, until the
// retirement is on disk; the same retirement repeated then returns it.
func TestRetirementIsAcknowledgedOnlyOnceDurable(t *testing.T) {
	gw := fakeGateway(t)
	h := newHarness(t, "none", gw.Addr().String())
	ctx := context.Background()
	id := emergency.NewRestorationID()
	if _, err := h.srv.Activate(ctx, h.activation(1, id, nil)); err != nil {
		t.Fatal(err)
	}
	rs, line := h.dial()
	if line != "rs" {
		t.Fatalf("restoration: %q", line)
	}
	restore := failWrites(t, true, false)
	ret := h.retirement(1, id)
	for i := 0; i < 2; i++ {
		receipt, err := h.srv.Retire(ret)
		if !errors.Is(err, ErrPending) || receipt != "" {
			t.Fatalf("attempt %d while the state cannot be written: receipt=%v err=%v", i, receipt != "", err)
		}
	}
	// Closed live regardless: the connection ended, new ones go to Sentry.
	rs.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, err := rs.Read(make([]byte, 8)); err == nil {
		t.Fatal("restoration connection survived the retirement")
	}
	c, line := h.dial()
	c.Close()
	if !strings.HasPrefix(line, "gw ") {
		t.Fatalf("after a pending retirement: %q", line)
	}
	if st := h.srv.Status(ctx, false); st.Mode != "sentry" || !st.StatePending {
		t.Fatalf("status %+v", st)
	}
	if saved := h.savedState(); saved.Active == "" {
		t.Fatal("test fixture: the failed write reached the state file")
	}
	restore()
	receipt, err := h.srv.Retire(ret)
	if err != nil {
		t.Fatalf("repeated once writable: %v", err)
	}
	if cl := h.openReceipt(receipt); cl.RestorationID != id || cl.Generation != 1 || cl.Cause != emergency.CauseRetired || cl.ConnectionsClosed != 1 {
		t.Fatalf("closure %+v", cl)
	}
	if saved := h.savedState(); saved.Active != "" || saved.RetiredThrough != 1 || saved.Receipts[id] != receipt {
		t.Fatalf("state on disk %+v", saved)
	}
	if again, err := h.srv.Retire(ret); err != nil || again != receipt {
		t.Fatalf("repeated after the acknowledgement: same=%v %v", again == receipt, err)
	}
	if st := h.srv.Status(ctx, false); st.StatePending {
		t.Fatal("still pending after the write")
	}
}

// A restart before the state write succeeds keeps the retirement: the
// audit log's entries, synced before the state write, close it at start
// and its receipt is served again.
func TestRetirementSurvivesRestartFromTheAuditLog(t *testing.T) {
	gw := fakeGateway(t)
	h := newHarness(t, "none", gw.Addr().String())
	ctx := context.Background()
	id := emergency.NewRestorationID()
	act := h.activation(1, id, nil)
	if _, err := h.srv.Activate(ctx, act); err != nil {
		t.Fatal(err)
	}
	restore := failWrites(t, true, false)
	ret := h.retirement(1, id)
	if _, err := h.srv.Retire(ret); !errors.Is(err, ErrPending) {
		t.Fatalf("retire: %v", err)
	}
	h.srv.Close()
	if saved := h.savedState(); saved.Active == "" {
		t.Fatal("test fixture: the state file has no active restoration")
	}
	restore()
	h.start()
	st := h.srv.Status(ctx, false)
	if st.Mode != "sentry" || st.RetiredThrough != 1 || st.StatePending {
		t.Fatalf("restoration resumed or not written after restart: %+v", st)
	}
	if saved := h.savedState(); saved.Active != "" || saved.RetiredThrough != 1 {
		t.Fatalf("state on disk after restart %+v", saved)
	}
	receipt, err := h.srv.Retire(ret)
	if err != nil {
		t.Fatal(err)
	}
	if cl := h.openReceipt(receipt); cl.RestorationID != id || cl.Cause != emergency.CauseRetired {
		t.Fatalf("closure %+v", cl)
	}
	if served := controlGet(t, h, "/v1/receipts/"+id); served["receipt"] != receipt {
		t.Fatal("served receipt differs")
	}
	if _, err := h.srv.Activate(ctx, act); !errors.Is(err, ErrRefused) {
		t.Fatalf("retired activation accepted after restart: %v", err)
	}
	// One closure only: the one written before the restart.
	if kinds := strings.Join(h.auditKinds(), ","); strings.Count(kinds, emergency.AuditClosure) != 1 {
		t.Fatalf("audit %s", kinds)
	}
}

// With neither the audit entries nor the state written, nothing recorded
// the retirement and it was never acknowledged: a restart resumes the
// restoration, and the operator's repeated retirement closes it. The
// audit chain stays intact across the failed appends.
func TestUnrecordedRetirementIsNotAcknowledged(t *testing.T) {
	gw := fakeGateway(t)
	h := newHarness(t, "none", gw.Addr().String())
	ctx := context.Background()
	id := emergency.NewRestorationID()
	if _, err := h.srv.Activate(ctx, h.activation(1, id, nil)); err != nil {
		t.Fatal(err)
	}
	restore := failWrites(t, true, true)
	ret := h.retirement(1, id)
	if _, err := h.srv.Retire(ret); !errors.Is(err, ErrPending) {
		t.Fatalf("retire: %v", err)
	}
	h.srv.Close()
	restore()
	h.auditKinds() // the chain verifies: torn appends were cut
	h.start()
	if st := h.srv.Status(ctx, false); st.Mode != "restoration" {
		t.Fatalf("unrecorded retirement: %+v", st)
	}
	receipt, err := h.srv.Retire(ret)
	if err != nil {
		t.Fatal(err)
	}
	if cl := h.openReceipt(receipt); cl.RestorationID != id {
		t.Fatalf("closure %+v", cl)
	}
}

// A retirement of a higher generation with nothing open, pending when the
// front door restarts, still retires that generation.
func TestHigherGenerationRetirementSurvivesRestart(t *testing.T) {
	gw := fakeGateway(t)
	h := newHarness(t, "none", gw.Addr().String())
	ctx := context.Background()
	restore := failWrites(t, true, false)
	if _, err := h.srv.Retire(h.retirement(5, emergency.NewRestorationID())); !errors.Is(err, ErrPending) {
		t.Fatalf("retire: %v", err)
	}
	h.srv.Close()
	restore()
	h.start()
	if st := h.srv.Status(ctx, false); st.RetiredThrough != 5 {
		t.Fatalf("retired_through %d", st.RetiredThrough)
	}
	if _, err := h.srv.Activate(ctx, h.activation(4, emergency.NewRestorationID(), nil)); !errors.Is(err, ErrRefused) {
		t.Fatalf("retired generation accepted: %v", err)
	}
	if _, err := h.srv.Activate(ctx, h.activation(6, emergency.NewRestorationID(), nil)); err != nil {
		t.Fatalf("next generation: %v", err)
	}
}

// An expiry while the state cannot be written closes the path and is
// written by the retry once the disk recovers.
func TestExpiryIsWrittenOnceTheDiskRecovers(t *testing.T) {
	gw := fakeGateway(t)
	h := newHarness(t, "none", gw.Addr().String())
	ctx := context.Background()
	id := emergency.NewRestorationID()
	short := h.activation(1, id, func(a *emergency.Activation) {
		a.IssuedAt = time.Now().Add(-59 * time.Second)
		a.ExpiresAt = a.IssuedAt.Add(60 * time.Second)
	})
	if _, err := h.srv.Activate(ctx, short); err != nil {
		t.Fatal(err)
	}
	restore := failWrites(t, true, false)
	deadline := time.Now().Add(5 * time.Second)
	for h.srv.Status(ctx, false).Mode != "sentry" && time.Now().Before(deadline) {
		time.Sleep(50 * time.Millisecond)
	}
	if st := h.srv.Status(ctx, false); st.Mode != "sentry" || !st.StatePending {
		t.Fatalf("after expiry with failing writes: %+v", st)
	}
	restore()
	deadline = time.Now().Add(5 * time.Second)
	for h.srv.Status(ctx, false).StatePending && time.Now().Before(deadline) {
		time.Sleep(50 * time.Millisecond)
	}
	if saved := h.savedState(); saved.Active != "" || saved.RetiredThrough != 1 || saved.Receipts[id] == "" {
		t.Fatalf("expiry not written: %+v", saved)
	}
}

// An activation whose acceptance could not be written to the audit log
// was refused; if the state file still names it (its rewrite failed too),
// a restart does not open it.
func TestActivationWithoutAuditEntryNeverOpens(t *testing.T) {
	gw := fakeGateway(t)
	h := newHarness(t, "none", gw.Addr().String())
	ctx := context.Background()
	// The activation's state write succeeds, its audit entry and the
	// state rewrite that follows fail.
	restore := failWrites(t, false, true)
	ws := writeState
	writes := 0
	writeState = func(path string, p persisted) error {
		writes++
		if writes > 1 {
			return errDiskFull
		}
		return ws(path, p)
	}
	id := emergency.NewRestorationID()
	if _, err := h.srv.Activate(ctx, h.activation(1, id, nil)); err == nil {
		t.Fatal("activation succeeded without its audit entry")
	}
	if st := h.srv.Status(ctx, false); st.Mode != "sentry" {
		t.Fatalf("path open: %+v", st)
	}
	h.srv.Close()
	restore()
	writeState = ws
	if saved := h.savedState(); saved.Active == "" {
		t.Fatal("test fixture: the revert reached the state file")
	}
	h.start()
	if st := h.srv.Status(ctx, false); st.Mode != "sentry" || st.RetiredThrough != 1 {
		t.Fatalf("unrecorded activation resumed: %+v", st)
	}
	if saved := h.savedState(); saved.Active != "" {
		t.Fatalf("state %+v", saved)
	}
	kinds := h.auditKinds()
	if kinds[len(kinds)-1] != emergency.AuditActivationRefused {
		t.Fatalf("audit %v", kinds)
	}
}
