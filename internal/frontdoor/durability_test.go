package frontdoor

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/drost-ai/sentry/internal/emergency"
)

var errDiskFull = errors.New("no space left on device (test)")

// liveServer is the harness's running front door (set by harness.start).
var liveServer atomic.Pointer[Server]

// swapHooks changes the write hooks while the running front door cannot
// read them: it reads writeState holding its state lock and auditWrite
// holding the audit lock, taken here in the same order. Without this the
// retry loop could read a hook while a test swaps it.
func swapHooks(f func()) {
	if s := liveServer.Load(); s != nil {
		s.mu.Lock()
		s.audit.mu.Lock()
		defer s.mu.Unlock()
		defer s.audit.mu.Unlock()
	}
	f()
}

// failWrites makes the state file write, the audit append, or both fail
// until the returned function restores them.
func failWrites(t *testing.T, state, audit bool) func() {
	t.Helper()
	var ws func(string, persisted) error
	var aw func(*os.File, []byte) (int, error)
	swapHooks(func() {
		ws, aw = writeState, auditWrite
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
	})
	restore := func() { swapHooks(func() { writeState, auditWrite = ws, aw }) }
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
	var ws func(string, persisted) error
	writes := 0
	swapHooks(func() {
		ws = writeState
		writeState = func(path string, p persisted) error {
			writes++
			if writes > 1 {
				return errDiskFull
			}
			return ws(path, p)
		}
	})
	id := emergency.NewRestorationID()
	if _, err := h.srv.Activate(ctx, h.activation(1, id, nil)); err == nil {
		t.Fatal("activation succeeded without its audit entry")
	}
	if st := h.srv.Status(ctx, false); st.Mode != "sentry" {
		t.Fatalf("path open: %+v", st)
	}
	h.srv.Close()
	restore()
	swapHooks(func() { writeState = ws })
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

func (h *harness) receiptRead(id string) (int, string) {
	h.t.Helper()
	res, err := http.Get("http://" + h.srv.ControlAddr().String() + "/v1/receipts/" + id)
	if err != nil {
		h.t.Fatal(err)
	}
	defer res.Body.Close()
	var out struct {
		Receipt string `json:"receipt"`
	}
	json.NewDecoder(res.Body).Decode(&out)
	return res.StatusCode, out.Receipt
}

func (h *harness) auditRead() (kinds []string, head uint64, pending bool) {
	h.t.Helper()
	resp := controlGet(h.t, h, "/v1/audit?after_seq=0")
	for _, l := range resp["lines"].([]any) {
		var e struct {
			Kind string `json:"kind"`
		}
		json.Unmarshal([]byte(l.(string)), &e)
		kinds = append(kinds, e.Kind)
	}
	pending, _ = resp["state_pending"].(bool)
	return kinds, uint64(resp["head_seq"].(float64)), pending
}

// CPR2-01: every public surface shows only committed restoration state.
// With the audit entries written but the state file not, the receipt read
// is pending, the audit export and the status head stop before the
// uncommitted retirement and closure, and status reports the committed
// retired generation with the pending one beside it. Once the retry
// writes the state, all of them show the closure, with the same receipt
// the repeated retirement returns.
func TestPublicSurfacesShowOnlyCommittedRestorationState(t *testing.T) {
	gw := fakeGateway(t)
	h := newHarness(t, "none", gw.Addr().String())
	ctx := context.Background()
	id := emergency.NewRestorationID()
	if _, err := h.srv.Activate(ctx, h.activation(1, id, nil)); err != nil {
		t.Fatal(err)
	}
	_, headBefore, _ := h.auditRead()
	restore := failWrites(t, true, false)
	ret := h.retirement(1, id)
	if _, err := h.srv.Retire(ret); !errors.Is(err, ErrPending) {
		t.Fatalf("retire: %v", err)
	}
	if code, receipt := h.receiptRead(id); code != http.StatusServiceUnavailable || receipt != "" {
		t.Fatalf("receipt read while pending: %d %q", code, receipt)
	}
	kinds, head, pending := h.auditRead()
	if !pending || head != headBefore || strings.Contains(strings.Join(kinds, ","), emergency.AuditClosure) {
		t.Fatalf("audit export while pending: head %d (before %d) pending %v kinds %v", head, headBefore, pending, kinds)
	}
	st := h.srv.Status(ctx, false)
	if st.RetiredThrough != 0 || st.RetiredThroughPending != 1 || st.AuditHeadSeq != headBefore || !st.StatePending {
		t.Fatalf("status while pending: %+v", st)
	}
	metrics := controlText(t, h, "/metrics")
	if !strings.Contains(metrics, "sentry_frontdoor_retired_generation 0\n") {
		t.Fatalf("metrics publish the uncommitted generation:\n%s", metrics)
	}

	restore()
	deadline := time.Now().Add(5 * time.Second)
	for h.srv.Status(ctx, false).StatePending && time.Now().Before(deadline) {
		time.Sleep(50 * time.Millisecond)
	}
	code, receipt := h.receiptRead(id)
	if code != http.StatusOK || receipt == "" {
		t.Fatalf("receipt after the retry wrote the state: %d", code)
	}
	if again, err := h.srv.Retire(ret); err != nil || again != receipt {
		t.Fatalf("repeated retirement: same=%v %v", again == receipt, err)
	}
	kinds, head, pending = h.auditRead()
	if pending || head <= headBefore || !strings.Contains(strings.Join(kinds, ","), emergency.AuditClosure) {
		t.Fatalf("audit export after commit: head %d pending %v kinds %v", head, pending, kinds)
	}
	if st := h.srv.Status(ctx, false); st.RetiredThrough != 1 || st.RetiredThroughPending != 0 || st.StatePending {
		t.Fatalf("status after commit: %+v", st)
	}
}

// An expiry whose writes fail is likewise not published until written.
func TestExpiryReceiptIsPublishedOnlyOnceWritten(t *testing.T) {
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
	restore := failWrites(t, true, true)
	deadline := time.Now().Add(5 * time.Second)
	for h.srv.Status(ctx, false).Mode != "sentry" && time.Now().Before(deadline) {
		time.Sleep(50 * time.Millisecond)
	}
	if code, _ := h.receiptRead(id); code != http.StatusServiceUnavailable {
		t.Fatalf("expiry receipt while unwritten: %d", code)
	}
	restore()
	deadline = time.Now().Add(5 * time.Second)
	for h.srv.Status(ctx, false).StatePending && time.Now().Before(deadline) {
		time.Sleep(50 * time.Millisecond)
	}
	code, receipt := h.receiptRead(id)
	if cl := h.openReceipt(receipt); code != http.StatusOK || cl.Cause != emergency.CauseExpired {
		t.Fatalf("expiry receipt after the write: %d %+v", code, cl)
	}
}

// At start, a closure the audit log already holds is committed: a restart
// rebuilds it from the log every time. Its receipt is published even if
// rewriting the state file at start fails.
func TestClosureRecordedInTheAuditLogIsPublishedAfterRestart(t *testing.T) {
	gw := fakeGateway(t)
	h := newHarness(t, "none", gw.Addr().String())
	ctx := context.Background()
	id := emergency.NewRestorationID()
	if _, err := h.srv.Activate(ctx, h.activation(1, id, nil)); err != nil {
		t.Fatal(err)
	}
	failWrites(t, true, false)
	if _, err := h.srv.Retire(h.retirement(1, id)); !errors.Is(err, ErrPending) {
		t.Fatalf("retire: %v", err)
	}
	h.srv.Close()
	h.start() // the state file still cannot be written
	code, receipt := h.receiptRead(id)
	if code != http.StatusOK || h.openReceipt(receipt).RestorationID != id {
		t.Fatalf("audit-recorded closure after restart: %d", code)
	}
	if st := h.srv.Status(ctx, false); st.Mode != "sentry" || st.RetiredThrough != 1 {
		t.Fatalf("status after restart: %+v", st)
	}
	if kinds, _, _ := h.auditRead(); !strings.Contains(strings.Join(kinds, ","), emergency.AuditClosure) {
		t.Fatalf("audit export after restart: %v", kinds)
	}
}

func controlText(t *testing.T, h *harness, path string) string {
	t.Helper()
	res, err := http.Get("http://" + h.srv.ControlAddr().String() + path)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	b, _ := io.ReadAll(res.Body)
	return string(b)
}

// pausedAuditRead starts GET /v1/audit and holds it after the handler took
// its boundary, until release is called; then it returns the answer.
func (h *harness) pausedAuditRead(query string) (release func() map[string]any) {
	h.t.Helper()
	original := readAudit
	reached, proceed := make(chan struct{}), make(chan struct{})
	readAudit = func(path string, after uint64, limit int, upTo uint64) ([]json.RawMessage, uint64, error) {
		close(reached)
		<-proceed
		return original(path, after, limit, upTo)
	}
	done := make(chan map[string]any, 1)
	go func() {
		res, err := http.Get("http://" + h.srv.ControlAddr().String() + "/v1/audit?" + query)
		if err != nil {
			done <- nil
			return
		}
		defer res.Body.Close()
		var body map[string]any
		json.NewDecoder(res.Body).Decode(&body)
		done <- body
	}()
	<-reached
	readAudit = original
	return func() map[string]any {
		close(proceed)
		return <-done
	}
}

func auditKindsOf(body map[string]any) (kinds []string, maxSeq uint64) {
	for _, l := range body["lines"].([]any) {
		var e struct {
			Kind string `json:"kind"`
			Seq  uint64 `json:"seq"`
		}
		json.Unmarshal([]byte(l.(string)), &e)
		kinds = append(kinds, e.Kind)
		maxSeq = max(maxSeq, e.Seq)
	}
	return kinds, maxSeq
}

// CPR3-01: a read that begins while a change is unwritten keeps the
// committed boundary it took, even when the change commits before the
// file is read; the next read publishes the change.
func TestAuditReadBegunDuringAPendingChangeKeepsItsBoundary(t *testing.T) {
	gw := fakeGateway(t)
	h := newHarness(t, "none", gw.Addr().String())
	ctx := context.Background()
	id := emergency.NewRestorationID()
	if _, err := h.srv.Activate(ctx, h.activation(1, id, nil)); err != nil {
		t.Fatal(err)
	}
	_, committedHead, _ := h.auditRead()
	restore := failWrites(t, true, false)
	ret := h.retirement(1, id)
	if _, err := h.srv.Retire(ret); !errors.Is(err, ErrPending) {
		t.Fatalf("retire: %v", err)
	}
	release := h.pausedAuditRead("after_seq=0")
	restore()
	if _, err := h.srv.Retire(ret); err != nil { // commits now
		t.Fatal(err)
	}
	body := release()
	kinds, maxSeq := auditKindsOf(body)
	if body["state_pending"] != true || uint64(body["head_seq"].(float64)) != committedHead || maxSeq > committedHead || strings.Contains(strings.Join(kinds, ","), emergency.AuditClosure) {
		t.Fatalf("read begun while pending: head %v pending %v max seq %d kinds %v (committed head %d)", body["head_seq"], body["state_pending"], maxSeq, kinds, committedHead)
	}
	kinds, head, pending := h.auditRead()
	if pending || head <= committedHead || !strings.Contains(strings.Join(kinds, ","), emergency.AuditClosure) {
		t.Fatalf("next read: head %d pending %v kinds %v", head, pending, kinds)
	}
}

// Pagination: pages stop at the published head and continue from last_seq;
// across a pending change they stop at the committed head, and the pages
// read after the commit carry on from there without a gap.
func TestAuditPaginationAcrossAPendingChange(t *testing.T) {
	gw := fakeGateway(t)
	h := newHarness(t, "none", gw.Addr().String())
	ctx := context.Background()
	id := emergency.NewRestorationID()
	if _, err := h.srv.Activate(ctx, h.activation(1, id, nil)); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 3; i++ { // restored connections add entries
		c, _ := h.dial()
		c.Close()
	}
	time.Sleep(200 * time.Millisecond)
	page := func(after uint64) (uint64, uint64, bool, []string) {
		resp := controlGet(t, h, fmt.Sprintf("/v1/audit?after_seq=%d&limit=2", after))
		kinds, _ := auditKindsOf(resp)
		pending, _ := resp["state_pending"].(bool)
		return uint64(resp["last_seq"].(float64)), uint64(resp["head_seq"].(float64)), pending, kinds
	}
	restore := failWrites(t, true, false)
	if _, err := h.srv.Retire(h.retirement(1, id)); !errors.Is(err, ErrPending) {
		t.Fatalf("retire: %v", err)
	}
	var seen []string
	var after, head uint64
	for {
		last, hd, pending, kinds := page(after)
		if !pending {
			t.Fatal("page while pending says not pending")
		}
		head = hd
		seen = append(seen, kinds...)
		if len(kinds) == 0 || last >= hd {
			break
		}
		after = last
	}
	if strings.Contains(strings.Join(seen, ","), emergency.AuditClosure) || uint64(len(seen)) != head {
		t.Fatalf("pages while pending: %d entries to head %d: %v", len(seen), head, seen)
	}
	restore()
	deadline := time.Now().Add(5 * time.Second)
	for h.srv.Status(ctx, false).StatePending && time.Now().Before(deadline) {
		time.Sleep(50 * time.Millisecond)
	}
	after = head
	for {
		last, hd, pending, kinds := page(after)
		if pending {
			t.Fatal("page after the commit says pending")
		}
		seen = append(seen, kinds...)
		if len(kinds) == 0 || last >= hd {
			head = hd
			break
		}
		after = last
	}
	if uint64(len(seen)) != head || !strings.Contains(strings.Join(seen, ","), emergency.AuditClosure) {
		t.Fatalf("pages after the commit: %d entries to head %d: %v", len(seen), head, seen)
	}
}

// Status and the audit export sample their boundary atomically: under
// concurrent retirements whose state writes fail and recover, no answer
// carries entries beyond the head it reports, and a status that is not
// pending never reports a head the export would withhold.
func TestStatusAndAuditBoundariesUnderConcurrency(t *testing.T) {
	gw := fakeGateway(t)
	h := newHarness(t, "none", gw.Addr().String())
	ctx := context.Background()
	stop := make(chan struct{})
	errs := make(chan string, 100)
	var wg sync.WaitGroup
	for r := 0; r < 4; r++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				select {
				case <-stop:
					return
				default:
				}
				res, err := http.Get("http://" + h.srv.ControlAddr().String() + "/v1/audit?after_seq=0")
				if err != nil {
					continue
				}
				var body map[string]any
				json.NewDecoder(res.Body).Decode(&body)
				res.Body.Close()
				if body["lines"] == nil {
					continue
				}
				if _, maxSeq := auditKindsOf(body); maxSeq > uint64(body["head_seq"].(float64)) {
					errs <- fmt.Sprintf("export line %d beyond head %v", maxSeq, body["head_seq"])
				}
				st := h.srv.Status(ctx, false)
				if !st.StatePending && st.RetiredThroughPending != 0 {
					errs <- fmt.Sprintf("status not pending with a pending generation: %+v", st)
				}
			}
		}()
	}
	for gen := uint64(1); gen <= 5; gen++ {
		id := emergency.NewRestorationID()
		if _, err := h.srv.Activate(ctx, h.activation(gen, id, nil)); err != nil {
			t.Fatal(err)
		}
		restore := failWrites(t, true, false)
		h.srv.Retire(h.retirement(gen, id))
		time.Sleep(20 * time.Millisecond)
		restore()
		if _, err := h.srv.Retire(h.retirement(gen, id)); err != nil {
			t.Fatal(err)
		}
	}
	close(stop)
	wg.Wait()
	close(errs)
	for e := range errs {
		t.Error(e)
	}
}
