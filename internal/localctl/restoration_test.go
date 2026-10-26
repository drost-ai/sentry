package localctl

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/drost-ai/sentry/internal/apiclient"
	"github.com/drost-ai/sentry/internal/contract"
	"github.com/drost-ai/sentry/internal/fixture"
	"github.com/drost-ai/sentry/internal/seal"
	"github.com/drost-ai/sentry/internal/testenv"
)

// faultProxy forwards admin API calls to the platform. A fault set with
// once runs after the platform answered and before the answer is relayed:
// it may drop the answer (an interrupted response) or change the client's
// file system (a destination that fails after the platform committed).
type faultProxy struct {
	platform string
	mu       sync.Mutex
	fault    func(w http.ResponseWriter) (consumed bool)
}

func (f *faultProxy) once(fault func(w http.ResponseWriter) bool) {
	f.mu.Lock()
	f.fault = fault
	f.mu.Unlock()
}

func (f *faultProxy) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	req, _ := http.NewRequestWithContext(r.Context(), r.Method, f.platform+r.URL.RequestURI(), bytes.NewReader(body))
	req.Header = r.Header.Clone()
	resp, err := http.DefaultTransport.RoundTrip(req)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadGateway)
		return
	}
	defer resp.Body.Close()
	answer, _ := io.ReadAll(resp.Body)
	f.mu.Lock()
	fault := f.fault
	f.fault = nil
	f.mu.Unlock()
	if fault != nil && fault(w) {
		return
	}
	for k, v := range resp.Header {
		w.Header()[k] = v
	}
	w.WriteHeader(resp.StatusCode)
	w.Write(answer)
}

// dropAnswer closes the client's connection without an answer.
func dropAnswer(w http.ResponseWriter) bool {
	if conn, _, err := w.(http.Hijacker).Hijack(); err == nil {
		conn.Close()
	}
	return true
}

func exists(path string) bool {
	_, err := os.Lstat(path)
	return err == nil
}

// EC-14 EL2-02: start, end and reissue complete after an interrupted
// response or a token file that could not be written once the platform had
// committed: running the same command again repeats the operation under
// the same identity and writes the same token, without a second coverage
// change. An unusable destination is refused before the platform is called,
// and the recovered retirement completes the closure_pending stage.
func TestInterruptedRestorationCommandsComplete(t *testing.T) {
	env := testenv.Start(t, testenv.Options{EmergencyKey: true, NoGateway: true})
	proxy := &faultProxy{platform: env.PlatformURL()}
	srv := httptest.NewServer(proxy)
	defer srv.Close()
	admin := apiclient.New(srv.URL, env.AdminToken, nil)
	ctx := context.Background()
	dir := t.TempDir()
	run := func(op string, o RestorationOptions) (contract.EmergencyRestoration, error) {
		res, err := restoration(ctx, admin, "demo-web", op, o)
		r, _ := res.(contract.EmergencyRestoration)
		return r, err
	}
	list := func() []contract.EmergencyRestoration {
		var l contract.EmergencyRestorationList
		if err := env.AdminClient().Do(ctx, "GET", "/v1/admin/targets/demo-web/emergency-restorations", nil, &l); err != nil {
			t.Fatal(err)
		}
		return l.Restorations
	}
	coverage := func(id string) string {
		var kinds []string
		for _, ev := range env.Events(contract.EventCoverageChanged) {
			var d struct {
				Coverage string `json:"coverage"`
			}
			json.Unmarshal(ev.Data, &d)
			if ev.Subject.ID == id {
				kinds = append(kinds, d.Coverage)
			}
		}
		return strings.Join(kinds, " ")
	}
	token := func(path string) string {
		t.Helper()
		info, err := os.Stat(path)
		if err != nil || info.Mode().Perm() != 0o600 || exists(path+".pending") {
			t.Fatalf("token file %s: %v %v (pending left: %v)", path, err, info, exists(path+".pending"))
		}
		data, _ := os.ReadFile(path)
		return strings.TrimSpace(string(data))
	}
	k, err := seal.LoadKeyFile(filepath.Join(env.Dir, "secrets", "emergency.key"))
	if err != nil {
		t.Fatal(err)
	}
	lb, err := fixture.NewEdgeLB("demo-web", k.Subkey(seal.PurposeActivation), "", nil, filepath.Join(dir, "lb-state.json"))
	if err != nil {
		t.Fatal(err)
	}

	// 1. A destination that cannot be written is refused before the
	// platform is called.
	start := RestorationOptions{Gateways: []string{"gw-1"}, Reason: "interrupted drill", DurationSeconds: 600, Out: filepath.Join(dir, "activation")}
	bad := start
	bad.Out = filepath.Join(dir, "missing", "activation")
	if _, err := run("start", bad); err == nil || !strings.Contains(err.Error(), "nothing was sent to the platform") || len(list()) != 0 {
		t.Fatalf("unusable destination: %v, %d restorations", err, len(list()))
	}

	// 2. The answer to start is lost after the platform committed it.
	proxy.once(dropAnswer)
	if _, err := run("start", start); err == nil || !strings.Contains(err.Error(), "run the same command again") || exists(start.Out) || !exists(start.Out+".pending") {
		t.Fatalf("interrupted start: %v", err)
	}
	recorded := list()
	if len(recorded) != 1 || recorded[0].Coverage != "lost" {
		t.Fatalf("after the interrupted start: %+v", recorded)
	}
	var pend pendingOperation
	if data, err := os.ReadFile(start.Out + ".pending"); err != nil || json.Unmarshal(data, &pend) != nil || pend.IdempotencyKey == "" {
		t.Fatalf("pending start %s %v", data, err)
	}
	// Another start into the same file is refused while that one is
	// pending; the same command completes it.
	other := start
	other.Reason = "a different restoration"
	if _, err := run("start", other); err == nil || !strings.Contains(err.Error(), "holds a pending start with other inputs") {
		t.Fatalf("different start on a pending destination: %v", err)
	}
	r, err := run("start", start)
	if err != nil || r.RestorationID != recorded[0].RestorationID || r.Activation != "" {
		t.Fatalf("completed start %v %+v", err, r)
	}
	activation := token(start.Out)
	if len(list()) != 1 || coverage(r.RestorationID) != "lost" {
		t.Fatalf("the repeated start changed coverage: %d restorations, events %q", len(list()), coverage(r.RestorationID))
	}
	if err := lb.Activate(activation); err != nil {
		t.Fatalf("recovered activation: %v", err)
	}
	// The key names that one request only; a new start while it is active
	// is refused and leaves no reservation.
	if err := admin.Do(ctx, "POST", "/v1/admin/targets/demo-web/emergency-restorations", contract.EmergencyRestorationRequest{Gateways: []string{"gw-1"}, Reason: "changed", DurationSeconds: 600, IdempotencyKey: pend.IdempotencyKey}, nil); apiclient.Code(err) != contract.ErrIdempotencyConflict {
		t.Fatalf("key reused for another request: %v", err)
	}
	second := start
	second.Out = filepath.Join(dir, "activation-2")
	if _, err := run("start", second); apiclient.Code(err) != contract.ErrConflict || exists(second.Out) || exists(second.Out+".pending") {
		t.Fatalf("second start while active: %v", err)
	}

	// 3. Reissue writes the same activation again.
	if _, err := run("reissue", RestorationOptions{ID: r.RestorationID, Reason: "activation file lost", Out: filepath.Join(dir, "activation-reissued")}); err != nil || token(filepath.Join(dir, "activation-reissued")) != activation {
		t.Fatalf("reissued activation: %v", err)
	}

	// 4. End: the retirement cannot be written after the platform committed
	// (the destination became read-only during the call), then the next
	// answer is lost; the same command completes it.
	endDir := filepath.Join(dir, "end")
	os.Mkdir(endDir, 0o700)
	end := RestorationOptions{ID: r.RestorationID, Reason: "gateways back", Out: filepath.Join(endDir, "retirement")}
	if os.Geteuid() != 0 {
		proxy.once(func(http.ResponseWriter) bool { os.Chmod(endDir, 0o500); return false })
		if _, err := run("end", end); err == nil || !strings.Contains(err.Error(), "is recorded but its retirement could not be written") || exists(end.Out) {
			t.Fatalf("unwritable retirement: %v", err)
		}
		os.Chmod(endDir, 0o700)
		if l := list(); l[0].Coverage != "closure_pending" {
			t.Fatalf("after the end: %+v", l[0])
		}
	}
	proxy.once(dropAnswer)
	if _, err := run("end", end); err == nil || !strings.Contains(err.Error(), "run the same command again") {
		t.Fatalf("interrupted end: %v", err)
	}
	ended, err := run("end", end)
	if err != nil || ended.Coverage != "closure_pending" || ended.EndReason != "gateways back" {
		t.Fatalf("completed end %v %+v", err, ended)
	}
	retirement := token(end.Out)
	if coverage(r.RestorationID) != "lost closure_pending" {
		t.Fatalf("coverage events %q", coverage(r.RestorationID))
	}
	if _, err := run("reissue", RestorationOptions{ID: r.RestorationID, Reason: "retirement file lost", Out: filepath.Join(dir, "retirement-reissued")}); err != nil || token(filepath.Join(dir, "retirement-reissued")) != retirement {
		t.Fatalf("reissued retirement: %v", err)
	}

	// 5. The recovered retirement completes the closure_pending stage.
	receipt, err := lb.Retire(retirement)
	if err != nil {
		t.Fatal(err)
	}
	os.WriteFile(filepath.Join(dir, "receipt"), []byte(receipt+"\n"), 0o600)
	confirmed, err := run("confirm", RestorationOptions{ID: r.RestorationID, ReceiptFile: filepath.Join(dir, "receipt")})
	if err != nil || confirmed.Coverage != "restored" || coverage(r.RestorationID) != "lost closure_pending restored" || lb.Activate(activation) == nil {
		t.Fatalf("closure: %v %+v events %q", err, confirmed, coverage(r.RestorationID))
	}

	// Every repetition is audited; none is a second start or end.
	var page contract.AuditPage
	if err := env.AdminClient().Do(ctx, "GET", "/v1/admin/audit?limit=500", nil, &page); err != nil {
		t.Fatal(err)
	}
	ops := map[string]int{}
	for _, e := range page.Entries {
		if e.Subject == r.RestorationID {
			ops[e.Operation]++
		}
	}
	if ops["restoration.start"] != 1 || ops["restoration.start_replayed"] != 1 || ops["restoration.end"] != 1 || ops["restoration.end_replayed"] < 1 || ops["restoration.reissue"] != 2 {
		t.Fatalf("audit %v", ops)
	}
}
