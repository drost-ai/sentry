package k8saudit

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/drost-ai/sentry/internal/contract"
)

// The fixture is real e05-conv API server audit output (Kubernetes 1.36.4,
// the qualification metadata policy) for known operations by
// kubernetes-admin: an exec into e05-client, a Secret created, read and
// listed, a RoleBinding created and deleted, a namespace created and a
// ConfigMap with a seeded value in e05-audit-raw (recorded at
// RequestResponse level), plus four system-user lines.
func loadFixture(t testing.TB) [][]byte {
	t.Helper()
	f, err := os.Open("testdata/e05-conv-audit.jsonl")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	var out [][]byte
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 1<<20), 1<<22)
	for sc.Scan() {
		out = append(out, append([]byte(nil), sc.Bytes()...))
	}
	return out
}

func parseAll(t *testing.T) []*Event {
	t.Helper()
	var out []*Event
	for i, l := range loadFixture(t) {
		ev, err := Parse(l)
		if err != nil {
			t.Fatalf("line %d: %v", i+1, err)
		}
		out = append(out, ev)
	}
	return out
}

func find(evs []*Event, pred func(*contract.AuditEvent) bool) []*contract.AuditEvent {
	var out []*contract.AuditEvent
	for _, e := range evs {
		if pred(e.Audit) {
			out = append(out, e.Audit)
		}
	}
	return out
}

func TestExecSessionIsAWebSocketGet(t *testing.T) {
	evs := parseAll(t)
	exec := find(evs, func(a *contract.AuditEvent) bool { return a.Object.Subresource == "exec" })
	if len(exec) != 3 {
		t.Fatalf("exec stages: %d", len(exec))
	}
	// Kubernetes 1.36 kubectl opens exec as a WebSocket upgrade: verb get,
	// 101 Switching Protocols once the response started.
	for _, a := range exec {
		if a.Verb != "get" || a.Object.Resource != "pods" || a.Object.Name != "e05-client" || a.Object.Namespace != "e05-app-a" || a.AuditID != exec[0].AuditID {
			t.Fatalf("exec stage: %+v", a)
		}
	}
	if exec[0].Stage != contract.AuditStageReceived || exec[0].ResponseCode != 0 || exec[1].Stage != contract.AuditStageStarted || exec[1].ResponseCode != 101 {
		t.Fatalf("exec lifecycle: %+v / %+v", exec[0], exec[1])
	}
	// The authorization decision is annotated once the request was
	// authorized (not on RequestReceived).
	if exec[0].User.Username != "kubernetes-admin" || len(exec[0].SourceIPs) == 0 || exec[0].RequestAt == nil || exec[0].Decision != "" || exec[1].Decision != "allow" {
		t.Fatalf("exec identity: %+v / %+v", exec[0].User, exec[1].Decision)
	}
}

// Request and response bodies stay in the original line only: the seeded
// value of the RequestResponse-level ConfigMap is in no mapped field, and a
// Secret at Metadata level never had a body to keep.
func TestBodiesStayRaw(t *testing.T) {
	const seeded = "E05-SEEDED-SENSITIVE-VALUE-7f3a"
	evs := parseAll(t)
	raw := 0
	for _, e := range evs {
		a := *e.Audit
		if bytes.Contains(a.Original, []byte(seeded)) {
			raw++
			if !a.HasRequest && !a.HasResponse {
				t.Fatalf("a line with a body says it has none: %s", a.AuditID)
			}
		}
		a.Original = nil
		data, _ := json.Marshal(a)
		if strings.Contains(string(data), seeded) || strings.Contains(string(data), "E05-HARMLESS-SECRET-MARKER") {
			t.Fatalf("a body value reached a mapped field: %s", data)
		}
	}
	if raw != 2 {
		t.Fatalf("seeded value in %d originals, want 2 (create request+response, get response)", raw)
	}
	secrets := find(evs, func(a *contract.AuditEvent) bool { return a.Object.Resource == "secrets" })
	for _, a := range secrets {
		if a.HasRequest || a.HasResponse || a.Level != "Metadata" {
			t.Fatalf("secret recorded beyond metadata: %+v", a)
		}
	}
}

func TestMalformedAndForeignLines(t *testing.T) {
	line := loadFixture(t)[0]
	if _, err := Parse(line[:len(line)/2]); err == nil || errors.Is(err, ErrNotAudit) {
		t.Fatalf("truncated line: %v", err)
	}
	if _, err := Parse([]byte(`{"kind":"Event","apiVersion":"v1","metadata":{}}`)); !errors.Is(err, ErrNotAudit) {
		t.Fatalf("a core Event is not audit evidence: %v", err)
	}
	var w map[string]any
	json.Unmarshal(line, &w)
	w["stage"] = "Sometime"
	bad, _ := json.Marshal(w)
	if _, err := Parse(bad); err == nil {
		t.Fatal("an unknown stage parsed")
	}
}

func TestTrackerRepeatsAndMissingStages(t *testing.T) {
	evs := parseAll(t)
	tr := NewTracker(true)
	for _, e := range evs {
		if e.Audit.User.Username != "kubernetes-admin" {
			continue
		}
		if tr.Observe(e.Audit) {
			t.Fatalf("first sight reported as a repeat: %s", NativeID(e.Audit))
		}
	}
	// A transport repeat of a stage is not a new request.
	if !tr.Observe(evs[1].Audit) {
		t.Fatal("a repeated stage was not recognized")
	}
	// Every operator request in the fixture completed.
	if n, _, _, _ := tr.Missing(); n != 0 {
		t.Fatalf("missing among completed requests: %d", n)
	}
	stuck := *evs[0].Audit
	stuck.AuditID, stuck.Stage = "00000000-0000-0000-0000-00000000e05a", contract.AuditStageReceived
	tr.Observe(&stuck)
	later := *evs[1].Audit
	later.AuditID, later.StageAt = "00000000-0000-0000-0000-00000000e05b", stuck.StageAt.Add(StageWait+time.Second)
	tr.Observe(&later)
	n, first, _, _ := tr.Missing()
	if n != 1 || !first.Equal(stuck.StageAt) {
		t.Fatalf("missing stages: %d first %v", n, first)
	}
	if n, _, _, _ := tr.Missing(); n != 0 {
		t.Fatalf("missing stages reported twice: %d", n)
	}
	// A policy that omits the later stages never expects them.
	quiet := NewTracker(false)
	quiet.Observe(&stuck)
	quiet.Observe(&later)
	if n, _, _, _ := quiet.Missing(); n != 0 {
		t.Fatalf("missing stages without tracking: %d", n)
	}
}

func FuzzParse(f *testing.F) {
	for _, l := range loadFixture(f) {
		f.Add(l)
	}
	f.Fuzz(func(t *testing.T, line []byte) {
		ev, err := Parse(line)
		if err != nil {
			return
		}
		a := ev.Audit
		if a.AuditID == "" || !stages[a.Stage] || len(a.Original) == 0 || len(a.Original) > contract.MaxAuditOriginal || len(a.SourceIPs) > 8 || len(a.User.Groups) > 32 {
			t.Fatalf("mapped event out of bounds: %+v", a)
		}
	})
}
