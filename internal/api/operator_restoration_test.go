package api

import (
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/drost-ai/sentry/internal/contract"
	"github.com/drost-ai/sentry/internal/emergency"
)

// fdLog writes a front door audit log the way sentry-frontdoor does:
// signed entries chained by the hash of the previous line.
type fdLog struct {
	t      *testing.T
	signer *emergency.Signer
	inst   string
	lines  []string
	prev   string
	at     time.Time
}

func newFDLog(t *testing.T, inst string) *fdLog {
	s, err := emergency.GenerateKey(emergency.RoleFrontDoor, filepath.Join(t.TempDir(), "frontdoor.key"))
	if err != nil {
		t.Fatal(err)
	}
	return &fdLog{t: t, signer: s, inst: inst, at: time.Date(2026, 10, 28, 9, 0, 0, 0, time.UTC)}
}

func (l *fdLog) add(kind, id string, gen uint64, detail any) {
	l.t.Helper()
	raw, _ := json.Marshal(detail)
	l.at = l.at.Add(time.Second)
	e := emergency.AuditEntry{Seq: uint64(len(l.lines) + 1), PrevSHA256: l.prev, At: l.at, Installation: l.inst, Target: "demo-web", Kind: kind, RestorationID: id, Generation: gen, Detail: raw}
	line, err := l.signer.SignEntry(&e)
	if err != nil {
		l.t.Fatal(err)
	}
	l.lines = append(l.lines, string(line))
	l.prev = emergency.LineSHA256(line)
}

func (l *fdLog) receipt(id string, gen uint64, cause string, n int) string {
	tok, err := l.signer.Sign(emergency.ClosurePrefix, emergency.Closure{Installation: l.inst, Target: "demo-web", RestorationID: id, Generation: gen, Cause: cause, ClosedAt: l.at, ConnectionsClosed: n, KeyID: l.signer.KeyID})
	if err != nil {
		l.t.Fatal(err)
	}
	return tok
}

func (l *fdLog) activation(id string, gen uint64) {
	l.add(emergency.AuditActivationAccepted, id, gen, map[string]any{"destination": "restoration", "client_auth": "require", "cert_sha256": strings.Repeat("ab", 32),
		"reason": "gateway crash loop", "issued_at": l.at, "expires_at": l.at.Add(10 * time.Minute), "operator_key_id": "op_0123456789abcdef"})
}

func (l *fdLog) connection(id string, gen uint64, in, out int64) {
	l.add(emergency.AuditConnection, id, gen, map[string]any{"client_ip": "10.0.0.7", "client_port": 40000, "started_at": l.at, "ended_at": l.at.Add(time.Second),
		"bytes_from_client": in, "bytes_to_client": out, "captured_by_sentry": false})
}

func (l *fdLog) closure(id string, gen uint64, cause string, n int) {
	l.add(emergency.AuditClosure, id, gen, map[string]any{"cause": cause, "connections_closed": n, "receipt": l.receipt(id, gen, cause, n)})
}

func reconcileHarness(t *testing.T, log *fdLog) *harness {
	h := newHarness(t)
	trust, err := NewFrontDoorTrust("acme", log.signer.Public())
	if err != nil {
		t.Fatal(err)
	}
	h.frontDoors = map[string]*FrontDoorTrust{"demo-web": trust}
	h.restart()
	if len(log.lines) > 0 {
		h.logID = emergency.LineSHA256([]byte(log.lines[0]))
	}
	return h
}

func (h *harness) importAudit(lines []string, logID ...string) response {
	h.t.Helper()
	id := h.logID
	if len(logID) > 0 {
		id = logID[0]
	}
	return h.do("POST", "/v1/admin/targets/demo-web/frontdoor-audit", h.adminToken, contract.FrontDoorAuditImport{LogID: id, Lines: lines})
}

func coverageEvents(t *testing.T, h *harness) []string {
	t.Helper()
	events, _, _, _, err := h.store.ReadEvents(0, 500, 5000, nil)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, e := range events {
		if e.Type != contract.EventCoverageChanged {
			t.Fatalf("reconciliation journaled %s", e.Type)
		}
		var d struct {
			Coverage string `json:"coverage"`
		}
		json.Unmarshal(e.Data, &d)
		out = append(out, e.Subject.ID+":"+d.Coverage)
	}
	return out
}

func TestFrontDoorAuditReconciliation(t *testing.T) {
	log := newFDLog(t, "acme")
	id := emergency.NewRestorationID()
	log.add(emergency.AuditStarted, "", 0, map[string]any{"retired_through": 0})
	log.add(emergency.AuditRouteUnavailable, "", 0, map[string]any{"connections_closed": 3, "last_error": "gw-a: connection refused"})
	log.activation(id, 1)
	log.connection(id, 1, 500, 7000)
	log.connection(id, 1, 300, 1200)
	log.add(emergency.AuditConnectionsSummary, id, 1, map[string]any{"unrecorded_connections": 5})
	log.closure(id, 1, emergency.CauseRetired, 1)
	log.add(emergency.AuditRetirementAccepted, id, 1, map[string]any{"retired_at": log.at, "operator_key_id": "op_0123456789abcdef"})
	log.add(emergency.AuditStarted, "", 0, map[string]any{"retired_through": 1})
	log.add(emergency.AuditActivationRefused, id, 1, map[string]any{"reason": "generation retired"})

	// No front door key configured: nothing to reconcile against.
	plain := newHarness(t)
	if r := plain.do("POST", "/v1/admin/targets/demo-web/frontdoor-audit", plain.adminToken, contract.FrontDoorAuditImport{LogID: strings.Repeat("0", 64), Lines: log.lines[:1]}); r.status != 501 || r.errorCode() != contract.ErrCapabilityUnavailable {
		t.Fatalf("unconfigured: %d %s", r.status, r.body)
	}

	h := reconcileHarness(t, log)
	var rec contract.FrontDoorReconciliation
	r := h.importAudit(log.lines[:5])
	r.decode(t, &rec)
	if r.status != 200 || rec.HeadSeq != 5 || rec.Imported != 5 || len(rec.Restorations) != 1 || rec.UnroutedConnections != 3 || rec.FrontDoorStarts != 1 {
		t.Fatalf("first import %d %s", r.status, r.body)
	}
	o := rec.Restorations[0]
	if o.Coverage != "lost" || o.Traffic.RecordedConnections != 2 || o.Traffic.BytesToClients != 8200 || o.Traffic.CapturedBySentry || o.ClientAuth != "require" || o.Generation != 1 || o.AuditFirstSeq != 3 || o.AuditLastSeq != 5 {
		t.Fatalf("restoration after first import %+v", o)
	}
	h.do("GET", "/v1/admin/targets/demo-web/frontdoor-audit", h.adminToken, nil).decode(t, &rec)
	if rec.HeadSeq != 5 || rec.Imported != 0 || rec.LogID != h.logID || len(rec.Restorations) != 1 || rec.Restorations[0].Coverage != "lost" {
		t.Fatalf("read %+v", rec)
	}

	// The same request again changes nothing.
	h.importAudit(log.lines[:5]).decode(t, &rec)
	if rec.Imported != 0 || rec.HeadSeq != 5 || len(coverageEvents(t, h)) != 1 {
		t.Fatalf("replay imported %d, events %v", rec.Imported, coverageEvents(t, h))
	}
	// A gap is refused; the continuation may overlap what is held.
	if r := h.importAudit(log.lines[6:]); r.status != 409 || !strings.Contains(string(r.body), "continue from entry 6") {
		t.Fatalf("gap: %d %s", r.status, r.body)
	}
	h.importAudit(log.lines[2:]).decode(t, &rec)
	if rec.Imported != 5 || rec.HeadSeq != 10 || rec.RefusedActivations != 1 || rec.FrontDoorStarts != 2 || len(rec.Restorations) != 1 {
		t.Fatalf("continuation %+v", rec)
	}
	o = rec.Restorations[0]
	if o.Coverage != "restored" || o.Closure == nil || o.Closure.Cause != "retired" || o.Closure.ConnectionsClosed != 1 || o.RetiredAt == nil || o.Traffic.UnrecordedConnections != 5 || o.AuditLastSeq != 8 {
		t.Fatalf("restoration after closure %+v", o)
	}
	if got := strings.Join(coverageEvents(t, h), ","); got != id+":lost,"+id+":restored" {
		t.Fatalf("coverage events %s", got)
	}
	var list contract.OperatorRestorationList
	h.do("GET", "/v1/admin/targets/demo-web/operator-restorations", h.adminToken, nil).decode(t, &list)
	if len(list.Restorations) != 1 || list.Restorations[0].Coverage != "restored" {
		t.Fatalf("list %+v", list)
	}
	// Restored traffic is counted, never turned into evidence: the only
	// journal entries are the coverage changes (coverageEvents fails on
	// any other type).
	var audit contract.AuditPage
	h.do("GET", "/v1/admin/audit", h.adminToken, nil).decode(t, &audit)
	imports := 0
	for _, e := range audit.Entries {
		if e.Operation == "frontdoor_audit.import" {
			imports++
		}
	}
	if imports != 2 {
		t.Fatalf("%d import audit entries", imports)
	}

	// Lines wholly before the head, and a different history claiming to
	// be this log, are refused.
	if r := h.importAudit(log.lines[:3]); r.status != 409 || !strings.Contains(string(r.body), "send entries from 10 or 11") {
		t.Fatalf("stale chunk: %d %s", r.status, r.body)
	}
	other := *log
	other.lines, other.prev = nil, ""
	for i := 0; i < 10; i++ {
		other.add(emergency.AuditStarted, "", 0, map[string]any{"retired_through": 7})
	}
	if r := h.importAudit(other.lines[1:]); r.status != 409 || !strings.Contains(string(r.body), "differs") {
		t.Fatalf("divergent history: %d %s", r.status, r.body)
	}
	if r := h.importAudit(other.lines); r.status != 400 || !strings.Contains(string(r.body), "log_id") {
		t.Fatalf("first line under another log's id: %d %s", r.status, r.body)
	}
	// A log that restarted (the front door lost its state, kept its key)
	// is another log: reconciled from its own start.
	other.activation(emergency.NewRestorationID(), 1)
	newID := emergency.LineSHA256([]byte(other.lines[0]))
	h.importAudit(other.lines, newID).decode(t, &rec)
	if rec.LogID != newID || rec.HeadSeq != 11 || rec.FrontDoorStarts != 10 || len(rec.Restorations) != 1 || rec.Restorations[0].Coverage != "lost" {
		t.Fatalf("restarted log %+v", rec)
	}
	h.do("GET", "/v1/admin/targets/demo-web/frontdoor-audit?log_id="+h.logID, h.adminToken, nil).decode(t, &rec)
	if rec.HeadSeq != 10 || len(rec.Restorations) != 1 {
		t.Fatalf("first log by id %+v", rec)
	}
	h.do("GET", "/v1/admin/targets/demo-web/frontdoor-audit", h.adminToken, nil).decode(t, &rec)
	if rec.LogID != newID {
		t.Fatalf("latest log %s, want %s", rec.LogID, newID)
	}
}

func TestFrontDoorAuditRefusesWhatDoesNotVerify(t *testing.T) {
	log := newFDLog(t, "acme")
	id := emergency.NewRestorationID()
	log.add(emergency.AuditStarted, "", 0, map[string]any{})
	log.activation(id, 2)
	h := reconcileHarness(t, log)

	check := func(name string, lines []string, want string) {
		t.Helper()
		r := h.importAudit(lines, emergency.LineSHA256([]byte(lines[0])))
		if r.status != 400 || r.errorCode() != contract.ErrInvalidRequest || !strings.Contains(string(r.body), want) {
			t.Fatalf("%s: %d %s", name, r.status, r.body)
		}
	}
	tampered := append([]string(nil), log.lines...)
	tampered[1] = strings.Replace(tampered[1], "gateway crash loop", "routine maintenance", 1)
	check("tampered", tampered, "not authentic")
	check("reordered", []string{log.lines[1], log.lines[0]}, "verify")

	// Another front door's key, though well formed and chained.
	stranger := newFDLog(t, "acme")
	stranger.add(emergency.AuditStarted, "", 0, map[string]any{})
	check("other key", stranger.lines, "untrusted key")

	// The configured key, another installation.
	wrongInst := *log
	wrongInst.lines, wrongInst.prev, wrongInst.inst = nil, "", "other"
	wrongInst.add(emergency.AuditStarted, "", 0, map[string]any{})
	check("other installation", wrongInst.lines, "installation other")

	// A closure whose receipt is for another generation.
	bad := *log
	bad.lines = append([]string(nil), log.lines...)
	bad.add(emergency.AuditClosure, id, 2, map[string]any{"cause": "retired", "connections_closed": 0, "receipt": bad.receipt(id, 1, "retired", 0)})
	check("receipt mismatch", bad.lines, "does not match")

	// A connection of a restoration the log never opened.
	orphan := *log
	orphan.lines = append([]string(nil), log.lines...)
	orphan.connection(emergency.NewRestorationID(), 3, 1, 1)
	if r := h.importAudit(orphan.lines); r.status != 409 {
		t.Fatalf("orphan connection: %d %s", r.status, r.body)
	}
	// Nothing was applied by any refused request.
	var rec contract.FrontDoorReconciliation
	h.do("GET", "/v1/admin/targets/demo-web/frontdoor-audit", h.adminToken, nil).decode(t, &rec)
	if rec.HeadSeq != 0 || len(rec.Restorations) != 0 {
		t.Fatalf("refused imports changed state: %+v", rec)
	}
	// Expiry while the front door was stopped closes it with that cause.
	log.add(emergency.AuditStarted, "", 0, map[string]any{})
	log.add(emergency.AuditClosure, id, 2, map[string]any{"cause": "expired", "connections_closed": 0, "receipt": log.receipt(id, 2, "expired", 0), "expired_while_stopped": true})
	h.importAudit(log.lines).decode(t, &rec)
	if len(rec.Restorations) != 1 || rec.Restorations[0].Coverage != "restored" || !rec.Restorations[0].Closure.ExpiredWhileStopped || rec.Restorations[0].RetiredAt != nil {
		t.Fatalf("expired while stopped: %+v", rec.Restorations)
	}
}
