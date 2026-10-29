package frontdoor

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/drost-ai/sentry/internal/emergency"
	"github.com/drost-ai/sentry/internal/version"
)

type controlServer struct {
	srv *http.Server
	ln  net.Listener
}

func (c *controlServer) close() {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	c.srv.Shutdown(ctx)
}

// ControlAddr returns the bound control listener address.
func (s *Server) ControlAddr() net.Addr { return s.control.ln.Addr() }

func (s *Server) startControl() error {
	ln, err := net.Listen("tcp", s.cfg.ControlListen)
	if err != nil {
		return fmt.Errorf("control listener: %w", err)
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /v1/status", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, s.Status(r.Context(), r.URL.Query().Get("probe") == "1"))
	})
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
	})
	mux.HandleFunc("POST /v1/activations", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Activation string `json:"activation"`
		}
		if !readJSON(w, r, &req) {
			return
		}
		a, err := s.Activate(r.Context(), req.Activation)
		if err != nil {
			writeErr(w, err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"restoration_id": a.RestorationID, "generation": a.Generation, "expires_at": a.ExpiresAt, "status": s.Status(r.Context(), false)})
	})
	mux.HandleFunc("POST /v1/retirements", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Retirement string `json:"retirement"`
		}
		if !readJSON(w, r, &req) {
			return
		}
		receipt, err := s.Retire(req.Retirement)
		if err != nil {
			writeErr(w, err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"receipt": receipt, "status": s.Status(r.Context(), false)})
	})
	mux.HandleFunc("GET /v1/receipts/{id}", func(w http.ResponseWriter, r *http.Request) {
		// Only a committed closure is published; one held in memory while
		// its writes are retried is pending, as the retirement itself.
		s.mu.Lock()
		receipt, ok := s.committed.Receipts[r.PathValue("id")]
		_, pending := s.state.Receipts[r.PathValue("id")]
		s.mu.Unlock()
		switch {
		case ok:
			writeJSON(w, http.StatusOK, map[string]string{"receipt": receipt})
		case pending:
			writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "pending", "message": "the closure is not yet durable on this front door; repeat the retirement once the state directory is writable"})
		default:
			writeJSON(w, http.StatusNotFound, map[string]string{"error": "not_found"})
		}
	})
	mux.HandleFunc("GET /v1/audit", func(w http.ResponseWriter, r *http.Request) {
		after, _ := strconv.ParseUint(r.URL.Query().Get("after_seq"), 10, 64)
		limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
		if limit <= 0 || limit > 1000 {
			limit = 1000
		}
		s.audit.flush()
		// One published boundary per request, taken under the state lock:
		// the committed head while a change is unwritten, the current head
		// otherwise. The scan and every field of the answer come from it,
		// so entries appended meanwhile wait for the next request.
		s.mu.Lock()
		head, headHash, pending := s.publishedAuditLocked()
		s.mu.Unlock()
		lines, last, err := readAudit(s.auditPath, after, limit, head)
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
			return
		}
		// Lines are served as strings so the bytes the hash chain covers
		// reach the reader unchanged.
		out := make([]string, len(lines))
		for i, l := range lines {
			out[i] = string(l)
		}
		writeJSON(w, http.StatusOK, map[string]any{"lines": out, "last_seq": last, "head_seq": head, "head_sha256": headHash, "state_pending": pending})
	})
	mux.HandleFunc("GET /metrics", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain; version=0.0.4")
		s.writeMetrics(w)
	})
	s.control = &controlServer{ln: ln, srv: &http.Server{Handler: mux, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 10 * time.Second, WriteTimeout: 30 * time.Second}}
	s.wg.Add(1)
	go func() {
		defer s.wg.Done()
		s.control.srv.Serve(ln)
	}()
	return nil
}

func readJSON(w http.ResponseWriter, r *http.Request, v any) bool {
	dec := json.NewDecoder(io.LimitReader(r.Body, 8192))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_request", "message": err.Error()})
		return false
	}
	return true
}

func writeErr(w http.ResponseWriter, err error) {
	code, kind := http.StatusInternalServerError, "internal"
	switch {
	case errors.Is(err, ErrRefused):
		code, kind = http.StatusForbidden, "refused"
	case errors.Is(err, ErrConflict):
		code, kind = http.StatusConflict, "conflict"
	case errors.Is(err, ErrPending):
		code, kind = http.StatusServiceUnavailable, "pending"
	}
	writeJSON(w, code, map[string]string{"error": kind, "message": err.Error()})
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(code)
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	enc.Encode(v)
}

// Status is the front door's status document. It holds no secret: keys
// appear only as public key documents and identifiers.
type Status struct {
	Format         string              `json:"format"`
	Version        string              `json:"version"`
	Installation   string              `json:"installation"`
	Target         string              `json:"target"`
	Mode           string              `json:"mode"`
	Active         *ActiveStatus       `json:"active,omitempty"`
	RetiredThrough uint64              `json:"retired_through"`
	ReceiptKey     emergency.PublicKey `json:"receipt_key"`
	Gateways       []GatewayStatus     `json:"gateways"`
	Destination    DestinationStatus   `json:"destination"`
	Counters       map[string]int64    `json:"counters"`
	AuditHeadSeq   uint64              `json:"audit_head_seq"`
	AuditHeadHash  string              `json:"audit_head_sha256"`
	AuditErrors    int64               `json:"audit_errors"`
	// StatePending: restoration state or lifecycle audit entries are held
	// in memory because writing them failed; they are retried each second.
	// RetiredThrough and the audit head are the committed ones then, and
	// RetiredThroughPending the generation retired in memory.
	StatePending          bool   `json:"state_pending,omitempty"`
	RetiredThroughPending uint64 `json:"retired_through_pending,omitempty"`
}

// ActiveStatus describes an open restoration.
type ActiveStatus struct {
	RestorationID string    `json:"restoration_id"`
	Generation    uint64    `json:"generation"`
	Destination   string    `json:"destination"`
	ExpiresAt     time.Time `json:"expires_at"`
	Connections   int       `json:"connections"`
	OperatorKeyID string    `json:"operator_key_id"`
}

// GatewayStatus is one gateway backend as the front door last saw it.
type GatewayStatus struct {
	Name        string `json:"name"`
	Addr        string `json:"addr"`
	Weight      int    `json:"weight"`
	Connections int64  `json:"connections_total"`
	// Down is true from a failed dial until a later dial succeeds.
	Down      bool   `json:"down"`
	LastError string `json:"last_error,omitempty"`
}

// DestinationStatus is the restoration destination; with a probe it shows
// the certificate it presents and whether its client authentication holds.
type DestinationStatus struct {
	ID         string `json:"id"`
	Addr       string `json:"addr"`
	ClientAuth string `json:"client_auth"`
	CertSHA256 string `json:"observed_cert_sha256,omitempty"`
	ProbeError string `json:"probe_error,omitempty"`
}

// Status reports the current state; probe also checks the destination.
func (s *Server) Status(ctx context.Context, probe bool) Status {
	st := Status{Format: StatusFormat, Version: version.Version, Installation: s.cfg.Installation, Target: s.cfg.Target, Mode: "sentry", ReceiptKey: s.signer.Public()}
	s.mu.Lock()
	if a := s.active; a != nil {
		st.Mode = "restoration"
		st.Active = &ActiveStatus{RestorationID: a.RestorationID, Generation: a.Generation, Destination: a.Destination, ExpiresAt: a.ExpiresAt, Connections: len(s.conns), OperatorKeyID: a.KeyID}
	}
	st.RetiredThrough = s.committed.RetiredThrough
	if s.state.RetiredThrough > s.committed.RetiredThrough {
		st.RetiredThroughPending = s.state.RetiredThrough
	}
	st.StatePending = s.pendingLocked()
	// The audit head is sampled with the rest of the committed state.
	st.AuditHeadSeq, st.AuditHeadHash, _ = s.publishedAuditLocked()
	now := time.Now()
	for _, b := range s.backends {
		st.Gateways = append(st.Gateways, GatewayStatus{Name: b.Name, Addr: b.Addr, Weight: b.Weight, Connections: b.conns.Load(), Down: b.failing || now.Before(b.downUntil), LastError: b.lastError})
	}
	s.mu.Unlock()
	d := s.cfg.Destination
	st.Destination = DestinationStatus{ID: d.ID, Addr: d.Addr, ClientAuth: d.ClientAuth}
	if probe {
		fp, err := ProbeDestination(ctx, d.Addr, d.ClientAuth, s.dialTimeout())
		st.Destination.CertSHA256 = fp
		if err != nil {
			st.Destination.ProbeError = err.Error()
		}
	}
	st.Counters = s.counters()
	_, _, st.AuditErrors = s.audit.position()
	return st
}

// publishedAuditLocked is the audit head published now: while a change is
// not yet written, the head before it began; otherwise the current head.
// pending says which.
func (s *Server) publishedAuditLocked() (seq uint64, hash string, pending bool) {
	if s.holding {
		return s.holdSeq, s.holdHash, true
	}
	seq, hash, _ = s.audit.position()
	return seq, hash, false
}

func (s *Server) counters() map[string]int64 {
	return map[string]int64{
		"accepted":             s.Stats.Accepted.Load(),
		"to_gateway":           s.Stats.ToGateway.Load(),
		"to_restoration":       s.Stats.ToRestoration.Load(),
		"unavailable":          s.Stats.Unavailable.Load(),
		"held_retries":         s.Stats.Held.Load(),
		"capacity_refused":     s.Stats.CapacityRefused.Load(),
		"activations_refused":  s.Stats.ActivationsRefused.Load(),
		"retirements_refused":  s.Stats.RetirementsRefused.Load(),
		"state_errors":         s.Stats.StateErrors.Load(),
		"restorations_opened":  s.Stats.RestorationsOpened.Load(),
		"restorations_closed":  s.Stats.RestorationsClosed.Load(),
		"connections_closed":   s.Stats.ConnectionsClosedAt.Load(),
		"unrecorded_conn_logs": s.Stats.UnrecordedConnections.Load(),
	}
}

// writeMetrics writes Prometheus text metrics with bounded labels (gateway
// names come from the configuration only).
func (s *Server) writeMetrics(w io.Writer) {
	var b strings.Builder
	counters := s.counters()
	names := make([]string, 0, len(counters))
	for k := range counters {
		names = append(names, k)
	}
	sort.Strings(names)
	for _, k := range names {
		fmt.Fprintf(&b, "# TYPE sentry_frontdoor_%s_total counter\nsentry_frontdoor_%s_total %d\n", k, k, counters[k])
	}
	s.mu.Lock()
	open := 0
	if s.active != nil {
		open = 1
	}
	fmt.Fprintf(&b, "# TYPE sentry_frontdoor_restoration_open gauge\nsentry_frontdoor_restoration_open %d\n", open)
	fmt.Fprintf(&b, "# TYPE sentry_frontdoor_restoration_connections gauge\nsentry_frontdoor_restoration_connections %d\n", len(s.conns))
	fmt.Fprintf(&b, "# TYPE sentry_frontdoor_retired_generation gauge\nsentry_frontdoor_retired_generation %d\n", s.committed.RetiredThrough)
	fmt.Fprintf(&b, "# TYPE sentry_frontdoor_gateway_connections_total counter\n")
	for _, g := range s.backends {
		fmt.Fprintf(&b, "sentry_frontdoor_gateway_connections_total{gateway=%q} %d\n", g.Name, g.conns.Load())
	}
	s.mu.Unlock()
	io.WriteString(w, b.String())
}
