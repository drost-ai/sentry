package frontdoor

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"time"

	"github.com/drost-ai/sentry/internal/emergency"
	"github.com/drost-ai/sentry/internal/gateway/listener"
)

// Errors returned to the control API.
var (
	ErrRefused  = errors.New("refused")
	ErrConflict = errors.New("conflict")
	// ErrPending: the restoration is closed on the running front door, but
	// its retirement is not yet on disk; the same retirement, repeated,
	// returns the receipt once it is.
	ErrPending = errors.New("pending")
)

// Server is a running front door.
type Server struct {
	cfg       *Config
	log       *slog.Logger
	operators *emergency.Verifier
	signer    *emergency.Signer
	audit     *auditLog
	statePath string
	auditPath string

	mu    sync.Mutex
	state persisted
	// stateDirty: state holds changes the state file does not have yet;
	// backlog: lifecycle audit entries not yet written. Both are retried
	// every second and before a retirement is acknowledged.
	stateDirty bool
	backlog    []lifecycleEntry
	// committed is the state as last written to the state file (at start:
	// as read, with what the audit log already recorded). Receipts, the
	// retired generation and the audit head are published from it, so a
	// closure held only in memory is never presented as committed.
	// While a change is not yet written (holding), the audit export stops
	// at holdSeq, the head before the change began.
	committed persisted
	holding   bool
	holdSeq   uint64
	holdHash  string
	active    *emergency.Activation
	expiry    *time.Timer
	conns     map[net.Conn]uint64 // established restoration connections -> generation
	backends  []*backend

	clientsMu sync.Mutex
	clients   map[net.Conn]struct{} // every open client connection, closed at shutdown

	listeners []net.Listener
	control   *controlServer
	wg        sync.WaitGroup
	done      chan struct{}
	sem       chan struct{}

	auditBudget atomic.Int64
	// dropsMu guards drops: restored connections beyond the recording
	// budget, counted per restoration generation, and unrouted:
	// connections closed because no route was reachable.
	dropsMu  sync.Mutex
	drops    map[dropKey]int64
	unrouted int64
	lastErr  string

	Stats Stats
}

type dropKey struct {
	id  string
	gen uint64
}

type lifecycleEntry struct {
	kind   string
	id     string
	gen    uint64
	detail map[string]any
}

// Stats are the front door's counters.
type Stats struct {
	Accepted            atomic.Int64
	ToGateway           atomic.Int64
	ToRestoration       atomic.Int64
	Unavailable         atomic.Int64
	Held                atomic.Int64 // hold retries while no route was reachable
	CapacityRefused     atomic.Int64
	ActivationsRefused  atomic.Int64
	RetirementsRefused  atomic.Int64
	StateErrors         atomic.Int64
	RestorationsOpened  atomic.Int64
	RestorationsClosed  atomic.Int64
	ConnectionsClosedAt atomic.Int64
	// UnrecordedConnections are restored connections beyond the per-second
	// recording budget, counted in summaries instead of itemized.
	UnrecordedConnections atomic.Int64
}

type backend struct {
	Backend
	current   int
	downUntil time.Time
	lastError string
	// failing is true from a failed dial until the next successful one.
	failing bool
	conns   atomic.Int64
}

// New loads keys and state and prepares a front door; Start opens its
// listeners.
func New(cfg *Config, log *slog.Logger) (*Server, error) {
	if log == nil {
		log = slog.New(slog.NewTextHandler(io.Discard, nil))
	}
	var keys []emergency.PublicKey
	for _, f := range cfg.OperatorKeyFiles {
		k, err := emergency.LoadPublicKey(cfg.Path(f))
		if err != nil {
			return nil, fmt.Errorf("operator key: %w", err)
		}
		keys = append(keys, k)
	}
	operators, err := emergency.NewVerifier(emergency.RoleOperator, keys...)
	if err != nil {
		return nil, fmt.Errorf("operator keys: %w", err)
	}
	signer, err := emergency.LoadKey(emergency.RoleFrontDoor, cfg.Path(cfg.ReceiptKeyFile))
	if err != nil {
		return nil, fmt.Errorf("receipt key: %w", err)
	}
	stateDir := cfg.Path(cfg.StateDir)
	if err := os.MkdirAll(stateDir, 0o700); err != nil {
		return nil, err
	}
	s := &Server{cfg: cfg, log: log, operators: operators, signer: signer,
		statePath: filepath.Join(stateDir, "state.json"), auditPath: filepath.Join(stateDir, "audit.jsonl"),
		conns: map[net.Conn]uint64{}, clients: map[net.Conn]struct{}{}, done: make(chan struct{}), sem: make(chan struct{}, cfg.maxConnections())}
	if s.state, err = loadState(s.statePath); err != nil {
		return nil, err
	}
	if s.audit, err = openAudit(s.auditPath, signer, cfg.Installation, cfg.Target); err != nil {
		return nil, err
	}
	s.reconcileAudit()
	// What the state file and the audit log held at start is committed:
	// a restart reconstructs it from them every time.
	s.committed = s.state.clone()
	s.setBackends(cfg.Gateways)
	return s, nil
}

// reconcileAudit brings the state up to the retirements and closures the
// audit log recorded but a failed state write lost: their generations stay
// retired and their receipts are served again. The state file is
// rewritten at start.
func (s *Server) reconcileAudit() {
	m := s.audit.marks
	if m.retiredThrough > s.state.RetiredThrough {
		for id, c := range m.closures {
			if c.generation > s.state.RetiredThrough && c.receipt != "" {
				s.state.markUsed(id)
				s.state.addReceipt(id, c.receipt)
			}
		}
		s.state.RetiredThrough = m.retiredThrough
		s.stateDirty = true
	}
}

// Signer returns the front door's receipt key (its public half is what the
// platform and the operator verify receipts and audit entries with).
func (s *Server) Signer() *emergency.Signer { return s.signer }

func (s *Server) setBackends(gws []Backend) {
	s.mu.Lock()
	defer s.mu.Unlock()
	prev := map[string]*backend{}
	for _, b := range s.backends {
		prev[b.Name] = b
	}
	s.backends = nil
	for _, g := range gws {
		nb := &backend{Backend: g}
		if p := prev[g.Name]; p != nil {
			nb.conns.Store(p.conns.Load())
		}
		s.backends = append(s.backends, nb)
	}
}

// Start resumes persisted state, records the start and opens the client
// and control listeners.
func (s *Server) Start() error {
	detail := map[string]any{"retired_through": s.state.RetiredThrough, "receipt_key_id": s.signer.KeyID}
	if s.audit.recovery != "" {
		detail["audit_recovery"] = s.audit.recovery
	}
	if err := s.audit.append(emergency.AuditStarted, "", 0, detail, true); err != nil {
		return fmt.Errorf("audit log: %w", err)
	}
	if err := s.resume(); err != nil {
		return err
	}
	for _, lc := range s.cfg.Listeners {
		ln, err := net.Listen("tcp", lc.Listen)
		if err != nil {
			s.Close()
			return fmt.Errorf("listener %s: %w", lc.ID, err)
		}
		s.listeners = append(s.listeners, ln)
		s.wg.Add(1)
		go s.serve(ln)
	}
	if err := s.startControl(); err != nil {
		s.Close()
		return err
	}
	s.wg.Add(2)
	go s.flushLoop()
	go s.auditRefillLoop()
	return nil
}

// resume re-arms a persisted activation or closes it as expired. An
// activation resumes only if the audit log holds its acceptance and no
// retirement or closure of its generation.
func (s *Server) resume() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	defer func() {
		if err := s.durableLocked(); err != nil {
			s.log.Error("front door state not written at start; retrying", "error", err)
		}
	}()
	if s.state.Active == "" {
		return nil
	}
	var a emergency.Activation
	if err := s.operators.Open(emergency.ActivationPrefix, s.state.Active, &a); err != nil {
		// The operator key changed under a persisted activation: the path
		// stays closed and its generation retired.
		s.state.Active = ""
		return s.saveLocked()
	}
	switch {
	case a.Generation <= s.state.RetiredThrough:
		// Retired before the stop, but the state write failed: it stays
		// closed. Without a recorded closure, the closure is recorded now.
		if _, ok := s.state.Receipts[a.RestorationID]; ok {
			s.markChangeLocked()
			s.state.Active = ""
			s.stateDirty = true
			return nil
		}
		s.active = &a
		s.closeLocked(emergency.CauseRetired, map[string]any{"recovered_at_start": true})
		return nil
	case s.audit.marks.accepted[a.RestorationID] != a.Generation:
		// Its acceptance never reached the audit log, so the activation was
		// refused and the path never opened: it stays closed.
		s.markChangeLocked()
		s.state.Active = ""
		s.state.RetiredThrough = max(s.state.RetiredThrough, a.Generation)
		s.stateDirty = true
		s.lifecycleLocked(emergency.AuditActivationRefused, a.RestorationID, a.Generation,
			map[string]any{"reason": "activation not recorded in the audit log; the path stays closed", "at_start": true})
		return nil
	}
	if !time.Now().Before(a.ExpiresAt) {
		s.active = &a
		s.closeLocked(emergency.CauseExpired, map[string]any{"expired_while_stopped": true, "expired_at": a.ExpiresAt})
		return nil
	}
	s.active = &a
	s.armExpiryLocked()
	s.log.Warn("restoration path resumed after restart", "restoration_id", a.RestorationID, "generation", a.Generation, "expires_at", a.ExpiresAt)
	return nil
}

// lifecycleLocked appends a restoration lifecycle entry, synced. One that
// cannot be written is kept, in order, and retried before the next
// retirement is acknowledged.
func (s *Server) lifecycleLocked(kind, id string, gen uint64, detail map[string]any) {
	if len(s.backlog) == 0 {
		if s.audit.append(kind, id, gen, detail, true) == nil {
			return
		}
		s.Stats.StateErrors.Add(1)
	}
	if detail == nil {
		detail = map[string]any{}
	}
	detail["occurred_at"] = time.Now().UTC()
	s.backlog = append(s.backlog, lifecycleEntry{kind, id, gen, detail})
}

// durableLocked writes what is held only in memory: lifecycle audit
// entries first, then the state file. Nil means both are on disk.
func (s *Server) durableLocked() error {
	for len(s.backlog) > 0 {
		e := s.backlog[0]
		if err := s.audit.append(e.kind, e.id, e.gen, e.detail, true); err != nil {
			s.Stats.StateErrors.Add(1)
			return fmt.Errorf("audit log: %w", err)
		}
		s.backlog = s.backlog[1:]
	}
	if s.stateDirty {
		if err := writeState(s.statePath, s.state); err != nil {
			s.Stats.StateErrors.Add(1)
			return fmt.Errorf("state file: %w", err)
		}
		s.stateDirty = false
	}
	s.committed, s.holding = s.state.clone(), false
	return nil
}

// markChangeLocked starts a change of the restoration state: until it is
// written (durableLocked), the audit export and status stop at the
// current audit head.
func (s *Server) markChangeLocked() {
	if !s.holding {
		s.holding = true
		s.holdSeq, s.holdHash, _ = s.audit.position()
	}
}

// pendingLocked reports whether anything is held only in memory.
func (s *Server) pendingLocked() bool { return s.stateDirty || len(s.backlog) > 0 }

// Close stops the listeners and the control API. Established connections
// end with the process.
func (s *Server) Close() error {
	select {
	case <-s.done:
		return nil
	default:
	}
	close(s.done)
	for _, ln := range s.listeners {
		ln.Close()
	}
	if s.control != nil {
		s.control.close()
	}
	s.mu.Lock()
	if s.expiry != nil {
		s.expiry.Stop()
	}
	for c := range s.conns {
		c.Close()
	}
	s.mu.Unlock()
	s.clientsMu.Lock()
	for c := range s.clients {
		c.Close()
	}
	s.clientsMu.Unlock()
	s.wg.Wait()
	return s.audit.close()
}

// ListenerAddrs returns the bound client listener addresses.
func (s *Server) ListenerAddrs() []net.Addr {
	var out []net.Addr
	for _, ln := range s.listeners {
		out = append(out, ln.Addr())
	}
	return out
}

func (s *Server) flushLoop() {
	defer s.wg.Done()
	t := time.NewTicker(time.Second)
	defer t.Stop()
	for {
		select {
		case <-s.done:
			return
		case <-t.C:
			s.audit.flush()
			s.mu.Lock()
			if s.pendingLocked() {
				if err := s.durableLocked(); err == nil {
					s.log.Warn("front door restoration state written after an earlier failure")
				}
			}
			s.mu.Unlock()
		}
	}
}

// auditRefillLoop refills the per-second connection audit budget and
// records how many restored connections were only counted, and how many
// client connections were closed for want of any route.
func (s *Server) auditRefillLoop() {
	defer s.wg.Done()
	s.auditBudget.Store(int64(s.cfg.connAuditPerSecond()))
	t := time.NewTicker(time.Second)
	defer t.Stop()
	var summarized time.Time
	for {
		select {
		case <-s.done:
			s.summarize(true)
			return
		case now := <-t.C:
			s.auditBudget.Store(int64(s.cfg.connAuditPerSecond()))
			if now.Sub(summarized) >= 10*time.Second {
				s.summarize(false)
				summarized = now
			}
		}
	}
}

// summarize appends the counted-only connections of each restoration and
// the connections closed without a route since the last summary.
func (s *Server) summarize(sync bool) {
	s.dropsMu.Lock()
	drops, unrouted, lastErr := s.drops, s.unrouted, s.lastErr
	s.drops, s.unrouted, s.lastErr = nil, 0, ""
	s.dropsMu.Unlock()
	for k, n := range drops {
		s.audit.append(emergency.AuditConnectionsSummary, k.id, k.gen, map[string]any{"unrecorded_connections": n}, sync)
	}
	if unrouted > 0 {
		// Not captured and not served: no gateway (and no open
		// restoration) took these connections.
		s.audit.append(emergency.AuditRouteUnavailable, "", 0, map[string]any{"connections_closed": unrouted, "last_error": lastErr}, sync)
	}
}

// countUnrouted counts a client connection closed without a route;
// errText says why (empty: the failing gateways' last dial errors).
func (s *Server) countUnrouted(errText string) {
	s.Stats.Unavailable.Add(1)
	if errText == "" {
		s.mu.Lock()
		for _, b := range s.backends {
			if b.failing && b.lastError != "" {
				errText = b.Name + ": " + b.lastError
			}
		}
		s.mu.Unlock()
	}
	s.dropsMu.Lock()
	s.unrouted++
	if errText != "" {
		s.lastErr = errText
	}
	s.dropsMu.Unlock()
}

func (s *Server) dialTimeout() time.Duration {
	if s.cfg.DialTimeoutMS == 0 {
		return 2 * time.Second
	}
	return time.Duration(s.cfg.DialTimeoutMS) * time.Millisecond
}

func (s *Server) serve(ln net.Listener) {
	defer s.wg.Done()
	for {
		c, err := ln.Accept()
		if err != nil {
			select {
			case <-s.done:
				return
			default:
			}
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				continue
			}
			if errors.Is(err, net.ErrClosed) {
				return
			}
			time.Sleep(50 * time.Millisecond)
			continue
		}
		s.Stats.Accepted.Add(1)
		select {
		case s.sem <- struct{}{}:
		default:
			s.Stats.CapacityRefused.Add(1)
			c.Close()
			continue
		}
		s.clientsMu.Lock()
		s.clients[c] = struct{}{}
		s.clientsMu.Unlock()
		s.wg.Add(1)
		go func() {
			defer s.wg.Done()
			defer func() { <-s.sem }()
			defer func() {
				s.clientsMu.Lock()
				delete(s.clients, c)
				s.clientsMu.Unlock()
			}()
			s.handle(c)
		}()
	}
}

// handle routes one client connection: to the restoration destination
// while an activation is open, otherwise to a gateway with a PROXY v2
// header. With no reachable route the connection is closed: the front door
// speaks no HTTP or TLS.
func (s *Server) handle(client net.Conn) {
	defer client.Close()
	src, _ := netip.ParseAddrPort(client.RemoteAddr().String())
	dst, _ := netip.ParseAddrPort(client.LocalAddr().String())
	header := listener.EncodeProxyV2(netip.AddrPortFrom(src.Addr().Unmap(), src.Port()), netip.AddrPortFrom(dst.Addr().Unmap(), dst.Port()))
	deadline := time.Now().Add(s.cfg.hold())
	for {
		s.mu.Lock()
		active := s.active
		s.mu.Unlock()
		if active != nil && time.Now().Before(active.ExpiresAt) {
			s.handleRestoration(client, active)
			return
		}
		tried := map[*backend]bool{}
		for {
			b := s.pick(tried)
			if b == nil {
				break
			}
			tried[b] = true
			up, err := net.DialTimeout("tcp", b.Addr, s.dialTimeout())
			if err != nil {
				s.markDown(b, err)
				continue
			}
			if _, err := up.Write(header); err != nil {
				up.Close()
				s.markDown(b, err)
				continue
			}
			b.conns.Add(1)
			s.mu.Lock()
			b.failing = false
			s.mu.Unlock()
			s.Stats.ToGateway.Add(1)
			splice(client, up)
			return
		}
		// No route now: hold the connection (no byte has been read or
		// written) until a gateway or an operator-opened restoration path
		// is reachable, or the hold time ends.
		if !time.Now().Before(deadline) {
			break
		}
		select {
		case <-s.done:
			return
		case <-time.After(250 * time.Millisecond):
		}
		s.Stats.Held.Add(1)
	}
	s.countUnrouted("")
}

func (s *Server) handleRestoration(client net.Conn, a *emergency.Activation) {
	up, err := net.DialTimeout("tcp", s.cfg.Destination.Addr, s.dialTimeout())
	if err != nil {
		s.countUnrouted("restoration destination: " + err.Error())
		return
	}
	// The connection lives only under this activation: it is registered
	// before any byte moves, and closing the path closes it.
	s.mu.Lock()
	open := s.active != nil && s.active.Generation == a.Generation
	if open {
		s.conns[client] = a.Generation
	}
	s.mu.Unlock()
	if !open {
		up.Close()
		s.Stats.Unavailable.Add(1)
		return
	}
	s.Stats.ToRestoration.Add(1)
	started := time.Now().UTC()
	in, out := splice(client, up)
	s.mu.Lock()
	delete(s.conns, client)
	s.mu.Unlock()
	// Observation keeps the signed restoration lifecycle and connection
	// counts without writing a per-client record.
	if s.cfg.Activation != ActivationObserving && s.auditBudget.Add(-1) >= 0 {
		src, _ := netip.ParseAddrPort(client.RemoteAddr().String())
		s.audit.append(emergency.AuditConnection, a.RestorationID, a.Generation, map[string]any{
			"client_ip": src.Addr().Unmap().String(), "client_port": src.Port(), "started_at": started, "ended_at": time.Now().UTC(),
			"bytes_from_client": in, "bytes_to_client": out, "captured_by_sentry": false}, false)
	} else {
		s.dropsMu.Lock()
		if s.drops == nil {
			s.drops = map[dropKey]int64{}
		}
		s.drops[dropKey{a.RestorationID, a.Generation}]++
		s.dropsMu.Unlock()
		s.Stats.UnrecordedConnections.Add(1)
	}
}

// pick returns the next gateway by smooth weighted round robin, skipping
// tried and recently failed ones.
func (s *Server) pick(tried map[*backend]bool) *backend {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now()
	total := 0
	var best *backend
	for _, b := range s.backends {
		if b.Weight <= 0 || tried[b] || now.Before(b.downUntil) {
			continue
		}
		b.current += b.Weight
		total += b.Weight
		if best == nil || b.current > best.current {
			best = b
		}
	}
	if best != nil {
		best.current -= total
	}
	return best
}

func (s *Server) markDown(b *backend, err error) {
	s.mu.Lock()
	b.downUntil = time.Now().Add(time.Second)
	b.lastError = err.Error()
	b.failing = true
	s.mu.Unlock()
}

// splice copies both directions until both end and returns the bytes
// copied from a to b and from b to a.
func splice(a, b net.Conn) (int64, int64) {
	defer b.Close()
	var ab, ba int64
	var wg sync.WaitGroup
	wg.Add(2)
	cp := func(dst, src net.Conn, n *int64) {
		defer wg.Done()
		*n, _ = io.Copy(dst, src)
		if cw, ok := dst.(interface{ CloseWrite() error }); ok {
			cw.CloseWrite()
		} else {
			dst.Close()
		}
	}
	go cp(b, a, &ab)
	go cp(a, b, &ba)
	wg.Wait()
	return ab, ba
}

// Activate opens the restoration path under an operator activation. The
// same activation again is accepted without change; any other while one
// is open is a conflict.
func (s *Server) Activate(ctx context.Context, token string) (*emergency.Activation, error) {
	var a emergency.Activation
	refuse := func(err error) (*emergency.Activation, error) {
		s.Stats.ActivationsRefused.Add(1)
		s.audit.append(emergency.AuditActivationRefused, a.RestorationID, a.Generation, map[string]any{"reason": err.Error()}, true)
		return nil, fmt.Errorf("%w: %v", ErrRefused, err)
	}
	if err := s.operators.Open(emergency.ActivationPrefix, token, &a); err != nil {
		return refuse(err)
	}
	if err := a.Validate(); err != nil {
		return refuse(err)
	}
	d := s.cfg.Destination
	switch {
	case a.Installation != s.cfg.Installation || a.Target != s.cfg.Target:
		return refuse(errors.New("activation is for another installation or target"))
	case a.Destination != d.ID:
		return refuse(fmt.Errorf("activation names destination %q, this front door's is %q", a.Destination, d.ID))
	case a.ClientAuth != d.ClientAuth:
		return refuse(fmt.Errorf("activation requires client_auth %s, the destination is configured for %s", a.ClientAuth, d.ClientAuth))
	case d.CertSHA256 != "" && a.CertSHA256 != d.CertSHA256:
		return refuse(errors.New("activation binds a certificate other than the configured destination certificate"))
	case !time.Now().Before(a.ExpiresAt):
		return refuse(errors.New("activation expired"))
	}
	s.mu.Lock()
	if s.active != nil {
		same := s.active.RestorationID == a.RestorationID && s.active.Generation == a.Generation
		cur := *s.active
		s.mu.Unlock()
		if same {
			return &cur, nil
		}
		s.Stats.ActivationsRefused.Add(1)
		return nil, fmt.Errorf("%w: restoration %s generation %d is open; end it first", ErrConflict, cur.RestorationID, cur.Generation)
	}
	switch {
	case a.Generation <= s.state.RetiredThrough:
		s.mu.Unlock()
		return refuse(fmt.Errorf("generation %d is at or below the retired generation %d", a.Generation, s.state.RetiredThrough))
	case s.state.used(a.RestorationID):
		s.mu.Unlock()
		return refuse(errors.New("restoration_id was already used here"))
	}
	s.mu.Unlock()
	// The destination must present the bound certificate and enforce the
	// declared client authentication before any client is sent there.
	observed, err := ProbeDestination(ctx, d.Addr, d.ClientAuth, s.dialTimeout())
	if err != nil {
		return refuse(fmt.Errorf("restoration destination check: %w", err))
	}
	if observed != a.CertSHA256 {
		return refuse(fmt.Errorf("restoration destination presents certificate %s, the activation binds %s", observed[:16], a.CertSHA256[:16]))
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.active != nil || a.Generation <= s.state.RetiredThrough || s.state.used(a.RestorationID) {
		s.Stats.ActivationsRefused.Add(1)
		return nil, fmt.Errorf("%w: the restoration state changed during the destination check", ErrConflict)
	}
	// Lifecycle entries that could not be written come first.
	if err := s.durableLocked(); err != nil {
		return nil, fmt.Errorf("earlier restoration state not yet written (path stays closed): %w", err)
	}
	next := s.state
	next.Active = token
	next.UsedIDs = append([]string(nil), s.state.UsedIDs...)
	next.markUsed(a.RestorationID)
	if err := writeState(s.statePath, next); err != nil {
		s.Stats.StateErrors.Add(1)
		return nil, fmt.Errorf("persist activation (path stays closed): %w", err)
	}
	s.committed = next.clone()
	if err := s.audit.append(emergency.AuditActivationAccepted, a.RestorationID, a.Generation, map[string]any{
		"destination": a.Destination, "client_auth": a.ClientAuth, "cert_sha256": a.CertSHA256, "reason": a.Reason,
		"issued_at": a.IssuedAt, "expires_at": a.ExpiresAt, "operator_key_id": a.KeyID}, true); err != nil {
		// Without its acceptance in the audit log a restart does not
		// resume it either, even if this rewrite fails.
		s.markChangeLocked()
		s.state = next
		s.state.Active = ""
		s.stateDirty = true
		s.durableLocked()
		s.Stats.StateErrors.Add(1)
		return nil, fmt.Errorf("audit activation (path stays closed): %w", err)
	}
	s.state = next
	s.active = &a
	s.armExpiryLocked()
	s.Stats.RestorationsOpened.Add(1)
	s.log.Warn("restoration path open: new connections bypass Sentry capture and enforcement", "restoration_id", a.RestorationID, "generation", a.Generation, "expires_at", a.ExpiresAt)
	cur := a
	return &cur, nil
}

func (s *Server) armExpiryLocked() {
	if s.expiry != nil {
		s.expiry.Stop()
	}
	gen := s.active.Generation
	s.expiry = time.AfterFunc(time.Until(s.active.ExpiresAt), func() {
		s.mu.Lock()
		defer s.mu.Unlock()
		if s.active != nil && s.active.Generation == gen {
			s.closeLocked(emergency.CauseExpired, nil)
		}
	})
}

// Retire enforces an operator retirement: the generation and every older
// one can no longer activate, an open restoration at or below it closes
// with its connections, and the closure receipt is returned (the same
// receipt for a repeated retirement). The receipt is returned only once
// the retirement is on disk: its audit entries, then the state file the
// front door restarts from. Until then the path stays closed here and the
// result is ErrPending; a restart in between keeps it closed from the
// audit entries, or, if those were not written either, resumes it (the
// retirement was never acknowledged).
func (s *Server) Retire(token string) (string, error) {
	var r emergency.Retirement
	refuse := func(err error) (string, error) {
		s.Stats.RetirementsRefused.Add(1)
		s.audit.append(emergency.AuditRetirementRefused, r.RestorationID, r.Generation, map[string]any{"reason": err.Error()}, true)
		return "", fmt.Errorf("%w: %v", ErrRefused, err)
	}
	if err := s.operators.Open(emergency.RetirementPrefix, token, &r); err != nil {
		return refuse(err)
	}
	if err := r.Validate(); err != nil {
		return refuse(err)
	}
	if r.Installation != s.cfg.Installation || r.Target != s.cfg.Target {
		return refuse(errors.New("retirement is for another installation or target"))
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.active != nil && s.active.Generation <= r.Generation {
		if s.active.RestorationID != r.RestorationID && s.active.Generation == r.Generation {
			s.Stats.RetirementsRefused.Add(1)
			return "", fmt.Errorf("%w: retirement names generation %d with another restoration", ErrRefused, r.Generation)
		}
		s.markChangeLocked()
		s.lifecycleLocked(emergency.AuditRetirementAccepted, r.RestorationID, r.Generation, map[string]any{"retired_at": r.RetiredAt, "operator_key_id": r.KeyID})
		s.state.RetiredThrough = max(s.state.RetiredThrough, r.Generation)
		return s.acknowledgeLocked(s.closeLocked(emergency.CauseRetired, nil))
	}
	if receipt, ok := s.state.Receipts[r.RestorationID]; ok {
		if r.Generation > s.state.RetiredThrough {
			s.markChangeLocked()
			s.state.RetiredThrough = r.Generation
			s.stateDirty = true
		}
		return s.acknowledgeLocked(receipt)
	}
	// Never open here: the path is closed for it and stays closed.
	receipt, err := s.signer.Sign(emergency.ClosurePrefix, emergency.Closure{Installation: r.Installation, Target: r.Target,
		RestorationID: r.RestorationID, Generation: r.Generation, Cause: emergency.CauseRetired, ClosedAt: time.Now().UTC(), KeyID: s.signer.KeyID})
	if err != nil {
		return "", err
	}
	s.markChangeLocked()
	s.lifecycleLocked(emergency.AuditRetirementAccepted, r.RestorationID, r.Generation, map[string]any{"retired_at": r.RetiredAt, "operator_key_id": r.KeyID, "was_open": false})
	s.lifecycleLocked(emergency.AuditClosure, r.RestorationID, r.Generation, map[string]any{"cause": emergency.CauseRetired, "connections_closed": 0, "receipt": receipt})
	s.state.RetiredThrough = max(s.state.RetiredThrough, r.Generation)
	s.state.markUsed(r.RestorationID)
	s.state.addReceipt(r.RestorationID, receipt)
	s.stateDirty = true
	return s.acknowledgeLocked(receipt)
}

// acknowledgeLocked returns a closure receipt once everything behind it is
// on disk, and ErrPending otherwise.
func (s *Server) acknowledgeLocked(receipt string) (string, error) {
	if err := s.durableLocked(); err != nil {
		return "", fmt.Errorf("%w: the restoration is closed on this front door, but its retirement is not yet durable (%v); repeat the retirement", ErrPending, err)
	}
	return receipt, nil
}

// closeLocked closes the open restoration, its established connections,
// retires its generation and records the closure receipt, writing the
// closure to disk when it can (durableLocked is retried otherwise).
func (s *Server) closeLocked(cause string, extra map[string]any) string {
	s.markChangeLocked()
	a := s.active
	s.active = nil
	if s.expiry != nil {
		s.expiry.Stop()
		s.expiry = nil
	}
	n := 0
	for c := range s.conns {
		c.Close()
		delete(s.conns, c)
		n++
	}
	receipt, err := s.signer.Sign(emergency.ClosurePrefix, emergency.Closure{Installation: a.Installation, Target: a.Target,
		RestorationID: a.RestorationID, Generation: a.Generation, Cause: cause, ClosedAt: time.Now().UTC(), ConnectionsClosed: n, KeyID: s.signer.KeyID})
	if err != nil {
		s.log.Error("sign closure receipt", "error", err)
	}
	s.state.Active = ""
	s.state.RetiredThrough = max(s.state.RetiredThrough, a.Generation)
	s.state.addReceipt(a.RestorationID, receipt)
	s.stateDirty = true
	detail := map[string]any{"cause": cause, "connections_closed": n, "receipt": receipt}
	for k, v := range extra {
		detail[k] = v
	}
	s.lifecycleLocked(emergency.AuditClosure, a.RestorationID, a.Generation, detail)
	if err := s.durableLocked(); err != nil {
		s.log.Error("restoration closed here but not yet written; retrying", "restoration_id", a.RestorationID, "error", err)
	}
	s.Stats.RestorationsClosed.Add(1)
	s.Stats.ConnectionsClosedAt.Add(int64(n))
	s.log.Warn("restoration path closed; new connections go through Sentry", "restoration_id", a.RestorationID, "generation", a.Generation, "cause", cause, "connections_closed", n)
	return receipt
}

func (s *Server) saveLocked() error {
	s.markChangeLocked()
	s.stateDirty = true
	if err := s.durableLocked(); err != nil {
		s.log.Error("persist front door state", "error", err)
		return err
	}
	return nil
}

// ProbeDestination connects to a restoration destination over TLS and
// returns the SHA-256 of the leaf certificate it presents. With
// clientAuth "require" it also confirms that a client without a
// certificate is refused, so the path cannot open with weaker
// authentication than declared.
func ProbeDestination(ctx context.Context, addr, clientAuth string, timeout time.Duration) (string, error) {
	var leaf []byte
	d := &tls.Dialer{NetDialer: &net.Dialer{Timeout: timeout}, Config: &tls.Config{
		// The certificate is pinned by the activation, not checked by
		// name: the probe runs inside the host's private network.
		InsecureSkipVerify: true, //nolint:gosec
		MinVersion:         tls.VersionTLS12,
		NextProtos:         []string{"http/1.1"},
		// The server certificate arrives before the client's; keep it so
		// it is known even when a missing client certificate ends a TLS
		// 1.2 handshake.
		VerifyPeerCertificate: func(raw [][]byte, _ [][]*x509.Certificate) error {
			if len(raw) > 0 {
				leaf = append([]byte(nil), raw[0]...)
			}
			return nil
		},
	}}
	ctx, cancel := context.WithTimeout(ctx, timeout+time.Second)
	defer cancel()
	conn, err := d.DialContext(ctx, "tcp", addr)
	fingerprint := func() (string, error) {
		if leaf == nil {
			return "", errors.New("destination presented no certificate")
		}
		sum := sha256.Sum256(leaf)
		return hex.EncodeToString(sum[:]), nil
	}
	if err != nil {
		if clientAuth == "require" && leaf != nil {
			// TLS 1.2: the handshake itself refused the client without a
			// certificate.
			return fingerprint()
		}
		return "", err
	}
	defer conn.Close()
	if clientAuth == "require" {
		// TLS 1.3: the server checks the client certificate after the
		// handshake and answers its absence with an alert.
		conn.SetReadDeadline(time.Now().Add(timeout))
		var b [1]byte
		_, rerr := conn.Read(b[:])
		var ne net.Error
		if rerr == nil || (errors.As(rerr, &ne) && ne.Timeout()) {
			return "", errors.New("destination accepted a client without a certificate although client_auth require is declared")
		}
	}
	return fingerprint()
}
