// Package capture is the gateway's HTTP capture and enforcement middleware.
// It is an ordinary http.Handler wrapper (so a Caddy middleware adapter can
// host it later): it records the semantic request and response into the
// encrypted producer spool while the transaction happens, evaluates
// installed policies before anything is forwarded, and keeps the actual
// socket peer separate from untrusted forwarded claims.
//
// Design adapted (not copied) from the predecessor security-gateway
// caddycapture middleware: tee capture of bodies, deferred close of
// prefix-consumed request bodies, Flusher/Hijacker preservation and separate
// forwarded-IP claims. Unlike the predecessor, bytes are sealed at write time
// and draining is bounded.
package capture

import (
	"bufio"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/drost-ai/sentry/internal/bodymatch"
	"github.com/drost-ai/sentry/internal/contract"
	"github.com/drost-ai/sentry/internal/gateway/listener"
	"github.com/drost-ai/sentry/internal/gateway/spool"
	"github.com/drost-ai/sentry/internal/httprules"
	"github.com/drost-ai/sentry/internal/policy"
	probeauth "github.com/drost-ai/sentry/internal/probe"
)

// CaptureModeHitOnly evaluates policies, custom detection rules and built-in
// request attack detectors purely in memory and spools only matched requests,
// verification probes and refusals.
const CaptureModeHitOnly = "hit_only"

// ClaimHeaders are request headers that assert client identity on behalf of
// an earlier hop. In the direct-edge profile they are recorded verbatim as
// untrusted claims and never change the resolved client.
var ClaimHeaders = []string{"Forwarded", "X-Forwarded-For", "X-Forwarded-Host", "X-Forwarded-Proto", "X-Real-Ip", "Cf-Connecting-Ip", "True-Client-Ip", "X-Client-Ip", "X-Original-Forwarded-For", "Fastly-Client-Ip", "X-Cluster-Client-Ip"}

// Decision is the local policy evaluation for one request.
type Decision struct {
	Evaluated   bool
	SetRevision uint64
	Matches     []contract.PolicyMatch
	Detections  []contract.DetectionMatch
	Deny        *Deny
	// NeedsBody (from a decision without a body) is the largest inspection
	// bound among active body policies the other clauses did not rule
	// out; 0 when no body is needed.
	NeedsBody int64
	// BodyResults are the body clause outcomes of a decision with a body.
	BodyResults []*contract.BodyInspectionMatch
	// BodyMatcher is the matcher version the body clauses of a decision
	// with a body were decided with: the second only when one of them has
	// conditions on fields.
	BodyMatcher string
	// Inspection is the pre-forward inspection record, set by capture.
	Inspection *contract.BodyInspection
	// Deferred are the policies and detection rules whose body clause the
	// inspected prefix left undecided and the rest of the body can decide
	// (a decision with a body only). They are in none of the fields above:
	// capture decides them as the body is forwarded.
	Deferred []*DeferredBody
}

// DeferredBody is a deny policy or a detection rule whose body clause is
// decided as the request body arrives.
type DeferredBody struct {
	Stream *bodymatch.Stream
	// Kind is "denied" for an enforced deny, which stops the request,
	// "would_deny" for a simulated one and "detected" for a detection
	// rule, which stop nothing.
	Kind string
	// IndeterminateMatches: a body that cannot be decided counts as
	// matched (the clause does not pass what it cannot decide).
	IndeterminateMatches bool
	Deny                 Deny                    // Kind denied or would_deny
	Detection            contract.DetectionMatch // Kind detected
	// Result is the clause's result in the decision's BodyResults, nil for
	// a detection rule. Capture completes it.
	Result *contract.BodyInspectionMatch
}

// Deny describes a Sentry-generated denial.
type Deny struct {
	Status   int
	PolicyID string
	Revision int
	ActionID string
}

// Decider evaluates installed policies against the request, its effective
// client source and, when inspected, its body (nil before inspection). It
// must not block on the network.
type Decider interface {
	Decide(r *http.Request, path contract.PathResult, query contract.QueryResult, client policy.Client, body *bodymatch.Body) Decision
}

// ProbeChecker authenticates platform verification probes (a
// *probe.Checker): the probe one header value authenticates for the request
// line, or the probe package error saying why it does not.
type ProbeChecker interface {
	Verify(header, method, uri string) (*contract.Probe, error)
}

// Config configures capture.
type Config struct {
	Upstream         string
	FailurePolicy    string
	CaptureMode      string
	CapturePolicy    contract.CapturePolicyRef
	DrainTimeout     time.Duration
	DrainMaxBytes    int64 // 0: no byte limit, only the time limit
	DenyDrainBytes   int64
	DenyDrainTimeout time.Duration
	UpgradeIdle      time.Duration
	BodyIdle         time.Duration // longest pause between request body reads
	// TrustRule and TrustRevision are the gateway's client-identity rule
	// (for probes that assume a source).
	TrustRule     string
	TrustRevision int
	// ShapeExclude are client sources whose requests are left out of the
	// route shapes: authorised testers, whose traffic is not the users'.
	ShapeExclude []netip.Prefix
	// Live enables live publication of open transactions (nil: every
	// transaction is one record at its end, as in E01).
	Live *spool.LiveConfig
	// InspectWait bounds how long pre-forward inspection waits for body
	// bytes (default 5 s); InspectMemory bounds the bytes all inspections
	// hold at once (default 32 MiB). Inspected bytes stay in memory only.
	InspectWait   time.Duration
	InspectMemory int64
}

// Stats are capture counters.
type Stats struct {
	Requests         atomic.Int64
	Captured         atomic.Int64
	PassedUncaptured atomic.Int64
	Uncaptured       atomic.Int64
	Rejected         atomic.Int64
	Denied           atomic.Int64
	Probes           atomic.Int64
	// ProbesRejected counts requests carrying the reserved probe header
	// that failed probe checks (answered by Sentry, never forwarded).
	ProbesRejected atomic.Int64
	// OriginRejected counts requests an l7_trusted listener did not admit
	// (no authenticated trusted proxy; answered by Sentry, never forwarded).
	OriginRejected atomic.Int64
	SealFailures   atomic.Int64
	LastSealNanos  atomic.Int64
	// InvalidRecords counts records that failed the gateway's own contract
	// check before sealing (the platform would refuse them).
	InvalidRecords atomic.Int64
	// Inspections counts pre-forward body inspections; InspectionsRefused
	// those that found the inspection memory budget exhausted.
	Inspections        atomic.Int64
	InspectionsRefused atomic.Int64
	// CanceledArrivals counts HTTP/1 requests that arrived on a connection
	// whose context net/http had already canceled (served, then the
	// connection closed).
	CanceledArrivals atomic.Int64
}

// RequestShape is a sanitized, memory-only metadata summary recorded in the
// rolling ring buffer in hit_only capture mode (no query values, headers,
// cookies or bodies are ever retained).
type RequestShape struct {
	ObservedAt    time.Time     `json:"observed_at"`
	Method        string        `json:"method"`
	CanonicalPath string        `json:"canonical_path"`
	QueryKeys     []string      `json:"query_keys,omitempty"`
	ContentType   string        `json:"content_type,omitempty"`
	Fields        []FieldSample `json:"fields,omitempty"`
	Status        int           `json:"status"`
}

const defaultShapeRingCap = 4096

type shapeRing struct {
	mu    sync.Mutex
	items []RequestShape
	next  int
	full  bool
}

func (r *shapeRing) add(s RequestShape) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if len(r.items) == 0 {
		r.items = make([]RequestShape, defaultShapeRingCap)
	}
	r.items[r.next] = s
	r.next++
	if r.next >= len(r.items) {
		r.next = 0
		r.full = true
	}
}

func (r *shapeRing) recent(limit int) []RequestShape {
	r.mu.Lock()
	defer r.mu.Unlock()
	total := r.next
	if r.full {
		total = len(r.items)
	}
	if total == 0 {
		return nil
	}
	if limit <= 0 || limit > total {
		limit = total
	}
	out := make([]RequestShape, 0, limit)
	for i := 0; i < limit; i++ {
		idx := r.next - 1 - i
		if idx < 0 {
			idx += len(r.items)
		}
		out = append(out, r.items[idx])
	}
	return out
}

// Middleware wraps the upstream proxy.
type Middleware struct {
	cfg     Config
	spool   *spool.Spool
	next    http.Handler
	decider atomic.Pointer[deciderBox]
	probes  ProbeChecker
	log     *slog.Logger
	Stats   Stats
	shapes  shapeRing
	sealing sync.WaitGroup
	// inspectHeld is the memory reserved by inspections in progress.
	inspectHeld   atomic.Int64
	refusedLogged atomic.Int64 // unix nanos of the last warning that inspections are refused
	// OnSealed is called with the sequence of each sealed record (tests).
	OnSealed func(seq uint64, rec *contract.ProducerRecord)
}

// RecentShapes returns up to limit most recent sanitized request metadata
// shapes observed in hit_only capture mode (newest first, memory-only).
func (m *Middleware) RecentShapes(limit int) []RequestShape { return m.shapes.recent(limit) }

type deciderBox struct{ d Decider }

// New builds the middleware around next (normally the reverse proxy).
func New(cfg Config, sp *spool.Spool, next http.Handler, log *slog.Logger) *Middleware {
	if log == nil {
		log = slog.New(slog.NewJSONHandler(discard{}, nil))
	}
	if cfg.InspectWait <= 0 {
		cfg.InspectWait = 5 * time.Second
	}
	if cfg.InspectMemory <= 0 {
		cfg.InspectMemory = 32 << 20
	}
	m := &Middleware{cfg: cfg, spool: sp, next: next, log: log}
	if sp != nil {
		sp.SelfCheck = m.selfCheck
	}
	return m
}

type discard struct{}

// gatedWriter passes on what is written to it while open says so, and drops
// the rest.
type gatedWriter struct {
	w    io.Writer
	open func() bool
}

func (g gatedWriter) Write(p []byte) (int, error) {
	if !g.open() {
		return len(p), nil
	}
	return g.w.Write(p)
}

// guardBody puts the forwarding of a request body under the clauses a
// decision deferred, whose streams have read the inspected prefix. It
// returns nil when the decision deferred nothing.
func guardBody(tap *bodyTap, decision *Decision, body *bodymatch.Body) *bodyGuard {
	if len(decision.Deferred) == 0 {
		return nil
	}
	g := newBodyGuard(decision.Deferred, int64(len(body.Prefix)))
	tap.guardWith(g)
	return g
}

func (discard) Write(p []byte) (int, error) { return len(p), nil }

// SetDecider installs the policy evaluator (PF-09 executor).
func (m *Middleware) SetDecider(d Decider) { m.decider.Store(&deciderBox{d: d}) }

// SetProbeChecker installs the verification probe authenticator.
func (m *Middleware) SetProbeChecker(p ProbeChecker) { m.probes = p }

// Wait blocks until in-flight seals finish (graceful shutdown).
func (m *Middleware) Wait() { m.sealing.Wait() }

type ctxKey int

const (
	txKey ctxKey = iota
	// guardKey carries the request's body guard to the proxy's error
	// handler.
	guardKey
)

// peer describes the connection and client of one request: from the
// connection layer when the gateway's listeners accepted it, otherwise (a
// handler used directly) the socket peer as a direct identity.
type peer struct {
	conn              contract.Connection
	identity          contract.ClientIdentity
	streamSeq         int
	tlsChannelBinding string
	// notAdmitted is why the listener does not admit the request (an
	// l7_trusted listener without an authenticated trusted proxy); empty
	// when admitted.
	notAdmitted string
}

// peerOf resolves the request's connection, client identity and admission.
// For a trusted L7 listener it also removes the proxy's origin token from r.
func peerOf(r *http.Request) peer {
	if m := listener.FromContext(r.Context()); m != nil {
		identity, originAuth, admitted := listener.Resolve(m, r.Header)
		conn := m.Connection()
		conn.OriginAuth = originAuth
		p := peer{conn: conn, identity: identity, streamSeq: m.NextStream(), tlsChannelBinding: m.TLSChannelBinding()}
		if !admitted {
			p.notAdmitted = "origin_untrusted_peer"
			if originAuth != "" {
				p.notAdmitted = "origin_auth_" + originAuth
			}
		}
		return p
	}
	ip, port, _ := net.SplitHostPort(r.RemoteAddr)
	return peer{
		conn:     contract.Connection{ConnectionID: listener.NewConnID(), PeerAddress: r.RemoteAddr, PeerIP: ip, PeerPort: port},
		identity: contract.ClientIdentity{Method: contract.MethodDirect, TrustRule: contract.DirectTrustRule, IP: ip, Resolution: contract.ResolutionResolved},
	}
}

// txState is shared with the upstream transport through the request context.
type txState struct {
	mu        sync.Mutex
	attempted bool
	address   string
	upErr     string
	origin    string
	reason    string
	respMods  []string
	// attempts is the highest attempt number used; attemptLog holds every
	// observed attempt (at most 16).
	attempts   int
	attemptLog []contract.AttemptRecord
	// pendingWrites are answered attempts whose request write the client
	// had not yet reported (settleWrites).
	pendingWrites []pendingWrite
}

// ModifyResponse is the reverse proxy's response hook: unless passAltSvc,
// an upstream Alt-Svc header is removed (and the removal recorded), so the
// upstream cannot advertise an HTTP/3 or alternative path around the
// gateway. The gateway itself never offers HTTP/3.
func ModifyResponse(passAltSvc bool) func(*http.Response) error {
	return func(resp *http.Response) error {
		// The client's response carries the gateway's request ID (set by
		// ServeHTTP); an upstream cannot supply or replace it.
		resp.Header.Del(RequestIDHeader)
		if passAltSvc || len(resp.Header.Values("Alt-Svc")) == 0 {
			return nil
		}
		resp.Header.Del("Alt-Svc")
		if st, ok := resp.Request.Context().Value(txKey).(*txState); ok {
			st.mu.Lock()
			st.respMods = append(st.respMods, "removed_alt_svc")
			st.mu.Unlock()
		}
		return nil
	}
}

// stripH2CUpgrade removes an h2c upgrade offer from a request before it is
// forwarded: an upstream that switched to cleartext HTTP/2 inside the
// relayed connection would carry requests the gateway cannot see or police.
// It reports whether anything was removed.
func stripH2CUpgrade(h http.Header) bool {
	tokens := h.Values("Upgrade")
	if len(tokens) == 0 {
		return false
	}
	var keep []string
	removed := false
	for _, line := range tokens {
		for _, t := range strings.Split(line, ",") {
			t = strings.TrimSpace(t)
			if strings.EqualFold(t, "h2c") {
				removed = true
				continue
			}
			if t != "" {
				keep = append(keep, t)
			}
		}
	}
	if !removed {
		return false
	}
	h.Del("HTTP2-Settings")
	if len(keep) == 0 {
		h.Del("Upgrade")
		var conn []string
		for _, line := range h.Values("Connection") {
			for _, t := range strings.Split(line, ",") {
				if t = strings.TrimSpace(t); t != "" && !strings.EqualFold(t, "upgrade") && !strings.EqualFold(t, "http2-settings") {
					conn = append(conn, t)
				}
			}
		}
		h.Del("Connection")
		if len(conn) > 0 {
			h.Set("Connection", strings.Join(conn, ", "))
		}
	} else {
		h.Set("Upgrade", strings.Join(keep, ", "))
	}
	return true
}

// ErrorHandler is the reverse proxy's error handler: the upstream could not
// be reached or failed, so Sentry generates the response.
func ErrorHandler(log *slog.Logger) func(http.ResponseWriter, *http.Request, error) {
	return func(w http.ResponseWriter, r *http.Request, err error) {
		if g, ok := r.Context().Value(guardKey).(*bodyGuard); ok {
			if deny := g.deny(); deny != nil {
				// The request failed at the upstream because a policy stopped its body
				// on the way: the answer is the policy's, as for any denial.
				if st, ok := r.Context().Value(txKey).(*txState); ok {
					st.mu.Lock()
					st.origin, st.reason = contract.OriginSentry, "policy_deny"
					st.mu.Unlock()
				}
				writeSentry(w, deny.Status, "denied", deny.PolicyID, deny.Revision)
				return
			}
		}
		if st, ok := r.Context().Value(txKey).(*txState); ok {
			st.mu.Lock()
			st.origin = contract.OriginSentry
			st.reason = "upstream_unavailable"
			msg := err.Error()
			if len(msg) > 200 {
				msg = msg[:200]
			}
			st.upErr = msg
			st.mu.Unlock()
		}
		writeSentry(w, http.StatusBadGateway, "upstream_unavailable", "", 0)
	}
}

// answerProbe answers an authenticated verification probe with what the
// installed policies decide. It is never forwarded. A denied request is
// answered with the first policy that denies it, which is all a client is
// told. A verifier asks about one policy in particular, and two policies may
// deny the same request: so a probe is also told every enforced policy that
// denies it, in the order the gateway reached them (probeauth.DeniedByHeader).
func answerProbe(w http.ResponseWriter, d Decision) {
	if d.Deny == nil {
		writeSentry(w, http.StatusNoContent, "probe_pass_not_forwarded", "", 0)
		return
	}
	var by []string
	for _, m := range d.Matches {
		if m.Kind == "deny" && m.Effect == "denied" && len(by) < probeauth.MaxDeniedBy {
			by = append(by, fmt.Sprintf("%s@%d", m.PolicyID, m.Revision))
		}
	}
	writeSentryWith(w, d.Deny.Status, "denied", d.Deny.PolicyID, d.Deny.Revision, func(h http.Header) {
		h.Set(probeauth.DeniedByHeader, strings.Join(by, ", "))
	})
}

func writeSentry(w http.ResponseWriter, status int, reason, policy string, revision int) {
	writeSentryWith(w, status, reason, policy, revision, nil)
}

// writeSentryWith is writeSentry with headers of the caller's beside its own.
func writeSentryWith(w http.ResponseWriter, status int, reason, policy string, revision int, more func(http.Header)) {
	h := w.Header()
	id := h.Get(RequestIDHeader)
	for k := range h {
		delete(h, k)
	}
	if id != "" {
		h.Set(RequestIDHeader, id)
	}
	h.Set("Content-Type", "application/json")
	h.Set("Sentry-Origin", "sentry")
	h.Set("Cache-Control", "no-store")
	decision := reason
	if policy != "" {
		decision = fmt.Sprintf("deny; policy=%s; revision=%d", policy, revision)
	}
	h.Set("Sentry-Decision", decision)
	if more != nil {
		more(h)
	}
	w.WriteHeader(status)
	body, _ := json.Marshal(map[string]string{"error": reason, "origin": "sentry"})
	w.Write(append(body, '\n'))
}

// ServeHTTP captures one transaction.
func (m *Middleware) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	observed := time.Now().UTC()
	m.Stats.Requests.Add(1)
	canceledArrival := r.ProtoMajor == 1 && r.Context().Err() != nil
	if canceledArrival {
		// net/http cancels an HTTP/1 connection's context when any read on
		// it fails, yet may keep serving the connection; a request then
		// arrives already canceled though its client has just sent it.
		// Serve it without that stale cancellation and (unless it upgrades
		// the connection) close the connection after the response, so the
		// next request starts on a fresh connection.
		m.Stats.CanceledArrivals.Add(1)
		conn := ""
		if lm := listener.FromContext(r.Context()); lm != nil {
			conn = lm.ConnID
		}
		m.log.Warn("request arrived on a canceled connection; serving it without that cancellation", "conn", conn)
		r = r.WithContext(context.WithoutCancel(r.Context()))
	}
	pr := peerOf(r)
	// Record what the client sent, then remove an h2c upgrade offer before
	// anything (policy, upstream) sees the request, on every path.
	headers := r.Header.Clone()
	var reqMods []string
	if stripH2CUpgrade(r.Header) {
		reqMods = append(reqMods, "removed_h2c_upgrade")
	}
	closeAfter := canceledArrival && r.Header.Get("Upgrade") == ""
	if closeAfter {
		w.Header().Set("Connection", "close")
	}
	// The gateway's own request ID, generated after the client's claims are
	// preserved (in headers); reserved downstream fields are overwritten.
	requestID := contract.NewID("rq")
	var idClaims []string
	for _, name := range requestIDClaimHeaders {
		for _, v := range headers.Values(name) {
			if len(idClaims) < 8 {
				idClaims = append(idClaims, truncate(v, 1024))
			}
		}
	}
	r.Header.Set(RequestIDHeader, requestID)
	r.Header.Del(AttemptHeader)
	r.Header.Del(IngressReceiptHeader)
	w.Header().Set(RequestIDHeader, requestID)
	rawPath, rawQuery, _ := contract.RequestTargetPath(r.RequestURI)
	pathRes := contract.CanonicalPath(rawPath)
	queryRes := contract.CanonicalQuery(rawQuery)
	probe, probeRejection := m.checkProbe(r)
	// A request that failed an admission check is answered by Sentry,
	// whatever the policies decide. An authenticated probe is never
	// forwarded, so it needs no origin admission.
	var refused *refusal
	switch {
	case probeRejection != "":
		refused = &refusal{disposition: contract.DispositionProbeRejected, reason: probeRejection, answer: "probe_rejected"}
	case probe == nil && pr.notAdmitted != "":
		refused = &refusal{disposition: contract.DispositionOriginRejected, reason: pr.notAdmitted, answer: "origin_not_admitted"}
	}
	client := policy.ClientOf(pr.identity)
	if probe != nil && probe.AssumedSource != "" {
		// An authenticated probe verifying a source clause is evaluated as
		// if it came from its assumed source, under this gateway's trust
		// rule. It is never forwarded; the record keeps the actual peer.
		if a, err := netip.ParseAddr(probe.AssumedSource); err == nil {
			client = policy.Client{Resolved: true, Addr: a, TrustRule: m.cfg.TrustRule, TrustRevision: m.cfg.TrustRevision}
		}
	}
	box := m.decider.Load()
	decide := func(body *bodymatch.Body) Decision {
		if box == nil || box.d == nil {
			return Decision{}
		}
		return box.d.Decide(r, pathRes, queryRes, client, body)
	}
	decision := decide(nil)
	inspectBody := decision.NeedsBody > 0 && r.Method != http.MethodConnect

	var preTap *bodyTap
	var preDT *deferredTee
	var preInspected bool
	// guard decides, as the body is forwarded, the body clauses the
	// inspected prefix left undecided. conditional: a hit_only request
	// that is no hit unless the guard makes it one; it is recorded only
	// then, and without its body.
	var guard *bodyGuard
	var conditional, shaped bool
	var shapePrefix []byte
	if m.cfg.CaptureMode == CaptureModeHitOnly {
		var bodyPrefix []byte
		if inspectBody {
			rc := http.NewResponseController(w)
			preDT = &deferredTee{}
			preTap = m.newTap(r, preDT, rc)
			if r.Body != nil && r.Body != http.NoBody {
				r.Body = preTap
			}
			body, insp, release := m.inspect(r, preTap, decision.NeedsBody)
			defer release()
			decision = decide(body)
			for _, res := range decision.BodyResults {
				if len(insp.Results) < 64 {
					insp.Results = append(insp.Results, *res)
				}
			}
			if decision.BodyMatcher != "" {
				insp.Matcher = decision.BodyMatcher
			}
			decision.Inspection = insp
			bodyPrefix = body.Prefix
			preInspected = true
			if probe == nil && refused == nil {
				guard = guardBody(preTap, &decision, body)
			}
		}
		builtinHit := probe == nil && refused == nil && r.Method != http.MethodConnect &&
			httprules.MatchesRequest(rawPath, pathRes, rawQuery, bodyPrefix)
		isHit := decision.Deny != nil || len(decision.Matches) > 0 || len(decision.Detections) > 0 ||
			builtinHit || probe != nil || refused != nil || r.Method == http.MethodConnect
		if !isHit && guard != nil {
			conditional, shaped, shapePrefix = true, !m.shapeExcluded(client), bodyPrefix
			preDT.Drop()
		} else if !isHit {
			if preDT != nil {
				preDT.Drop()
			}
			shaped := !m.shapeExcluded(client)
			if shaped && len(bodyPrefix) == 0 && preTap == nil {
				bodyPrefix = peekBodyForShape(r)
			}
			sw := &statusRecorder{ResponseWriter: w}
			m.next.ServeHTTP(sw, r)
			if preTap != nil {
				preTap.finish(http.NewResponseController(w), time.Millisecond, 0, true)
			}
			m.Stats.PassedUncaptured.Add(1)
			if shaped {
				m.recordShape(observed, r, pathRes, queryRes, bodyPrefix, sw.status)
			}
			return
		}
	}

	if ok, reason := m.spool.Admit(); !ok {
		if preDT != nil {
			preDT.Drop()
		}
		if inspectBody && !preInspected {
			// Capture failure never disables enforcement: body policies
			// still inspect (nothing is recorded).
			rc := http.NewResponseController(w)
			tap := m.newTap(r, discard{}, rc)
			r.Body = tap
			body, _, release := m.inspect(r, tap, decision.NeedsBody)
			decision = decide(body)
			if probe == nil && refused == nil {
				guard = guardBody(tap, &decision, body)
			}
			defer func() {
				tap.finish(rc, time.Millisecond, 0, true)
				release()
			}()
		} else if preTap != nil {
			defer preTap.finish(http.NewResponseController(w), time.Millisecond, 0, true)
		}
		if guard != nil {
			r = r.WithContext(context.WithValue(r.Context(), guardKey, guard))
		}
		m.serveUncaptured(w, r, reason, decision, probe, refused)
		if guard != nil && guard.deny() != nil {
			m.Stats.Denied.Add(1)
		}
		return
	}
	m.Stats.Captured.Add(1)
	capture := m.spool.TrackedCapture()
	st := &txState{origin: contract.OriginUpstream}
	if closeAfter {
		st.respMods = append(st.respMods, "connection_close_after_canceled_arrival")
	}
	r = r.WithContext(context.WithValue(r.Context(), txKey, st))
	declared := r.ContentLength
	expectContinue := strings.EqualFold(r.Header.Get("Expect"), "100-continue")
	rc := http.NewResponseController(w)
	// Full duplex lets the gateway keep receiving (and capturing) a request
	// body after a response has started, as happens when an upstream or a
	// Sentry policy answers early. Without it the server would silently
	// discard or close the remaining body.
	rc.EnableFullDuplex()
	var tap *bodyTap
	if preTap != nil {
		tap = preTap
		if !conditional {
			preDT.Attach(capture.Writer(contract.PartRequestBody))
		}
	} else {
		tap = m.newTap(r, capture.Writer(contract.PartRequestBody), rc)
		if r.Body != nil && r.Body != http.NoBody {
			r.Body = tap
		}
	}
	if inspectBody && !preInspected {
		// Pre-forward inspection: nothing reaches upstream until the
		// policies decided on the inspected prefix.
		body, insp, release := m.inspect(r, tap, decision.NeedsBody)
		defer release()
		decision = decide(body)
		for _, res := range decision.BodyResults {
			if len(insp.Results) < 64 {
				insp.Results = append(insp.Results, *res)
			}
		}
		if decision.BodyMatcher != "" {
			insp.Matcher = decision.BodyMatcher
		}
		decision.Inspection = insp
		if probe == nil && refused == nil {
			guard = guardBody(tap, &decision, body)
		}
	}
	if guard != nil {
		r = r.WithContext(context.WithValue(r.Context(), guardKey, guard))
	}
	respBody := capture.Writer(contract.PartResponseBody)
	if conditional {
		// The answer to a request that is no hit is not kept; the answer to one the guard denies is.
		respBody = gatedWriter{w: respBody, open: func() bool { return guard.deny() != nil }}
	}
	resp := newResponseTap(w, respBody, func(c net.Conn, br *bufio.Reader) *upgradeConn {
		return &upgradeConn{Conn: c, buffered: br, c2s: capture.Writer(contract.PartUpgradeClient), s2c: capture.Writer(contract.PartUpgradeServer), idle: m.cfg.UpgradeIdle}
	})
	forwarding := probe == nil && refused == nil && r.Method != http.MethodConnect && decision.Deny == nil
	if forwarding {
		// Initialize both before live publication can snapshot resp.
		resp.completionProtocol = completionProtocol(r, headers)
		resp.liveStarted = capture.LiveStarted
	}
	if m.cfg.Live != nil && forwarding && !conditional {
		capture.EnableLive(requestID, *m.cfg.Live, func() contract.ProducerRecord {
			rec := m.buildRecord(r, pr, headers, observed, declared, expectContinue, tap, endInProgress, false, resp, st, decision, nil, pathRes, queryRes, false, contract.DispositionForwarded)
			openStage(&rec)
			rec.HTTP.Request.Modifications = reqMods
			rec.HTTP.RequestID, rec.HTTP.RequestIDClaims = requestID, idClaims
			return rec
		})
	}
	disposition := contract.DispositionForwarded
	earlyBlock := false
	aborted := false
	func() {
		defer func() {
			if v := recover(); v != nil {
				if v != http.ErrAbortHandler {
					m.log.Error("capture handler panic", "error_class", fmt.Sprintf("%T", v))
				}
				aborted = true
			}
		}()
		switch {
		case r.Method == http.MethodConnect:
			// The gateway is a reverse proxy for one application; CONNECT
			// (including RFC 8441 extended CONNECT) is never forwarded.
			disposition = contract.DispositionProtocolRefused
			earlyBlock = true
			st.origin, st.reason = contract.OriginSentry, "connect_not_supported"
			writeSentry(resp, http.StatusMethodNotAllowed, "connect_not_supported", "", 0)
			rc.Flush()
		case probe != nil:
			m.Stats.Probes.Add(1)
			disposition = contract.DispositionProbe
			earlyBlock = true
			st.origin, st.reason = contract.OriginSentry, "verification_probe"
			answerProbe(resp, decision)
			rc.Flush()
		case refused != nil:
			// A stale, forged or replayed verification request, or a request
			// that did not come through the listener's authenticated origin
			// path, never reaches the application.
			m.countRefusal(refused)
			disposition = refused.disposition
			earlyBlock = true
			st.origin, st.reason = contract.OriginSentry, refused.reason
			writeSentry(resp, http.StatusForbidden, refused.answer, "", 0)
			rc.Flush()
		case decision.Deny != nil:
			m.Stats.Denied.Add(1)
			disposition = contract.DispositionDenied
			earlyBlock = true
			st.origin, st.reason = contract.OriginSentry, "policy_deny"
			writeSentry(resp, decision.Deny.Status, "denied", decision.Deny.PolicyID, decision.Deny.Revision)
			// Deliver the denial before any bounded drain of the body.
			rc.Flush()
		default:
			m.next.ServeHTTP(resp, r)
		}
	}()

	gated, complete := resp.completionState()
	if gated && !complete {
		// With the H1 declared length removed on the wire, a short
		// upstream response cannot be allowed to look successful.
		aborted = true
	}
	// What the guard decided while the body was forwarded is now part of the decision.
	hit, lateDeny := false, false
	if guard != nil {
		hit = guard.finish(&decision)
		if guard.deny() != nil {
			lateDeny = true
			m.Stats.Denied.Add(1)
			disposition = contract.DispositionDenied
			st.mu.Lock()
			answered := st.reason == "policy_deny"
			st.mu.Unlock()
			if !answered {
				// The upstream had begun to answer before the body was denied. The
				// request never completed there, and its answer is not passed off as
				// the answer to a request that was let through.
				aborted = true
			}
		}
	}
	var end string
	if earlyBlock {
		end = tap.finish(rc, m.cfg.DenyDrainTimeout, m.cfg.DenyDrainBytes, expectContinue || m.cfg.DenyDrainBytes == 0)
	} else if lateDeny {
		end = tap.finish(rc, m.cfg.DenyDrainTimeout, m.cfg.DenyDrainBytes, false)
	} else if !resp.hijacked {
		end = tap.finish(rc, m.cfg.DrainTimeout, m.cfg.DrainMaxBytes, false)
	} else {
		end = tap.finish(nil, time.Millisecond, 0, true)
	}
	if conditional && !hit {
		// Nothing matched: the request was not a hit, and leaves no record.
		capture.Abandon()
		m.Stats.Captured.Add(-1)
		m.Stats.PassedUncaptured.Add(1)
		if shaped {
			m.recordShape(observed, r, pathRes, queryRes, shapePrefix, resp.status)
		}
		if aborted {
			panic(http.ErrAbortHandler)
		}
		return
	}
	rec := m.buildRecord(r, pr, headers, observed, declared, expectContinue, tap, end, earlyBlock, resp, st, decision, probe, pathRes, queryRes, aborted, disposition)
	rec.HTTP.Request.Modifications = reqMods
	rec.HTTP.RequestID, rec.HTTP.RequestIDClaims = requestID, idClaims
	trailersAfter := responseTrailers(resp)
	if len(trailersAfter) > 0 {
		rec.HTTP.Response.Trailers = trailersAfter
	}
	m.sealing.Add(1)
	if gated && !aborted {
		defer m.sealing.Done()
		// A successful return sends H1's zero chunk or H2's END_STREAM.
		// The payload can already have been written or flushed.
		if !m.seal(capture, rec) && m.cfg.FailurePolicy == contract.CaptureEvidenceRequired {
			panic(http.ErrAbortHandler)
		}
		return
	}
	go func() {
		defer m.sealing.Done()
		m.seal(capture, rec)
	}()
	if aborted {
		panic(http.ErrAbortHandler)
	}
}

func (m *Middleware) seal(capture *spool.Capture, rec contract.ProducerRecord) bool {
	parts := capture.Finish()
	if failed := capture.Failed(); failed != "" {
		rec.Completeness.Status = contract.CompletenessIncomplete
		rec.Completeness.Reasons = appendReason(rec.Completeness.Reasons, "capture_write_failed")
	}
	bind := func(acct *contract.BodyAccounting, part string) {
		info, ok := parts[part]
		if !ok || info.Size == 0 {
			acct.Retained = 0
			acct.SHA256 = ""
			acct.Part = ""
			return
		}
		acct.Retained = info.Size
		acct.SHA256 = info.SHA256
		acct.Part = part
		if acct.Retained > acct.Received {
			acct.Received = acct.Retained
		}
		rec.Blobs = append(rec.Blobs, contract.BlobRef{Part: part, SHA256: info.SHA256, Size: info.Size})
	}
	rec.Blobs = []contract.BlobRef{}
	bind(&rec.HTTP.Request.Body, contract.PartRequestBody)
	bind(&rec.HTTP.Response.Body, contract.PartResponseBody)
	if rec.HTTP.Upgrade != nil {
		bind(&rec.HTTP.Upgrade.ClientToServer, contract.PartUpgradeClient)
		bind(&rec.HTTP.Upgrade.ServerToClient, contract.PartUpgradeServer)
	}
	if capture.Failed() != "" {
		for _, acct := range []*contract.BodyAccounting{&rec.HTTP.Request.Body, &rec.HTTP.Response.Body} {
			if acct.Retained < acct.Received {
				acct.Complete = false
				acct.Termination = contract.TermCaptureFailed
			}
		}
	}
	start := time.Now()
	seq, err := m.spool.Seal(capture, rec)
	m.Stats.LastSealNanos.Store(int64(time.Since(start)))
	if err != nil {
		m.Stats.SealFailures.Add(1)
		m.log.Error("seal failed", "error_class", fmt.Sprintf("%T", err))
		return false
	}
	if m.OnSealed != nil {
		rec.Identity.Sequence = seq
		m.OnSealed(seq, &rec)
	}
	return rec.Completeness.Status == contract.CompletenessComplete
}

// selfCheck validates a record against its own schema and semantic rules
// before sealing. A failure is a gateway bug: it is counted and logged (with
// field paths only, no values) so it does not surface only as a permanent
// platform refusal. The record is still sealed and kept visible.
func (m *Middleware) selfCheck(rec *contract.ProducerRecord) {
	violations := contract.ValidateDocument(*rec)
	err := rec.Validate()
	if len(violations) == 0 && err == nil {
		return
	}
	m.Stats.InvalidRecords.Add(1)
	paths := make([]string, 0, len(violations))
	for _, v := range violations {
		if len(paths) < 8 {
			paths = append(paths, v.Path)
		}
	}
	msg := ""
	if err != nil {
		msg = err.Error()
	}
	m.log.Error("record failed the contract self-check before sealing", "violations", paths, "semantic", msg)
}

// newTap wraps the request body (an empty tap when there is none).
func (m *Middleware) newTap(r *http.Request, tee io.Writer, rc *http.ResponseController) *bodyTap {
	if r.Body != nil && r.Body != http.NoBody {
		return newBodyTap(r.Body, tee, r.ContentLength, rc, m.cfg.BodyIdle)
	}
	return newBodyTap(http.NoBody, tee, 0, nil, 0)
}

// inspect holds up to need bytes of the request body in memory before
// forwarding, within the gateway-wide inspection memory budget, and returns
// the inspected view, its record (without results) and a release for the
// reserved memory. A request whose reservation does not fit is not read:
// its body clauses are indeterminate (inspection_resources_exhausted).
func (m *Middleware) inspect(r *http.Request, tap *bodyTap, need int64) (*bodymatch.Body, *contract.BodyInspection, func()) {
	start := time.Now()
	m.Stats.Inspections.Add(1)
	body := &bodymatch.Body{ContentEncoding: r.Header.Values("Content-Encoding"), ContentType: r.Header.Get("Content-Type"), ContentTypes: r.Header.Values("Content-Type")}
	release := func() {}
	reserve := need + pumpChunk
	if tap.declared >= 0 && tap.declared < need {
		reserve = tap.declared
	}
	if m.inspectHeld.Add(reserve) > m.cfg.InspectMemory {
		held := m.inspectHeld.Add(-reserve)
		m.Stats.InspectionsRefused.Add(1)
		m.warnInspectionRefused(held)
		body.Stop = contract.InspectStopResources
	} else {
		var once sync.Once
		release = func() { once.Do(func() { m.inspectHeld.Add(-reserve) }) }
		body.Prefix, body.Stop = tap.inspect(make([]byte, 0, reserve), need, m.cfg.InspectWait)
		body.Complete = body.Stop == contract.InspectStopEnd
	}
	insp := &contract.BodyInspection{Mode: contract.InspectModePreForward, Representation: contract.RepresentationPayloadBytes, Matcher: contract.BodyMatcherVersion,
		InspectedBytes: min(int64(len(body.Prefix)), need), LimitBytes: need, BodyComplete: body.Complete && int64(len(body.Prefix)) <= need, StopReason: body.Stop,
		WaitMS: time.Since(start).Milliseconds(), DecidedAt: time.Now().UTC(), Results: []contract.BodyInspectionMatch{}}
	return body, insp, release
}

// warnInspectionRefused says, at most once in ten seconds, that request bodies
// are not being inspected because the inspection memory budget is in use.
// While that lasts every body clause is undecided, and one that fails closed
// denies each request it would have inspected, a legitimate one too: an
// operator must be able to see that it is happening, and why.
func (m *Middleware) warnInspectionRefused(held int64) {
	now := time.Now().UnixNano()
	last := m.refusedLogged.Load()
	if now-last < int64(10*time.Second) || !m.refusedLogged.CompareAndSwap(last, now) {
		return
	}
	m.log.Warn("body inspections are refused: the inspection memory budget is in use, and body clauses are undecided (on_indeterminate applies) until it is free",
		"refused_total", m.Stats.InspectionsRefused.Load(), "held_bytes", held, "limit_bytes", m.cfg.InspectMemory)
}

func (m *Middleware) serveUncaptured(w http.ResponseWriter, r *http.Request, reason string, decision Decision, probe *contract.Probe, refused *refusal) {
	if r.Method == http.MethodConnect {
		m.spool.RecordGap(reason, false)
		writeSentry(w, http.StatusMethodNotAllowed, "connect_not_supported", "", 0)
		return
	}
	if refused != nil {
		m.countRefusal(refused)
		m.spool.RecordGap(reason, false)
		writeSentry(w, http.StatusForbidden, refused.answer, "", 0)
		return
	}
	// Capture failure never disables enforcement: installed denies still apply.
	if probe != nil {
		answerProbe(w, decision)
		return
	}
	if decision.Deny != nil {
		m.Stats.Denied.Add(1)
		m.spool.RecordGap(reason, false)
		writeSentry(w, decision.Deny.Status, "denied", decision.Deny.PolicyID, decision.Deny.Revision)
		return
	}
	if m.cfg.FailurePolicy == contract.CaptureEvidenceRequired {
		m.Stats.Rejected.Add(1)
		m.spool.RecordGap(reason, false)
		writeSentry(w, http.StatusServiceUnavailable, "capture_unavailable", "", 0)
		return
	}
	m.Stats.Uncaptured.Add(1)
	m.spool.RecordGap(reason, true)
	m.next.ServeHTTP(w, r)
}

// refusal is a request that failed a gateway admission check: Sentry
// answers it with 403 and it is never forwarded.
type refusal struct {
	disposition string // contract.DispositionProbeRejected or DispositionOriginRejected
	reason      string // the recorded sentry_reason
	answer      string // the response's error and Sentry-Decision
}

func (m *Middleware) countRefusal(r *refusal) {
	if r.disposition == contract.DispositionProbeRejected {
		m.Stats.ProbesRejected.Add(1)
	} else {
		m.Stats.OriginRejected.Add(1)
	}
}

// checkProbe classifies the request's verification probe intent. The probe
// header is reserved: a request carrying it under any spelling, count or
// value is either an authenticated probe or rejected (the reason is the
// recorded sentry_reason), and is never forwarded upstream. Without the
// header the request is ordinary traffic.
func (m *Middleware) checkProbe(r *http.Request) (*contract.Probe, string) {
	var values []string
	present := false
	for name, v := range r.Header {
		if strings.EqualFold(name, probeauth.Header) {
			present = true
			values = append(values, v...)
		}
	}
	switch {
	case !present:
		return nil, ""
	case m.probes == nil:
		return nil, "probe_rejected_not_configured"
	case len(values) != 1:
		return nil, "probe_rejected_malformed"
	}
	p, err := m.probes.Verify(values[0], r.Method, r.RequestURI)
	switch {
	case err == nil:
		return p, ""
	case errors.Is(err, probeauth.ErrMalformed):
		return nil, "probe_rejected_malformed"
	case errors.Is(err, probeauth.ErrExpired):
		return nil, "probe_rejected_expired"
	case errors.Is(err, probeauth.ErrReplay):
		return nil, "probe_rejected_replayed"
	default:
		return nil, "probe_rejected_authentication_failed"
	}
}

func (m *Middleware) buildRecord(r *http.Request, pr peer, headers http.Header, observed time.Time, declared int64, expectContinue bool, tap *bodyTap, end string, earlyBlock bool, resp *responseTap, st *txState, decision Decision, probe *contract.Probe, pathRes contract.PathResult, queryRes contract.QueryResult, aborted bool, disposition string) contract.ProducerRecord {
	completed := time.Now().UTC()
	var reasons []string
	claims := map[string][]string{}
	for _, name := range ClaimHeaders {
		if v := headers.Values(name); len(v) > 0 {
			claims[name] = append([]string(nil), v...)
		}
	}
	scheme := "http"
	conn := pr.conn
	if r.TLS != nil {
		scheme = "https"
		conn.TLS = &contract.TLSInfo{Version: tls.VersionName(r.TLS.Version), CipherSuite: tls.CipherSuiteName(r.TLS.CipherSuite), ServerName: r.TLS.ServerName,
			NegotiatedALPN: r.TLS.NegotiatedProtocol, ClientCertPresent: len(r.TLS.PeerCertificates) > 0, ClientCertVerified: len(r.TLS.VerifiedChains) > 0,
			Observed: "local", ChannelBinding: pr.tlsChannelBinding}
		if len(r.TLS.PeerCertificates) > 0 {
			sum := sha256.Sum256(r.TLS.PeerCertificates[0].Raw)
			conn.TLS.ClientCertSHA256 = hex.EncodeToString(sum[:])
		}
	}

	// Request body accounting.
	reqBody := contract.BodyAccounting{Declared: declared, Received: tap.received.Load(), Forwarded: tap.forwarded.Load()}
	if declared < 0 {
		reqBody.Declared = -1
	}
	switch end {
	case endNoBody:
		reqBody.Termination, reqBody.Complete = contract.TermNoBody, true
	case endNotReceived:
		reqBody.Termination = contract.TermNotReceived
		reasons = append(reasons, "request_body_not_received_early_block")
	case endEOF:
		reqBody.Complete = true
		switch {
		case earlyBlock:
			reqBody.Termination = contract.TermEarlyBlockDrain
		case reqBody.Forwarded < reqBody.Received:
			reqBody.Termination = contract.TermPrefixDrained
		default:
			reqBody.Termination = contract.TermEOF
		}
	case endTimeLimit, endByteLimit:
		if earlyBlock {
			reqBody.Termination = contract.TermEarlyBlockDrain
		} else if end == endTimeLimit {
			reqBody.Termination = contract.TermDrainTimeLimit
		} else {
			reqBody.Termination = contract.TermDrainByteLimit
		}
		reasons = append(reasons, "request_body_"+end)
	case endIdle:
		reqBody.Termination = contract.TermClientIdle
		reasons = append(reasons, "request_body_client_idle_timeout")
	case endInProgress:
		reqBody.Termination = contract.TermInProgress
	default:
		reqBody.Termination = contract.TermClientAborted
		reasons = append(reasons, "request_body_client_aborted")
	}
	if declared > 0 && reqBody.Complete && reqBody.Received != declared {
		reqBody.Complete = false
		reasons = append(reasons, "request_body_length_mismatch")
	}

	// Response accounting.
	resp.mu.Lock()
	status := resp.status
	respHeaders := resp.header
	firstByte := resp.firstByteAt
	respBody := contract.BodyAccounting{Declared: -1, Received: resp.received, Forwarded: resp.forwarded, Complete: true, Termination: contract.TermEOF}
	writeErr := resp.writeErr
	completionDeclared, completionProtocol := resp.completionDeclared, resp.completionProtocol
	headerSent := resp.wroteHeader || resp.hijacked
	hijacked := resp.hijacked
	upgrade := resp.upgrade
	resp.mu.Unlock()
	if respHeaders == nil {
		respHeaders = http.Header{}
	}
	if completionDeclared != 0 {
		respBody.Declared = completionDeclared
	} else if cl := respHeaders.Get("Content-Length"); cl != "" {
		fmt.Sscan(cl, &respBody.Declared)
	}
	if respBody.Received == 0 {
		respBody.Termination = contract.TermNoBody
	}
	st.settleWrites()
	st.mu.Lock()
	origin, sentryReason, upstream := st.origin, st.reason, contract.UpstreamAttempt{Attempted: st.attempted, Address: st.address, Error: st.upErr}
	upstream.Attempts = append([]contract.AttemptRecord(nil), st.attemptLog...)
	respMods := append([]string(nil), st.respMods...)
	st.mu.Unlock()
	if completionDeclared != 0 && completionProtocol == 1 {
		respMods = append(respMods, "removed_content_length_for_durable_completion")
	}
	switch {
	case aborted && writeErr != nil:
		respBody.Complete, respBody.Termination = false, contract.TermClientWriteError
		reasons = append(reasons, "response_client_write_error")
	case aborted:
		respBody.Complete, respBody.Termination = false, contract.TermUpstreamError
		reasons = append(reasons, "response_upstream_aborted")
	case writeErr != nil:
		respBody.Complete, respBody.Termination = false, contract.TermClientWriteError
		reasons = append(reasons, "response_client_write_error")
	}
	if origin == contract.OriginSentry && sentryReason == "upstream_unavailable" {
		disposition = contract.DispositionUpstreamError
	}
	var upg *contract.Upgrade
	if hijacked {
		status = http.StatusSwitchingProtocols
		respBody.Termination = contract.TermHijacked
		c2s := upgrade.clientBytes.Load()
		s2c := upgrade.serverBytes.Load()
		upg = &contract.Upgrade{
			Protocol:       truncate(headers.Get("Upgrade"), 64),
			ClientToServer: contract.BodyAccounting{Declared: -1, Received: c2s, Forwarded: c2s, Complete: upgrade.readErr.Load() == nil, Termination: contract.TermEOF},
			ServerToClient: contract.BodyAccounting{Declared: -1, Received: s2c, Forwarded: s2c, Complete: upgrade.writeErr.Load() == nil, Termination: contract.TermEOF},
		}
		if !upg.ClientToServer.Complete {
			upg.ClientToServer.Termination = contract.TermClientAborted
			reasons = append(reasons, "upgrade_client_stream_error")
		}
		if !upg.ServerToClient.Complete {
			upg.ServerToClient.Termination = contract.TermClientWriteError
			reasons = append(reasons, "upgrade_server_stream_error")
		}
	}
	if status == 0 {
		status = http.StatusOK
	}

	trailers := map[string][]string(nil)
	if len(r.Trailer) > 0 && end != endInProgress {
		// Request trailers are complete only once the body ended; an
		// open-stage record (built while the body may still arrive) has none.
		trailers = map[string][]string(r.Trailer.Clone())
	}
	completeness := contract.Completeness{Status: contract.CompletenessComplete}
	if len(reasons) > 0 || !reqBody.Complete || !respBody.Complete {
		completeness.Status = contract.CompletenessIncomplete
		if len(reasons) == 0 {
			reasons = append(reasons, "body_incomplete")
		}
		completeness.Reasons = reasons
	}
	return contract.ProducerRecord{
		Format:        contract.FormatProducerRecordV2,
		Kind:          contract.KindHTTPTransaction,
		CapturePolicy: m.cfg.CapturePolicy,
		ObservedAt:    observed,
		CompletedAt:   completed,
		Completeness:  completeness,
		HTTP: &contract.HTTPTransaction{
			Connection:      conn,
			ClientIdentity:  pr.identity,
			ForwardedClaims: nilIfEmpty(claims),
			StreamSeq:       pr.streamSeq,
			Request: contract.HTTPRequest{
				Method: r.Method, Scheme: scheme, Host: r.Host, RequestURI: r.RequestURI, Proto: r.Proto,
				Headers: map[string][]string(headers), Trailers: trailers, TransferEncoding: r.TransferEncoding,
				ExpectContinue: expectContinue, Body: reqBody,
			},
			Response: contract.HTTPResponse{
				Status: status, Origin: origin, SentryReason: sentryReason, HeaderSent: headerSent,
				Headers: map[string][]string(respHeaders), FirstByteAt: timePtr(firstByte), Body: respBody, Modifications: respMods,
			},
			Upgrade:  upg,
			Upstream: upstream,
			Decision: contract.PolicyDecision{
				PolicySetRevision: decision.SetRevision, Evaluated: decision.Evaluated, Matches: decision.Matches,
				Detections:  decision.Detections,
				Disposition: disposition, Canonicalization: contract.CanonicalizationVersion,
				PathDeterminate: pathRes.Determinate, QueryDeterminate: queryRes.Determinate,
				Inspection: decision.Inspection,
			},
			Probe: probe,
		},
	}
}

// openStage turns a record built while the transaction is still open into
// its open-stage form: counters so far, no bytes (they arrive as stream
// segments), nothing called complete.
func openStage(rec *contract.ProducerRecord) {
	h := rec.HTTP
	h.Stage = contract.StageOpen
	rec.Blobs = []contract.BlobRef{}
	rec.Completeness = contract.Completeness{Status: contract.CompletenessIncomplete, Reasons: []string{"transaction_open"}}
	bodies := []*contract.BodyAccounting{&h.Request.Body, &h.Response.Body}
	if h.Upgrade != nil {
		bodies = append(bodies, &h.Upgrade.ClientToServer, &h.Upgrade.ServerToClient)
	}
	for _, b := range bodies {
		b.Retained, b.SHA256, b.Part, b.Complete, b.Termination = 0, "", "", false, contract.TermInProgress
	}
	if rb := &h.Request.Body; rb.Declared == 0 && rb.Received == 0 {
		rb.Complete, rb.Termination = true, contract.TermNoBody
	}
	if !h.Response.HeaderSent {
		h.Response.Status, h.Response.Headers = 0, map[string][]string{}
	}
	h.Response.Trailers = nil
}

func responseTrailers(t *responseTap) map[string][]string {
	h := t.w.Header()
	out := map[string][]string{}
	for _, list := range h.Values("Trailer") {
		for _, name := range strings.Split(list, ",") {
			name = http.CanonicalHeaderKey(strings.TrimSpace(name))
			if v := h.Values(name); name != "" && len(v) > 0 {
				out[name] = append([]string(nil), v...)
			}
		}
	}
	for k, v := range h {
		if strings.HasPrefix(k, http.TrailerPrefix) {
			out[http.CanonicalHeaderKey(strings.TrimPrefix(k, http.TrailerPrefix))] = append([]string(nil), v...)
		}
	}
	return out
}

func nilIfEmpty(m map[string][]string) map[string][]string {
	if len(m) == 0 {
		return nil
	}
	return m
}

func timePtr(t time.Time) *time.Time {
	if t.IsZero() {
		return nil
	}
	return &t
}

func truncate(s string, n int) string {
	if len(s) > n {
		return s[:n]
	}
	return s
}

func appendReason(reasons []string, r string) []string {
	for _, x := range reasons {
		if x == r {
			return reasons
		}
	}
	return append(reasons, r)
}

// PolicyDigest returns a stable digest of capture configuration.
func PolicyDigest(cfg Config) string {
	profile := "semantic_full"
	if cfg.CaptureMode == CaptureModeHitOnly {
		profile = CaptureModeHitOnly
	}
	keys := []string{
		"profile=" + profile,
		"failure_policy=" + cfg.FailurePolicy,
		fmt.Sprintf("drain_timeout=%s", cfg.DrainTimeout),
		fmt.Sprintf("drain_max_bytes=%d", cfg.DrainMaxBytes),
		fmt.Sprintf("deny_drain_bytes=%d", cfg.DenyDrainBytes),
		fmt.Sprintf("deny_drain_timeout=%s", cfg.DenyDrainTimeout),
		fmt.Sprintf("upgrade_idle=%s", cfg.UpgradeIdle),
		fmt.Sprintf("body_idle=%s", cfg.BodyIdle),
	}
	sort.Strings(keys)
	sum := sha256.Sum256([]byte(strings.Join(keys, "\n")))
	return hex.EncodeToString(sum[:])
}

type statusRecorder struct {
	http.ResponseWriter
	status int
}

func (s *statusRecorder) WriteHeader(code int) {
	if s.status == 0 {
		s.status = code
	}
	s.ResponseWriter.WriteHeader(code)
}

func (s *statusRecorder) Write(p []byte) (int, error) {
	if s.status == 0 {
		s.status = http.StatusOK
	}
	return s.ResponseWriter.Write(p)
}

func (s *statusRecorder) Unwrap() http.ResponseWriter { return s.ResponseWriter }

// shapeExcluded reports whether a request's shape is left out of what the
// gateway reports: its client is one of the configured tester sources.
func (m *Middleware) shapeExcluded(client policy.Client) bool {
	if !client.Resolved {
		return false
	}
	for _, prefix := range m.cfg.ShapeExclude {
		if prefix.Contains(client.Addr.Unmap()) {
			return true
		}
	}
	return false
}

func (m *Middleware) recordShape(observed time.Time, r *http.Request, pathRes contract.PathResult, queryRes contract.QueryResult, bodyPrefix []byte, status int) {
	if status == 0 {
		status = http.StatusOK
	}
	var keys []string
	var fields []FieldSample
	if queryRes.Determinate && len(queryRes.Params) > 0 {
		seen := map[string]bool{}
		for _, p := range queryRes.Params {
			if p.Name == "" {
				continue
			}
			if !seen[p.Name] && len(keys) < 16 {
				seen[p.Name] = true
				keys = append(keys, truncate(p.Name, 64))
			}
			if len(fields) < 24 {
				fields = append(fields, ClassifyFieldBytes("query", p.Name, []byte(p.Value)))
			}
		}
		sort.Strings(keys)
	}
	rawCT := r.Header.Get("Content-Type")
	ct := rawCT
	if semi := strings.IndexByte(ct, ';'); semi >= 0 {
		ct = strings.TrimSpace(ct[:semi])
	}
	fields = append(fields, collectHeaderFieldSamples(r.Header)...)
	fields = append(fields, collectBodyFieldSamples(rawCT, bodyPrefix)...)
	if len(fields) > 48 {
		fields = fields[:48]
	}
	p := pathRes.Canonical
	if !pathRes.Determinate {
		p = "<indeterminate>"
	}
	m.shapes.add(RequestShape{
		ObservedAt:    observed,
		Method:        r.Method,
		CanonicalPath: truncate(p, 256),
		QueryKeys:     keys,
		ContentType:   truncate(ct, 64),
		Fields:        fields,
		Status:        status,
	})
}
