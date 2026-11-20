// Package listener is the gateway's connection layer (E02 EC-03). It
// accepts TCP connections, keeps the actual socket peer before any
// transformation, applies a restricted PROXY protocol v2 sender rule or a
// trusted L7 proxy rule, performs the TLS handshake itself, and hands
// completed connections to net/http. The *tls.Conn itself is handed over
// (never a wrapper), so standard-library HTTP/2 negotiation and TLS state
// are unchanged.
//
// Connections that produce no HTTP transaction — a sender that is not
// allowed, an invalid PROXY header, a failed handshake, bytes the HTTP parser
// rejects — are reported as connection records (metadata only).
package listener

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/drost-ai/sentry/internal/contract"
)

// Spec configures one listener.
type Spec struct {
	ID   string
	Kind string // contract.ListenerDirect, ListenerProxyV2, ListenerL7Trusted
	// TLS, when set, makes the gateway terminate TLS on this listener.
	TLS *tls.Config
	// TLSChannelScope enables a channel commitment for audited HTTP capture
	// on this resolved PROXY v2 TLS listener.
	TLSChannelScope string
	// AllowedSenders (proxy_v2) are the only peers that may connect; each
	// must send a PROXY v2 header.
	AllowedSenders []netip.Prefix
	// TrustedProxies (l7_trusted) are the peers whose forwarding assertion
	// is evaluated, after OriginAuthDigest authenticates them.
	TrustedProxies   []netip.Prefix
	OriginAuthDigest []byte // SHA-256 of the proxy's origin token
	TrustRule        string
	TrustRevision    int

	ProxyHeaderTimeout  time.Duration
	MaxProxyHeaderBytes int
	HandshakeTimeout    time.Duration
	// MaxPending bounds connections being prepared (PROXY header, TLS
	// handshake) at once; accepting pauses when it is reached.
	MaxPending int
}

func (s *Spec) defaults() {
	if s.ProxyHeaderTimeout <= 0 {
		s.ProxyHeaderTimeout = 3 * time.Second
	}
	if s.MaxProxyHeaderBytes <= 0 {
		s.MaxProxyHeaderBytes = 512
	}
	if s.HandshakeTimeout <= 0 {
		s.HandshakeTimeout = 10 * time.Second
	}
	if s.MaxPending <= 0 {
		s.MaxPending = 1024
	}
	if s.TrustRule == "" {
		s.TrustRule, s.TrustRevision = contract.DirectTrustRule, 1
	}
}

// Meta is what the listener knows about one connection. It travels with the
// connection to the HTTP handler through ConnContext.
type Meta struct {
	ConnID     string
	Listener   contract.ListenerInfo
	Peer       netip.AddrPort
	Local      string
	AcceptedAt time.Time
	Proxy      *contract.ProxyHeader
	// identity is the connection-level identity (direct or PROXY v2). For
	// an l7_trusted listener it is the direct peer, refined per request by
	// Resolve.
	identity          contract.ClientIdentity
	TLS               *contract.TLSHandshake
	tlsChannelBinding string
	spec              *Spec
	raw               *countingConn
	requests          atomic.Int64
	streams           atomic.Int64
	// active is set when net/http reads request bytes (StateActive).
	active atomic.Bool
}

// Identity returns the connection-level client identity.
func (m *Meta) Identity() contract.ClientIdentity { return m.identity }

// Spec returns the listener rule that accepted the connection.
func (m *Meta) Spec() *Spec { return m.spec }

// TLSChannelBinding is recorded only in opt-in HTTP capture evidence.
func (m *Meta) TLSChannelBinding() string { return m.tlsChannelBinding }

// NextStream returns the next logical stream sequence on the connection
// (1, 2, ...) and counts the request. It is not an HTTP/2 wire stream ID.
func (m *Meta) NextStream() int {
	m.requests.Add(1)
	return int(m.streams.Add(1))
}

// Connection returns the contract connection description.
func (m *Meta) Connection() contract.Connection {
	c := contract.Connection{ConnectionID: m.ConnID, PeerAddress: m.Peer.String(), PeerIP: m.Peer.Addr().String(), PeerPort: strconv.Itoa(int(m.Peer.Port())), LocalAddress: m.Local}
	li := m.Listener
	c.Listener = &li
	if m.Proxy != nil {
		p := *m.Proxy
		c.Proxy = &p
	}
	return c
}

// Recorder receives connection records.
type Recorder func(contract.ConnectionRecord)

// Listener is a net.Listener that prepares connections before net/http
// sees them.
type Listener struct {
	spec   Spec
	raw    net.Listener
	reg    *Registry
	record Recorder

	ready  chan net.Conn
	errc   chan error
	sem    chan struct{}
	done   chan struct{}
	closeO sync.Once
	wg     sync.WaitGroup

	Stats Stats
}

// Stats are listener counters.
type Stats struct {
	Accepted         atomic.Int64
	SenderRefused    atomic.Int64
	ProxyRejected    atomic.Int64
	HandshakeFailed  atomic.Int64
	ConnectionsReady atomic.Int64
}

// New wraps raw. Records go to record; reg links connections to Meta for
// ConnContext and ConnState (one registry may serve several listeners).
func New(raw net.Listener, spec Spec, reg *Registry, record Recorder) *Listener {
	spec.defaults()
	l := &Listener{spec: spec, raw: raw, reg: reg, record: record, ready: make(chan net.Conn), errc: make(chan error, 1),
		sem: make(chan struct{}, spec.MaxPending), done: make(chan struct{})}
	l.wg.Add(1)
	go l.acceptLoop()
	return l
}

// Addr implements net.Listener.
func (l *Listener) Addr() net.Addr { return l.raw.Addr() }

// Close stops accepting and waits for pending preparations.
func (l *Listener) Close() error {
	var err error
	l.closeO.Do(func() {
		close(l.done)
		err = l.raw.Close()
		l.wg.Wait()
	})
	return err
}

// Accept returns the next prepared connection.
func (l *Listener) Accept() (net.Conn, error) {
	select {
	case c := <-l.ready:
		return c, nil
	case err := <-l.errc:
		return nil, err
	case <-l.done:
		return nil, net.ErrClosed
	}
}

func (l *Listener) acceptLoop() {
	defer l.wg.Done()
	for {
		select {
		case l.sem <- struct{}{}:
		case <-l.done:
			return
		}
		c, err := l.raw.Accept()
		if err != nil {
			<-l.sem
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				continue
			}
			select {
			case l.errc <- err:
			case <-l.done:
			}
			return
		}
		l.Stats.Accepted.Add(1)
		l.wg.Add(1)
		go func() {
			defer l.wg.Done()
			defer func() { <-l.sem }()
			l.prepare(c)
		}()
	}
}

var lowerB32 = func() func([]byte) string {
	const alphabet = "abcdefghijklmnopqrstuvwxyz234567"
	return func(b []byte) string {
		var out strings.Builder
		var buffer, bits uint
		for _, x := range b {
			buffer = buffer<<8 | uint(x)
			bits += 8
			for bits >= 5 {
				out.WriteByte(alphabet[(buffer>>(bits-5))&31])
				bits -= 5
			}
		}
		if bits > 0 {
			out.WriteByte(alphabet[(buffer<<(5-bits))&31])
		}
		return out.String()
	}
}()

// NewConnID returns a fresh 26-character connection identifier.
func NewConnID() string {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		panic(err)
	}
	return lowerB32(b[:])
}

func (l *Listener) prepare(c net.Conn) {
	peer, _ := netip.ParseAddrPort(c.RemoteAddr().String())
	peer = netip.AddrPortFrom(peer.Addr().Unmap(), peer.Port())
	cc := &countingConn{Conn: c}
	m := &Meta{ConnID: NewConnID(), Listener: contract.ListenerInfo{ID: l.spec.ID, Kind: l.spec.Kind}, Peer: peer, Local: c.LocalAddr().String(), AcceptedAt: time.Now().UTC(), spec: &l.spec, raw: cc}
	m.identity = contract.ClientIdentity{Method: contract.MethodDirect, TrustRule: l.spec.TrustRule, TrustRevision: l.spec.TrustRevision, IP: peer.Addr().String(), Port: int(peer.Port()), Resolution: contract.ResolutionResolved}
	var conn net.Conn = cc
	if l.spec.Kind == contract.ListenerProxyV2 {
		if !contains(l.spec.AllowedSenders, peer.Addr()) {
			l.Stats.SenderRefused.Add(1)
			m.Proxy = &contract.ProxyHeader{Version: 2, Outcome: contract.ProxySenderNotAllowed}
			m.identity = unresolved(&l.spec, contract.UnresolvedSenderNotAllowed)
			c.Close()
			l.emit(m, contract.ConnSenderNotAllowed, nil)
			return
		}
		c.SetReadDeadline(time.Now().Add(l.spec.ProxyHeaderTimeout))
		res, err := ReadProxyV2(cc, l.spec.MaxProxyHeaderBytes)
		c.SetReadDeadline(time.Time{})
		m.Proxy = &res.Header
		if err != nil {
			l.Stats.ProxyRejected.Add(1)
			switch {
			case errors.Is(err, ErrProxyOversized):
				m.Proxy.Outcome = contract.ProxyOversized
			case isTimeout(err):
				m.Proxy.Outcome = contract.ProxyTimeout
			default:
				m.Proxy.Outcome = contract.ProxyInvalid
			}
			m.identity = unresolved(&l.spec, contract.UnresolvedProxyInvalid)
			c.Close()
			l.emit(m, contract.ConnProxyInvalid, nil)
			return
		}
		switch m.Proxy.Outcome {
		case contract.ProxyAccepted:
			m.identity = contract.ClientIdentity{Method: contract.MethodProxyProtocolV2, TrustRule: l.spec.TrustRule, TrustRevision: l.spec.TrustRevision,
				IP: res.Source.Addr().String(), Port: int(res.Source.Port()), Resolution: contract.ResolutionResolved, Assertion: "proxy_v2_source"}
		case contract.ProxyLocal:
			m.identity = unresolved(&l.spec, contract.UnresolvedProxyLocal)
		default:
			m.identity = unresolved(&l.spec, contract.UnresolvedProxyFamily)
		}
	}
	if l.spec.TLS != nil {
		var offered []string
		cfg := l.spec.TLS.Clone()
		inner := cfg.GetConfigForClient
		cfg.GetConfigForClient = func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
			offered = append([]string(nil), hello.SupportedProtos...)
			if inner != nil {
				return inner(hello)
			}
			return nil, nil
		}
		tc := tls.Server(conn, cfg)
		ctx, cancel := context.WithTimeout(context.Background(), l.spec.HandshakeTimeout)
		err := tc.HandshakeContext(ctx)
		cancel()
		st := tc.ConnectionState()
		m.TLS = handshakeOf(st, offered)
		if err != nil {
			l.Stats.HandshakeFailed.Add(1)
			m.TLS.Outcome, m.TLS.Error = "failed", TLSErrorClass(err)
			tc.Close()
			outcome := contract.ConnHandshakeFailed
			if m.TLS.Error == "not_tls" {
				outcome = contract.ConnNotTLS
			}
			l.emit(m, outcome, nil)
			return
		}
		if l.spec.TLSChannelScope != "" && m.Proxy != nil && m.Proxy.Outcome == contract.ProxyAccepted &&
			m.identity.Resolved() && st.Version == tls.VersionTLS13 {
			m.tlsChannelBinding = tlsChannelBinding(&st, l.spec.TLSChannelScope)
		}
		conn = tc
	}
	l.reg.put(conn, m)
	l.Stats.ConnectionsReady.Add(1)
	select {
	case l.ready <- conn:
	case <-l.done:
		l.reg.take(conn)
		conn.Close()
	}
}

// A fresh or resumed TLS 1.3 handshake has its own exporter. Keep only a
// hash prefix under a dedicated label and scope. The peer can derive the
// commitment, so it cannot serve as a secret or authorization.
func tlsChannelBinding(state *tls.ConnectionState, scope string) string {
	material, err := state.ExportKeyingMaterial("EXPORTER-Drost-Sentry-Evidence-Channel-v1", []byte(scope), 32)
	if err != nil {
		return ""
	}
	digest := sha256.Sum256(material)
	clear(material)
	return lowerB32(digest[:16])
}

func unresolved(s *Spec, reason string) contract.ClientIdentity {
	return contract.ClientIdentity{Method: contract.MethodNone, TrustRule: s.TrustRule, TrustRevision: s.TrustRevision, Resolution: contract.ResolutionUnresolved, Reason: reason}
}

func handshakeOf(st tls.ConnectionState, offered []string) *contract.TLSHandshake {
	h := &contract.TLSHandshake{Outcome: "completed", ServerName: truncate(st.ServerName, 255), OfferedALPN: boundStrings(offered, 16, 32),
		NegotiatedALPN: st.NegotiatedProtocol, ClientCertPresent: len(st.PeerCertificates) > 0, ClientCertVerified: len(st.VerifiedChains) > 0}
	if st.HandshakeComplete {
		h.Version, h.CipherSuite = tls.VersionName(st.Version), tls.CipherSuiteName(st.CipherSuite)
	}
	return h
}

// TLSErrorClass reduces a handshake error to a stable class (no addresses
// or certificate contents).
func TLSErrorClass(err error) string {
	var rhe tls.RecordHeaderError
	if errors.As(err, &rhe) {
		return "not_tls"
	}
	var ae tls.AlertError
	if errors.As(err, &ae) {
		return "alert_" + strings.ReplaceAll(strings.TrimPrefix(ae.Error(), "tls: "), " ", "_")
	}
	var ue x509.UnknownAuthorityError
	var ce x509.CertificateInvalidError
	switch {
	case errors.As(err, &ue):
		return "client_certificate_unknown_authority"
	case errors.As(err, &ce):
		return "client_certificate_invalid"
	case isTimeout(err) || errors.Is(err, context.DeadlineExceeded):
		return "handshake_timeout"
	}
	msg := err.Error()
	for _, k := range []struct{ match, class string }{
		{"client offered only unsupported versions", "client_offered_unsupported_versions"},
		{"no cipher suite supported", "no_shared_cipher_suite"},
		{"no application protocol", "no_application_protocol"},
		{"client didn't provide a certificate", "client_certificate_required"},
		{"EOF", "client_closed_during_handshake"},
		{"connection reset", "connection_reset"},
	} {
		if strings.Contains(msg, k.match) {
			return k.class
		}
	}
	return "handshake_failed"
}

func isTimeout(err error) bool {
	var ne net.Error
	return errors.As(err, &ne) && ne.Timeout()
}

// emit reports a connection that produced no HTTP transaction.
func (l *Listener) emit(m *Meta, outcome string, closedAt *time.Time) {
	if l.record == nil {
		return
	}
	l.record(m.record(outcome, closedAt))
}

func (m *Meta) record(outcome string, closedAt *time.Time) contract.ConnectionRecord {
	end := time.Now().UTC()
	if closedAt != nil {
		end = *closedAt
	}
	rec := contract.ConnectionRecord{
		ConnectionID: m.ConnID, Listener: m.Listener, PeerAddress: m.Peer.String(), PeerIP: m.Peer.Addr().String(), LocalAddress: m.Local,
		ClientIdentity: m.identity, TLS: m.TLS, Outcome: outcome, BytesRead: m.raw.read.Load(), BytesWritten: m.raw.written.Load(),
		AcceptedAt: m.AcceptedAt, ClosedAt: end,
	}
	if m.Proxy != nil {
		p := *m.Proxy
		rec.Proxy = &p
	}
	return rec
}

// Registry links connections handed to net/http to their Meta.
type Registry struct {
	mu     sync.Mutex
	conns  map[net.Conn]*Meta
	record Recorder
}

// NewRegistry creates a registry whose idle-close records go to record.
func NewRegistry(record Recorder) *Registry {
	return &Registry{conns: map[net.Conn]*Meta{}, record: record}
}

func (r *Registry) put(c net.Conn, m *Meta) {
	r.mu.Lock()
	r.conns[c] = m
	r.mu.Unlock()
}

func (r *Registry) get(c net.Conn) *Meta {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.conns[c]
}

func (r *Registry) take(c net.Conn) *Meta {
	r.mu.Lock()
	defer r.mu.Unlock()
	m := r.conns[c]
	delete(r.conns, c)
	return m
}

// Open reports how many connections are registered (tests, health).
func (r *Registry) Open() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.conns)
}

type ctxKey struct{}

// ConnContext attaches a connection's Meta; install as http.Server.ConnContext.
func (r *Registry) ConnContext(ctx context.Context, c net.Conn) context.Context {
	if m := r.get(c); m != nil {
		return context.WithValue(ctx, ctxKey{}, m)
	}
	return ctx
}

// ConnState releases a connection's Meta when net/http is done with it and
// records a connection that served no request; install as
// http.Server.ConnState. no_request_parsed means net/http read request bytes
// (StateActive) but no handler ran: the parser rejected them or the request
// never completed. For HTTP/2, StateActive marks the first opened stream,
// so a connection whose preface or frames opened no stream is no_request.
func (r *Registry) ConnState(c net.Conn, state http.ConnState) {
	if state == http.StateActive {
		if m := r.get(c); m != nil {
			m.active.Store(true)
		}
		return
	}
	if state != http.StateClosed && state != http.StateHijacked {
		return
	}
	m := r.take(c)
	if m == nil || state == http.StateHijacked || m.requests.Load() > 0 || r.record == nil {
		return
	}
	outcome := contract.ConnNoRequest
	if m.active.Load() {
		outcome = contract.ConnNoRequestParsed
	}
	r.record(m.record(outcome, nil))
}

// FromContext returns the Meta of the request's connection.
func FromContext(ctx context.Context) *Meta {
	m, _ := ctx.Value(ctxKey{}).(*Meta)
	return m
}

// countingConn counts transport bytes.
type countingConn struct {
	net.Conn
	read, written atomic.Int64
}

func (c *countingConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	c.read.Add(int64(n))
	return n, err
}

func (c *countingConn) Write(p []byte) (int, error) {
	n, err := c.Conn.Write(p)
	c.written.Add(int64(n))
	return n, err
}

func contains(prefixes []netip.Prefix, a netip.Addr) bool {
	for _, p := range prefixes {
		if p.Contains(a) {
			return true
		}
	}
	return false
}

func truncate(s string, n int) string {
	if len(s) > n {
		return s[:n]
	}
	return s
}

func boundStrings(in []string, max, maxLen int) []string {
	var out []string
	for _, s := range in {
		if len(out) == max {
			break
		}
		out = append(out, truncate(s, maxLen))
	}
	return out
}

// OriginAuthHeader carries the trusted L7 proxy's origin token. It is a
// Sentry credential: Resolve removes it from the request.
const OriginAuthHeader = "Sentry-Origin-Auth"

// DigestToken returns the SHA-256 digest used to compare origin tokens.
func DigestToken(token string) []byte {
	sum := sha256.Sum256([]byte(token))
	return sum[:]
}

// Resolve returns the client identity of one request on m's connection, the
// origin-authentication outcome and whether the request is admitted through
// the listener. Admission and attribution are separate questions: an
// l7_trusted listener admits only requests from a trusted proxy that
// presents the origin token (EC-14 EL-02; there is no implicit direct
// fallback), and an admitted request whose client assertion is missing or
// ambiguous keeps an unresolved identity. For l7_trusted listeners Resolve
// removes the origin token header from h, so it is neither recorded nor
// forwarded. On other listeners the connection-level identity applies and
// the connection layer has already enforced admission.
func Resolve(m *Meta, h http.Header) (contract.ClientIdentity, string, bool) {
	s := m.spec
	if s.Kind != contract.ListenerL7Trusted {
		return m.identity, "", true
	}
	tokens := h.Values(OriginAuthHeader)
	h.Del(OriginAuthHeader)
	if !contains(s.TrustedProxies, m.Peer.Addr()) {
		// Not a trusted proxy: its forwarding headers stay claims, an origin
		// token it sends proves nothing, and it is not admitted.
		return m.identity, "", false
	}
	auth := contract.OriginAuthVerified
	switch {
	case len(tokens) == 0:
		auth = contract.OriginAuthMissing
	case len(tokens) > 1 || subtle.ConstantTimeCompare(DigestToken(tokens[0]), s.OriginAuthDigest) != 1:
		auth = contract.OriginAuthInvalid
	}
	if auth != contract.OriginAuthVerified {
		return unresolved(s, contract.UnresolvedOriginAuth), auth, false
	}
	xff := h.Values("X-Forwarded-For")
	switch {
	case len(xff) == 0:
		return unresolved(s, contract.UnresolvedAssertionMissing), auth, true
	case len(xff) > 1:
		return unresolved(s, contract.UnresolvedAssertionViolation), auth, true
	}
	addr, port, ok := ParseXFFElement(rightmost(xff[0]))
	if !ok {
		return unresolved(s, contract.UnresolvedAssertionInvalid), auth, true
	}
	return contract.ClientIdentity{Method: contract.MethodTrustedL7Header, TrustRule: s.TrustRule, TrustRevision: s.TrustRevision,
		IP: addr.String(), Port: port, Resolution: contract.ResolutionResolved, Assertion: "xff_rightmost"}, auth, true
}

// rightmost returns the element after the last comma, without splitting the
// whole list (the line can be long and is attacker-influenced on the left).
func rightmost(line string) string {
	if i := strings.LastIndexByte(line, ','); i >= 0 {
		return strings.TrimSpace(line[i+1:])
	}
	return strings.TrimSpace(line)
}

// ParseXFFElement parses one X-Forwarded-For element: a.b.c.d,
// a.b.c.d:port, [v6]:port or bare v6. IPv4-mapped IPv6 normalizes to IPv4.
// Zones, obfuscated identifiers ("unknown", "_hidden"), unspecified,
// multicast and broadcast addresses are invalid.
func ParseXFFElement(s string) (netip.Addr, int, bool) {
	if s == "" || len(s) > 64 {
		return netip.Addr{}, 0, false
	}
	var addr netip.Addr
	port := 0
	if ap, err := netip.ParseAddrPort(s); err == nil {
		addr, port = ap.Addr(), int(ap.Port())
	} else if a, err := netip.ParseAddr(s); err == nil {
		addr = a
	} else {
		return netip.Addr{}, 0, false
	}
	addr = addr.Unmap()
	if !usableClient(addr) {
		return netip.Addr{}, 0, false
	}
	return addr, port, true
}

// ErrBadSpec reports an unusable listener specification.
var ErrBadSpec = errors.New("listener specification")

// Validate checks the specification.
func (s *Spec) Validate() error {
	if !contract.ValidName(s.ID) {
		return fmt.Errorf("%w: id must match the name grammar", ErrBadSpec)
	}
	switch s.Kind {
	case contract.ListenerDirect:
		if len(s.AllowedSenders) > 0 || len(s.TrustedProxies) > 0 {
			return fmt.Errorf("%w: a direct listener has no senders or trusted proxies", ErrBadSpec)
		}
	case contract.ListenerProxyV2:
		if len(s.AllowedSenders) == 0 {
			return fmt.Errorf("%w: a proxy_v2 listener needs allowed_senders", ErrBadSpec)
		}
	case contract.ListenerL7Trusted:
		if len(s.TrustedProxies) == 0 || len(s.OriginAuthDigest) != sha256.Size {
			return fmt.Errorf("%w: an l7_trusted listener needs trusted_proxies and an origin token", ErrBadSpec)
		}
	default:
		return fmt.Errorf("%w: unknown kind %q", ErrBadSpec, s.Kind)
	}
	if s.Kind != contract.ListenerDirect && (!contract.ValidName(s.TrustRule) || s.TrustRule == contract.DirectTrustRule || s.TrustRevision < 1) {
		return fmt.Errorf("%w: a proxy listener needs its own trust rule and revision", ErrBadSpec)
	}
	return nil
}
