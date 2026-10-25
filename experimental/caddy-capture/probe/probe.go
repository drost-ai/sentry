// Package probe is the EC-02 capture-feasibility prototype's observation
// layer. It is experimental research code in a separate Go module: nothing
// here is linked into the shipped Sentry binaries.
//
// It records, per accepted connection, what is observable at two points —
// the raw transport connection before TLS (encrypted bytes) and the
// connection after the TLS listener (decrypted pre-parser bytes) — and, per
// request, what the HTTP handler sees. It stores counts, digests and at most
// a short hex prefix of synthetic test traffic, never payloads.
package probe

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"io"
	"net"
	"net/http"
	"sort"
	"sync"
	"sync/atomic"
	"time"
)

// Layers.
const (
	PreTLS  = "pre_tls"
	PostTLS = "post_tls"
)

// ConnObs is what one layer observed on one connection.
type ConnObs struct {
	Conn         uint64    `json:"conn"`
	Layer        string    `json:"layer"`
	Type         string    `json:"go_type"`
	Remote       string    `json:"remote"`
	BytesRead    int64     `json:"bytes_read"`
	BytesWritten int64     `json:"bytes_written"`
	FirstRead    string    `json:"first_read_hex,omitempty"`
	ReadSHA256   string    `json:"read_sha256,omitempty"`
	ReadErr      string    `json:"read_error,omitempty"`
	WriteErr     string    `json:"write_error,omitempty"`
	HalfClosed   bool      `json:"peer_half_closed"`
	TLS          *TLSObs   `json:"tls,omitempty"`
	AcceptedAt   time.Time `json:"accepted_at"`
	ClosedAt     time.Time `json:"closed_at"`
}

// TLSObs is TLS state visible at a layer.
type TLSObs struct {
	HandshakeComplete bool   `json:"handshake_complete"`
	Version           string `json:"version,omitempty"`
	ALPN              string `json:"alpn,omitempty"`
	ServerName        string `json:"server_name,omitempty"`
	PeerCertificates  int    `json:"peer_certificates"`
	Verified          bool   `json:"verified_chains"`
}

// ReqObs is what an HTTP handler observed for one request.
type ReqObs struct {
	Stack      string `json:"stack"`
	Conn       uint64 `json:"conn"`
	Proto      string `json:"proto"`
	Method     string `json:"method"`
	URI        string `json:"uri"`
	StreamTag  string `json:"stream_tag,omitempty"`
	TLSVisible bool   `json:"tls_visible"`
	ALPN       string `json:"alpn,omitempty"`
	ClientCert bool   `json:"client_certificate"`
	BodyBytes  int64  `json:"body_bytes"`
	Canceled   bool   `json:"context_canceled"`
}

// Recorder collects observations for one stack.
type Recorder struct {
	Stack  string
	mu     sync.Mutex
	conns  []*connState
	reqs   []ReqObs
	byAddr map[string]uint64
	next   atomic.Uint64
}

// NewRecorder creates a recorder.
func NewRecorder(stack string) *Recorder {
	return &Recorder{Stack: stack, byAddr: map[string]uint64{}}
}

type connState struct {
	mu  sync.Mutex
	obs ConnObs
	h   io.Writer
	sum func() string
}

// Snapshot returns the observations so far, connections ordered by ID.
func (r *Recorder) Snapshot() ([]ConnObs, []ReqObs) {
	r.mu.Lock()
	defer r.mu.Unlock()
	var conns []ConnObs
	for _, c := range r.conns {
		c.mu.Lock()
		o := c.obs
		o.ReadSHA256 = c.sum()
		c.mu.Unlock()
		conns = append(conns, o)
	}
	sort.Slice(conns, func(i, j int) bool {
		if conns[i].Conn != conns[j].Conn {
			return conns[i].Conn < conns[j].Conn
		}
		return conns[i].Layer < conns[j].Layer
	})
	return conns, append([]ReqObs(nil), r.reqs...)
}

// ConnFor returns the connection ID registered for a remote address.
func (r *Recorder) ConnFor(remote string) uint64 {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.byAddr[remote]
}

// AddRequest records a handler observation.
func (r *Recorder) AddRequest(o ReqObs) {
	o.Stack = r.Stack
	r.mu.Lock()
	r.reqs = append(r.reqs, o)
	r.mu.Unlock()
}

// Listener wraps a listener at one layer.
type Listener struct {
	net.Listener
	R     *Recorder
	Layer string
}

// Accept wraps the accepted connection.
func (l Listener) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	return l.R.wrap(c, l.Layer), nil
}

func (r *Recorder) wrap(c net.Conn, layer string) net.Conn {
	h := sha256.New()
	st := &connState{h: h, sum: func() string { return hex.EncodeToString(h.Sum(nil)) }}
	st.obs = ConnObs{Layer: layer, Type: typeName(c), Remote: c.RemoteAddr().String(), AcceptedAt: time.Now().UTC()}
	r.mu.Lock()
	if layer == PreTLS {
		st.obs.Conn = r.next.Add(1)
		r.byAddr[st.obs.Remote] = st.obs.Conn
	} else {
		st.obs.Conn = r.byAddr[st.obs.Remote]
	}
	r.conns = append(r.conns, st)
	r.mu.Unlock()
	if tc, ok := c.(*tls.Conn); ok {
		return &tlsLayerConn{Conn: tc, st: st}
	}
	return &layerConn{Conn: c, st: st}
}

func typeName(c net.Conn) string {
	switch c.(type) {
	case *tls.Conn:
		return "*tls.Conn"
	case *net.TCPConn:
		return "*net.TCPConn"
	}
	return "other"
}

type layerConn struct {
	net.Conn
	st *connState
}

func (c *layerConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	c.st.read(p[:n], err)
	return n, err
}

func (c *layerConn) Write(p []byte) (int, error) {
	n, err := c.Conn.Write(p)
	c.st.wrote(n, err)
	return n, err
}

func (c *layerConn) Close() error {
	c.st.closed()
	return c.Conn.Close()
}

// tlsLayerConn wraps a *tls.Conn above the TLS listener. Reads trigger the
// handshake; ConnectionState is forwarded so servers can recover TLS state.
type tlsLayerConn struct {
	*tls.Conn
	st *connState
}

func (c *tlsLayerConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	c.st.read(p[:n], err)
	c.st.tlsState(c.Conn.ConnectionState())
	return n, err
}

func (c *tlsLayerConn) Write(p []byte) (int, error) {
	n, err := c.Conn.Write(p)
	c.st.wrote(n, err)
	return n, err
}

func (c *tlsLayerConn) Close() error {
	c.st.tlsState(c.Conn.ConnectionState())
	c.st.closed()
	return c.Conn.Close()
}

// NetConn exposes the raw connection (as *tls.Conn does).
func (c *tlsLayerConn) NetConn() net.Conn { return c.Conn.NetConn() }

func (s *connState) read(p []byte, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(p) > 0 {
		if s.obs.BytesRead == 0 {
			n := len(p)
			if n > 24 {
				n = 24
			}
			s.obs.FirstRead = hex.EncodeToString(p[:n])
		}
		s.obs.BytesRead += int64(len(p))
		s.h.Write(p)
	}
	if err == io.EOF {
		s.obs.HalfClosed = true
	} else if err != nil && s.obs.ReadErr == "" {
		s.obs.ReadErr = classify(err)
	}
}

func (s *connState) wrote(n int, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.obs.BytesWritten += int64(n)
	if err != nil && s.obs.WriteErr == "" {
		s.obs.WriteErr = classify(err)
	}
}

func (s *connState) tlsState(cs tls.ConnectionState) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.obs.TLS = &TLSObs{HandshakeComplete: cs.HandshakeComplete, ALPN: cs.NegotiatedProtocol, ServerName: cs.ServerName, PeerCertificates: len(cs.PeerCertificates), Verified: len(cs.VerifiedChains) > 0}
	if cs.HandshakeComplete {
		s.obs.TLS.Version = tls.VersionName(cs.Version)
	}
}

func (s *connState) closed() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.obs.ClosedAt.IsZero() {
		s.obs.ClosedAt = time.Now().UTC()
	}
}

// classify reduces an error to a stable class without addresses.
func classify(err error) string {
	msg := err.Error()
	for _, k := range []string{
		"first record does not look like a TLS handshake", "protocol version not supported", "unsupported versions",
		"bad certificate", "unknown certificate authority", "i/o timeout", "connection reset by peer", "broken pipe",
		"use of closed network connection", "handshake failure", "no application protocol",
	} {
		if contains(msg, k) {
			return k
		}
	}
	if len(msg) > 80 {
		msg = msg[:80]
	}
	return msg
}

func contains(s, sub string) bool {
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return true
		}
	}
	return false
}

// Handler records the handler-level view and passes the request on.
func Handler(r *Recorder, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		obs := RequestObs(r, req)
		cw := &countingBody{ReadCloser: req.Body}
		req.Body = cw
		// ReverseProxy panics with http.ErrAbortHandler when the client
		// goes away mid-response; record before the panic propagates.
		defer func() {
			obs.BodyBytes = cw.n
			obs.Canceled = req.Context().Err() != nil
			r.AddRequest(obs)
		}()
		next.ServeHTTP(w, req)
	})
}

// RequestObs builds the handler observation for req.
func RequestObs(r *Recorder, req *http.Request) ReqObs {
	o := ReqObs{Conn: r.ConnFor(req.RemoteAddr), Proto: req.Proto, Method: req.Method, URI: req.RequestURI, StreamTag: req.Header.Get("X-Stream")}
	cs := req.TLS
	if cs == nil {
		if f, ok := req.Context().Value(tlsStateKey{}).(func() *tls.ConnectionState); ok {
			cs = f()
		}
	}
	if cs != nil {
		o.TLSVisible, o.ALPN, o.ClientCert = true, cs.NegotiatedProtocol, len(cs.PeerCertificates) > 0
	}
	return o
}

type tlsStateKey struct{}

// ConnContext recovers TLS state for a wrapped post-TLS connection (the
// standard-library variant of Caddy's technique).
func ConnContext(ctx context.Context, c net.Conn) context.Context {
	if tc, ok := c.(*tlsLayerConn); ok {
		return context.WithValue(ctx, tlsStateKey{}, func() *tls.ConnectionState { cs := tc.Conn.ConnectionState(); return &cs })
	}
	return ctx
}

type countingBody struct {
	io.ReadCloser
	n int64
}

func (b *countingBody) Read(p []byte) (int, error) {
	n, err := b.ReadCloser.Read(p)
	b.n += int64(n)
	return n, err
}
