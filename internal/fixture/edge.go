package fixture

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/tls"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httputil"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// The edge fixtures below are labeled simulations of upstream network
// components, used to exercise the gateway's restricted PROXY v2 listener
// and trusted L7 listener with real TCP connections. They are not, and do
// not qualify, any cloud load balancer, CDN or ingress product.

// ProxyV2 sender modes.
const (
	SenderNormal = "normal" // assert the real client address
	SenderLocal  = "local"  // send a LOCAL command (health check form)
	SenderNone   = "none"   // send no header at all
	SenderBroken = "broken" // send a truncated header
)

// ProxyV2Sender is a TCP proxy that prefixes each connection to its target
// with a PROXY protocol v2 header naming the client's actual source
// address (a simulation of a PROXY-v2-capable L4 load balancer).
type ProxyV2Sender struct {
	Target string
	mode   atomic.Value
	ln     net.Listener
	wg     sync.WaitGroup
	// Conns counts accepted client connections.
	Conns atomic.Int64
}

// NewProxyV2Sender listens on listen and forwards to target.
func NewProxyV2Sender(listen, target string) (*ProxyV2Sender, error) {
	ln, err := net.Listen("tcp", listen)
	if err != nil {
		return nil, err
	}
	s := &ProxyV2Sender{Target: target, ln: ln}
	s.mode.Store(SenderNormal)
	go s.serve()
	return s, nil
}

// SetMode changes how later connections are prefixed.
func (s *ProxyV2Sender) SetMode(mode string) { s.mode.Store(mode) }

// Addr is the sender's listening address.
func (s *ProxyV2Sender) Addr() string { return s.ln.Addr().String() }

// Close stops the sender.
func (s *ProxyV2Sender) Close() error {
	err := s.ln.Close()
	s.wg.Wait()
	return err
}

func (s *ProxyV2Sender) serve() {
	for {
		c, err := s.ln.Accept()
		if err != nil {
			return
		}
		s.Conns.Add(1)
		s.wg.Add(1)
		go func() {
			defer s.wg.Done()
			s.relay(c)
		}()
	}
}

func (s *ProxyV2Sender) relay(c net.Conn) {
	defer c.Close()
	up, err := net.DialTimeout("tcp", s.Target, 5*time.Second)
	if err != nil {
		return
	}
	defer up.Close()
	src, _ := netip.ParseAddrPort(c.RemoteAddr().String())
	dst, _ := netip.ParseAddrPort(c.LocalAddr().String())
	hdr := encodeProxyV2(src, dst)
	switch s.mode.Load().(string) {
	case SenderLocal:
		hdr = append(append([]byte{}, proxySig...), 0x20, 0x00, 0x00, 0x00)
	case SenderNone:
		hdr = nil
	case SenderBroken:
		hdr = hdr[:14]
	}
	if _, err := up.Write(hdr); err != nil {
		return
	}
	done := make(chan struct{}, 2)
	go func() { io.Copy(up, c); closeWrite(up); done <- struct{}{} }()
	go func() { io.Copy(c, up); closeWrite(c); done <- struct{}{} }()
	<-done
	<-done
}

func closeWrite(c net.Conn) {
	if cw, ok := c.(interface{ CloseWrite() error }); ok {
		cw.CloseWrite()
	}
}

var proxySig = []byte{0x0D, 0x0A, 0x0D, 0x0A, 0x00, 0x0D, 0x0A, 0x51, 0x55, 0x49, 0x54, 0x0A}

func encodeProxyV2(src, dst netip.AddrPort) []byte {
	var buf bytes.Buffer
	buf.Write(proxySig)
	buf.WriteByte(0x21)
	var addrs []byte
	if src.Addr().Unmap().Is4() && dst.Addr().Unmap().Is4() {
		buf.WriteByte(0x11)
		s, d := src.Addr().Unmap().As4(), dst.Addr().Unmap().As4()
		addrs = append(append(addrs, s[:]...), d[:]...)
	} else {
		buf.WriteByte(0x21)
		s, d := src.Addr().As16(), dst.Addr().As16()
		addrs = append(append(addrs, s[:]...), d[:]...)
	}
	addrs = binary.BigEndian.AppendUint16(addrs, src.Port())
	addrs = binary.BigEndian.AppendUint16(addrs, dst.Port())
	buf.Write(binary.BigEndian.AppendUint16(nil, uint16(len(addrs))))
	buf.Write(addrs)
	return buf.Bytes()
}

// L7 proxy assertion modes.
const (
	AssertAppend   = "append"    // join client-supplied X-Forwarded-For and append the client on one line
	AssertDrop     = "drop"      // forward no X-Forwarded-For (a misconfigured proxy)
	AssertTwoLines = "two_lines" // violate the single-line convention
	AssertNoToken  = "no_token"  // omit the origin token
	AssertBadToken = "bad_token" // send a wrong origin token
)

// L7Proxy is an HTTP reverse proxy that appends the client's address to a
// single X-Forwarded-For line and authenticates itself to the gateway with
// an origin token (a simulation of an authenticated L7 proxy using the
// single-line append convention).
type L7Proxy struct {
	mode   atomic.Value
	srv    *http.Server
	ln     net.Listener
	token  string
	target *url.URL
}

// NewL7Proxy listens on listen and forwards to target (http:// or
// https:// with tlsConfig for the gateway connection).
func NewL7Proxy(listen, target, originToken string, tlsConfig *tls.Config) (*L7Proxy, error) {
	u, err := url.Parse(target)
	if err != nil {
		return nil, err
	}
	ln, err := net.Listen("tcp", listen)
	if err != nil {
		return nil, err
	}
	p := &L7Proxy{ln: ln, token: originToken, target: u}
	p.mode.Store(AssertAppend)
	tr := &http.Transport{Proxy: nil, TLSClientConfig: tlsConfig, ForceAttemptHTTP2: false, DisableCompression: true}
	rp := &httputil.ReverseProxy{
		Rewrite: func(pr *httputil.ProxyRequest) {
			pr.SetURL(p.target)
			pr.Out.Host = pr.In.Host
			client, _, _ := net.SplitHostPort(pr.In.RemoteAddr)
			prior := strings.Join(pr.In.Header.Values("X-Forwarded-For"), ", ")
			line := client
			if prior != "" {
				line = prior + ", " + client
			}
			mode := p.mode.Load().(string)
			switch mode {
			case AssertDrop:
				pr.Out.Header.Del("X-Forwarded-For")
			case AssertTwoLines:
				pr.Out.Header["X-Forwarded-For"] = []string{prior + "0.0.0.0", client}
			default:
				pr.Out.Header.Set("X-Forwarded-For", line)
			}
			switch mode {
			case AssertNoToken:
			case AssertBadToken:
				pr.Out.Header.Set("Sentry-Origin-Auth", "not-the-origin-token")
			default:
				pr.Out.Header.Set("Sentry-Origin-Auth", p.token)
			}
		},
		Transport:     tr,
		FlushInterval: -1,
	}
	p.srv = &http.Server{Handler: rp, ReadHeaderTimeout: 5 * time.Second}
	go p.srv.Serve(ln)
	return p, nil
}

// SetMode changes the assertion behavior of later requests.
func (p *L7Proxy) SetMode(mode string) { p.mode.Store(mode) }

// Addr is the proxy's listening address.
func (p *L7Proxy) Addr() string { return p.ln.Addr().String() }

// Close stops the proxy.
func (p *L7Proxy) Close() error { return p.srv.Close() }

// Ingress receipt modes.
const (
	ReceiptNormal      = "normal"
	ReceiptForge       = "forge"        // sign with a wrong secret
	ReceiptMissing     = "missing"      // send no receipt
	ReceiptRepeatID    = "repeat_id"    // reuse the previous receipt ID (correctly signed)
	ReceiptOtherTarget = "other_target" // sign for another target
)

// Ingress is an HTTP reverse proxy that selects one of its named backends
// per request and returns an authenticated attempt receipt naming it (a
// simulation of a retained ingress controller that cooperates with the
// gateway). The receipt binds the target, the gateway's request ID and
// attempt, the receipt ID, backend and asserted pod UID.
type Ingress struct {
	target   string
	secret   []byte
	backends []IngressBackend
	mode     atomic.Value
	next     atomic.Uint64
	lastID   atomic.Value
	srv      *http.Server
	ln       net.Listener
}

// IngressBackend is one backend behind the ingress.
type IngressBackend struct {
	Name   string
	Addr   string
	PodUID string
}

// NewIngress listens on listen.
func NewIngress(listen, target string, secret []byte, backends []IngressBackend) (*Ingress, error) {
	ln, err := net.Listen("tcp", listen)
	if err != nil {
		return nil, err
	}
	in := &Ingress{target: target, secret: secret, backends: backends, ln: ln}
	in.mode.Store(ReceiptNormal)
	in.lastID.Store("")
	tr := &http.Transport{Proxy: nil, DisableCompression: true}
	in.srv = &http.Server{ReadHeaderTimeout: 5 * time.Second, Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b := in.backends[int(in.next.Add(1)-1)%len(in.backends)]
		u := &url.URL{Scheme: "http", Host: b.Addr}
		rp := &httputil.ReverseProxy{Rewrite: func(pr *httputil.ProxyRequest) { pr.SetURL(u); pr.Out.Host = pr.In.Host }, Transport: tr,
			ModifyResponse: func(resp *http.Response) error {
				in.receipt(resp.Header, r, b)
				return nil
			}}
		rp.ServeHTTP(w, r)
	})}
	go in.srv.Serve(ln)
	return in, nil
}

func (in *Ingress) receipt(h http.Header, r *http.Request, b IngressBackend) {
	mode := in.mode.Load().(string)
	if mode == ReceiptMissing {
		return
	}
	id := fmt.Sprintf("rc-%d-%d", time.Now().UnixNano(), in.next.Load())
	if mode == ReceiptRepeatID {
		if prev := in.lastID.Load().(string); prev != "" {
			id = prev
		}
	}
	if mode == ReceiptNormal || mode == ReceiptRepeatID {
		in.lastID.Store(id)
	}
	secret, target := in.secret, in.target
	switch mode {
	case ReceiptForge:
		secret = []byte("not-the-shared-ingress-receipt-secret")
	case ReceiptOtherTarget:
		target = "other-web"
	}
	attempt, _ := strconv.Atoi(r.Header.Get("Sentry-Attempt"))
	ts := time.Now().Unix()
	mac := receiptMAC(secret, target, r.Header.Get("Sentry-Request-Id"), attempt, id, b.Name, b.PodUID, ts)
	h.Set("Sentry-Ingress-Receipt", fmt.Sprintf("v1;id=%s;backend=%s;pod_uid=%s;ts=%d;mac=%s", id, b.Name, b.PodUID, ts, mac))
}

// receiptMAC is the ingress side of the receipt protocol (the gateway's
// verifier computes the same).
func receiptMAC(secret []byte, target, requestID string, attempt int, id, backend, podUID string, ts int64) string {
	m := hmac.New(sha256.New, secret)
	for _, part := range []string{"drost.sentry.ingress-receipt.v1", target, requestID, strconv.Itoa(attempt), id, backend, podUID, strconv.FormatInt(ts, 10)} {
		fmt.Fprintf(m, "%d:%s", len(part), part)
	}
	return hex.EncodeToString(m.Sum(nil))
}

// SetMode changes how later receipts are produced.
func (in *Ingress) SetMode(mode string) { in.mode.Store(mode) }

// Addr is the ingress listening address.
func (in *Ingress) Addr() string { return in.ln.Addr().String() }

// Close stops the ingress.
func (in *Ingress) Close() error { return in.srv.Close() }
