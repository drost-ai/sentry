package fixture

import (
	"bufio"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// EdgeLB is a local layer-4 load balancer fixture (a simulation of an
// operator-controlled balancer, not a provider integration) in front of the
// gateways of one target. It spreads connections over the gateways by
// weight (a canary is a small weight), skips a gateway that refuses
// connections, and answers 503 when none is reachable. A pre-staged
// emergency path to the origin, over the origin's own TLS client
// authentication, opens only with an activation the platform signed for an
// operator's emergency restoration. There is no other way around the
// gateways.
//
// It implements the path executor's side of the restoration lifecycle
// (docs/gateway-policies.md, EC-14 EL-05): an activation is accepted only
// above the highest restoration generation retired here, which persists in
// the state file (so neither a replay after deactivation nor one after a
// restart reopens the path). Retirement, local deactivation and expiry
// close the path and every established emergency connection, and each
// closure yields a closure receipt for the platform.
type EdgeLB struct {
	target    string
	key       []byte
	origin    string
	originTLS *tls.Config
	statePath string

	mu        sync.Mutex
	backends  []*lbBackend
	emergency *activationClaims
	expiry    *time.Timer
	// retired is the highest restoration generation retired (persisted).
	retired uint64
	// conns are the established emergency connections (client side).
	conns map[net.Conn]bool
	// receipt is the latest closure receipt, for generation receiptGen.
	receipt    string
	receiptGen uint64

	Stats LBStats
}

// lbState is the persisted path executor state.
type lbState struct {
	RetiredThrough    uint64 `json:"retired_through"`
	LastReceipt       string `json:"last_receipt,omitempty"`
	LastReceiptForGen uint64 `json:"last_receipt_generation,omitempty"`
}

type lbBackend struct {
	name, addr string
	weight     int
	current    int
	downUntil  time.Time
	conns      atomic.Int64
}

// LBStats counts connections.
type LBStats struct {
	Emergency   atomic.Int64 // over the emergency path
	Unavailable atomic.Int64 // answered 503
	Refused     atomic.Int64 // activations and retirements refused
	StateErrors atomic.Int64 // state file writes that failed
}

// LBBackend is one gateway and its weight (0 drains it).
type LBBackend struct {
	Name   string
	Addr   string
	Weight int
}

// NewEdgeLB returns a balancer for target. key is the pre-staged emergency
// activation key; origin and originTLS are the emergency path's origin
// address and TLS client configuration (its own client certificate);
// statePath keeps the retired restoration generation across restarts.
func NewEdgeLB(target string, key []byte, origin string, originTLS *tls.Config, statePath string) (*EdgeLB, error) {
	lb := &EdgeLB{target: target, key: key, origin: origin, originTLS: originTLS, statePath: statePath, conns: map[net.Conn]bool{}}
	data, err := os.ReadFile(statePath)
	switch {
	case errors.Is(err, os.ErrNotExist):
	case err != nil:
		return nil, err
	default:
		var st lbState
		if err := json.Unmarshal(data, &st); err != nil {
			return nil, err
		}
		lb.retired, lb.receipt, lb.receiptGen = st.RetiredThrough, st.LastReceipt, st.LastReceiptForGen
	}
	return lb, nil
}

// KeyCheck is the check value of the emergency key this path holds, to
// compare with the platform's (drostctl local restoration -op preflight).
func (lb *EdgeLB) KeyCheck() string {
	m := hmac.New(sha256.New, lb.key)
	m.Write([]byte("drost.sentry.emergency-key-check.v1"))
	return hex.EncodeToString(m.Sum(nil))[:16]
}

// SetBackends replaces the gateways and weights (operator action).
func (lb *EdgeLB) SetBackends(bs []LBBackend) {
	lb.mu.Lock()
	defer lb.mu.Unlock()
	prev := map[string]*lbBackend{}
	for _, b := range lb.backends {
		prev[b.name] = b
	}
	lb.backends = nil
	for _, b := range bs {
		nb := &lbBackend{name: b.Name, addr: b.Addr, weight: b.Weight}
		if p := prev[b.Name]; p != nil {
			nb.conns.Store(p.conns.Load())
		}
		lb.backends = append(lb.backends, nb)
	}
}

// Connections returns the connections each gateway received.
func (lb *EdgeLB) Connections() map[string]int64 {
	lb.mu.Lock()
	defer lb.mu.Unlock()
	out := map[string]int64{}
	for _, b := range lb.backends {
		out[b.name] = b.conns.Load()
	}
	return out
}

// activationClaims are what a platform activation authorizes; a
// retirement names the same target, restoration and generation. The
// fixture verifies the documented formats (docs/e02-edge-contract.md
// section 5) itself; it links no Sentry package.
type activationClaims struct {
	Target        string    `json:"target"`
	RestorationID string    `json:"restoration_id"`
	Generation    uint64    `json:"generation"`
	Gateways      []string  `json:"gateways"`
	ExpiresAt     time.Time `json:"expires_at"`
}

type closureClaims struct {
	Target            string    `json:"target"`
	RestorationID     string    `json:"restoration_id"`
	Generation        uint64    `json:"generation"`
	Cause             string    `json:"cause"`
	ClosedAt          time.Time `json:"closed_at"`
	ConnectionsClosed int       `json:"connections_closed"`
}

// openToken checks "<prefix><base64url claims>.<base64url HMAC-SHA-256 over
// the prefix and the claims>" under key and decodes the claims.
func openToken(key []byte, prefix, token string, claims any) error {
	rest, ok := strings.CutPrefix(token, prefix)
	body64, mac64, ok2 := strings.Cut(rest, ".")
	body, err1 := base64.RawURLEncoding.DecodeString(body64)
	mac, err2 := base64.RawURLEncoding.DecodeString(mac64)
	if !ok || !ok2 || err1 != nil || err2 != nil {
		return errors.New("malformed token")
	}
	m := hmac.New(sha256.New, key)
	m.Write([]byte(prefix))
	m.Write(body)
	if !hmac.Equal(mac, m.Sum(nil)) {
		return errors.New("token is not authentic")
	}
	if json.Unmarshal(body, claims) != nil {
		return errors.New("malformed token")
	}
	return nil
}

func signToken(key []byte, prefix string, claims any) string {
	body, _ := json.Marshal(claims)
	m := hmac.New(sha256.New, key)
	m.Write([]byte(prefix))
	m.Write(body)
	return prefix + base64.RawURLEncoding.EncodeToString(body) + "." + base64.RawURLEncoding.EncodeToString(m.Sum(nil))
}

// verifyActivation checks an activation for target at now: authentic
// under key, unexpired, and above the retired generation.
func verifyActivation(key []byte, activation, target string, now time.Time, retired uint64) (activationClaims, error) {
	var c activationClaims
	if err := openToken(key, "dsea1.", activation, &c); err != nil {
		return c, err
	}
	switch {
	case c.Target != target:
		return c, errors.New("activation is for another target")
	case !now.Before(c.ExpiresAt):
		return c, errors.New("activation expired")
	case c.Generation <= retired:
		return c, errors.New("activation names a retired restoration generation")
	}
	return c, nil
}

// Activate opens the emergency path with a platform-signed activation for
// this target, above every retired generation. Anything else is refused and
// counted. The path closes by itself at the activation's expiry.
func (lb *EdgeLB) Activate(activation string) error {
	lb.mu.Lock()
	defer lb.mu.Unlock()
	c, err := verifyActivation(lb.key, activation, lb.target, time.Now(), lb.retired)
	if err == nil && lb.emergency != nil && c.Generation < lb.emergency.Generation {
		err = errors.New("activation is older than the active one")
	}
	if err != nil {
		lb.Stats.Refused.Add(1)
		return err
	}
	lb.emergency = &c
	if lb.expiry != nil {
		lb.expiry.Stop()
	}
	gen := c.Generation
	lb.expiry = time.AfterFunc(time.Until(c.ExpiresAt), func() {
		lb.mu.Lock()
		defer lb.mu.Unlock()
		if lb.emergency != nil && lb.emergency.Generation == gen {
			lb.closeLocked("expired")
			if lb.saveLocked() != nil {
				lb.Stats.StateErrors.Add(1)
			}
		}
	})
	return nil
}

// Retire enforces a platform retirement: the generation and every older one
// can no longer activate, and the path closes if one of them is open. It
// returns the closure receipt for the retired restoration.
func (lb *EdgeLB) Retire(retirement string) (string, error) {
	var c activationClaims
	if err := openToken(lb.key, "dser1.", retirement, &c); err != nil {
		lb.Stats.Refused.Add(1)
		return "", err
	}
	if c.Target != lb.target || c.Generation == 0 {
		lb.Stats.Refused.Add(1)
		return "", errors.New("retirement is for another target")
	}
	lb.mu.Lock()
	defer lb.mu.Unlock()
	switch {
	case lb.emergency != nil && lb.emergency.Generation <= c.Generation:
		lb.closeLocked("retired")
	case lb.receiptGen != c.Generation:
		// Never active here: the path is closed for it. (Already closed
		// here: the receipt of that closure stands.)
		lb.receipt, lb.receiptGen = signToken(lb.key, "dsec1.", closureClaims{Target: c.Target, RestorationID: c.RestorationID, Generation: c.Generation, Cause: "retired", ClosedAt: time.Now().UTC()}), c.Generation
	}
	lb.retired = max(lb.retired, c.Generation)
	return lb.receipt, lb.saveLocked()
}

// Deactivate closes the emergency path locally (an operator at the
// balancer). The restoration's generation is retired here, so its
// activation cannot reopen the path. It returns the closure receipt ("" when
// no restoration was open).
func (lb *EdgeLB) Deactivate() (string, error) {
	lb.mu.Lock()
	defer lb.mu.Unlock()
	if lb.emergency == nil {
		return "", nil
	}
	lb.closeLocked("deactivated")
	return lb.receipt, lb.saveLocked()
}

// Receipt returns the latest closure receipt.
func (lb *EdgeLB) Receipt() string {
	lb.mu.Lock()
	defer lb.mu.Unlock()
	return lb.receipt
}

// closeLocked closes the open restoration's path and its established
// connections, retires its generation and records the closure receipt.
func (lb *EdgeLB) closeLocked(cause string) {
	c := lb.emergency
	lb.emergency = nil
	if lb.expiry != nil {
		lb.expiry.Stop()
		lb.expiry = nil
	}
	n := 0
	for conn := range lb.conns {
		conn.Close()
		delete(lb.conns, conn)
		n++
	}
	lb.retired = max(lb.retired, c.Generation)
	lb.receipt, lb.receiptGen = signToken(lb.key, "dsec1.", closureClaims{Target: c.Target, RestorationID: c.RestorationID, Generation: c.Generation, Cause: cause, ClosedAt: time.Now().UTC(), ConnectionsClosed: n}), c.Generation
}

// saveLocked persists the retired generation and the latest receipt.
func (lb *EdgeLB) saveLocked() error {
	data, _ := json.Marshal(lbState{RetiredThrough: lb.retired, LastReceipt: lb.receipt, LastReceiptForGen: lb.receiptGen})
	tmp := lb.statePath + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return err
	}
	if err := os.Rename(tmp, lb.statePath); err != nil {
		return err
	}
	d, err := os.Open(filepath.Dir(lb.statePath))
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}

// EmergencyConnections is the number of established emergency connections.
func (lb *EdgeLB) EmergencyConnections() int {
	lb.mu.Lock()
	defer lb.mu.Unlock()
	return len(lb.conns)
}

// EmergencyActive reports whether the emergency path is open now.
func (lb *EdgeLB) EmergencyActive() bool {
	lb.mu.Lock()
	defer lb.mu.Unlock()
	return lb.emergency != nil && time.Now().Before(lb.emergency.ExpiresAt)
}

// Serve accepts connections until ln closes.
func (lb *EdgeLB) Serve(ln net.Listener) error {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	for {
		c, err := ln.Accept()
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return nil
			}
			return err
		}
		go lb.handle(ctx, c)
	}
}

// pick returns the next gateway by smooth weighted round robin, skipping
// tried and recently failed ones.
func (lb *EdgeLB) pick(tried map[*lbBackend]bool) *lbBackend {
	lb.mu.Lock()
	defer lb.mu.Unlock()
	now := time.Now()
	total := 0
	var best *lbBackend
	for _, b := range lb.backends {
		if b.weight <= 0 || tried[b] || now.Before(b.downUntil) {
			continue
		}
		b.current += b.weight
		total += b.weight
		if best == nil || b.current > best.current {
			best = b
		}
	}
	if best != nil {
		best.current -= total
	}
	return best
}

func (lb *EdgeLB) markDown(b *lbBackend) {
	lb.mu.Lock()
	b.downUntil = time.Now().Add(time.Second)
	lb.mu.Unlock()
}

func (lb *EdgeLB) handle(ctx context.Context, client net.Conn) {
	defer client.Close()
	tried := map[*lbBackend]bool{}
	for {
		b := lb.pick(tried)
		if b == nil {
			break
		}
		tried[b] = true
		up, err := net.DialTimeout("tcp", b.addr, 500*time.Millisecond)
		if err != nil {
			lb.markDown(b)
			continue
		}
		b.conns.Add(1)
		splice(client, up)
		return
	}
	if lb.EmergencyActive() {
		up, err := tls.DialWithDialer(&net.Dialer{Timeout: 2 * time.Second}, "tcp", lb.origin, lb.originTLS)
		if err == nil {
			// The connection lives only under the activation: it is
			// registered before splicing, and closing the path ends it.
			lb.mu.Lock()
			open := lb.emergency != nil
			if open {
				lb.conns[client] = true
			}
			lb.mu.Unlock()
			if open {
				lb.Stats.Emergency.Add(1)
				splice(client, up)
				lb.mu.Lock()
				delete(lb.conns, client)
				lb.mu.Unlock()
				return
			}
			up.Close()
		}
	}
	lb.rejectUnavailable(ctx, client)
}

func (lb *EdgeLB) rejectUnavailable(ctx context.Context, client net.Conn) {
	const timeout = time.Second
	// Listener shutdown interrupts pending refusal reads without affecting
	// established passthrough or emergency connections.
	stop := context.AfterFunc(ctx, func() { client.Close() })
	defer stop()
	if err := client.SetReadDeadline(time.Now().Add(timeout)); err != nil {
		return
	}
	input := bufio.NewReader(io.LimitReader(client, http.DefaultMaxHeaderBytes))
	first, err := input.Peek(1)
	if err != nil || first[0] < '!' || first[0] > '~' {
		return // No plaintext response to a TLS record or other binary stream.
	}
	// Wait for the HTTP/1.x headers before responding. Connection close
	// ends the exchange without draining the request body.
	req, err := http.ReadRequest(input)
	if err != nil || req.ProtoMajor != 1 || req.ProtoMinor > 1 {
		return
	}
	if err := client.SetWriteDeadline(time.Now().Add(timeout)); err != nil {
		return
	}
	if _, err := io.WriteString(client, req.Proto+" 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"); err == nil {
		lb.Stats.Unavailable.Add(1)
	}
}

// splice copies both directions until both end.
func splice(a, b net.Conn) {
	defer b.Close()
	done := make(chan struct{}, 2)
	cp := func(dst, src net.Conn) {
		io.Copy(dst, src)
		if cw, ok := dst.(interface{ CloseWrite() error }); ok {
			cw.CloseWrite()
		} else {
			dst.Close()
		}
		done <- struct{}{}
	}
	go cp(b, a)
	go cp(a, b)
	<-done
	<-done
}
