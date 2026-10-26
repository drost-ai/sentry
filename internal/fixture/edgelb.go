package fixture

import (
	"crypto/hmac"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net"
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
// operator's emergency restoration, and closes at the activation's expiry.
// There is no other way around the gateways.
type EdgeLB struct {
	target    string
	key       []byte
	origin    string
	originTLS *tls.Config

	mu        sync.Mutex
	backends  []*lbBackend
	emergency *activationClaims

	Stats LBStats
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
	Refused     atomic.Int64 // activations refused
}

// LBBackend is one gateway and its weight (0 drains it).
type LBBackend struct {
	Name   string
	Addr   string
	Weight int
}

// NewEdgeLB returns a balancer for target. key is the pre-staged emergency
// activation key; origin and originTLS are the emergency path's origin
// address and TLS client configuration (its own client certificate).
func NewEdgeLB(target string, key []byte, origin string, originTLS *tls.Config) *EdgeLB {
	return &EdgeLB{target: target, key: key, origin: origin, originTLS: originTLS}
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

// activationClaims are what a platform activation authorizes. The fixture
// verifies the documented format (docs/e02-edge-contract.md section 5)
// itself; it links no Sentry package.
type activationClaims struct {
	Target        string    `json:"target"`
	RestorationID string    `json:"restoration_id"`
	Gateways      []string  `json:"gateways"`
	ExpiresAt     time.Time `json:"expires_at"`
}

// verifyActivation checks "dsea1.<base64url claims>.<base64url HMAC-SHA-256
// over the prefix and the claims>" under key for target at now.
func verifyActivation(key []byte, activation, target string, now time.Time) (activationClaims, error) {
	var c activationClaims
	const prefix = "dsea1."
	rest, ok := strings.CutPrefix(activation, prefix)
	body64, mac64, ok2 := strings.Cut(rest, ".")
	body, err1 := base64.RawURLEncoding.DecodeString(body64)
	mac, err2 := base64.RawURLEncoding.DecodeString(mac64)
	if !ok || !ok2 || err1 != nil || err2 != nil {
		return c, errors.New("malformed activation")
	}
	m := hmac.New(sha256.New, key)
	m.Write([]byte(prefix))
	m.Write(body)
	switch {
	case !hmac.Equal(mac, m.Sum(nil)):
		return c, errors.New("activation is not authentic")
	case json.Unmarshal(body, &c) != nil:
		return c, errors.New("malformed activation")
	case c.Target != target:
		return c, errors.New("activation is for another target")
	case !now.Before(c.ExpiresAt):
		return c, errors.New("activation expired")
	}
	return c, nil
}

// Activate opens the emergency path with a platform-signed activation for
// this target. Anything else is refused and counted.
func (lb *EdgeLB) Activate(activation string) error {
	claims, err := verifyActivation(lb.key, activation, lb.target, time.Now())
	if err != nil {
		lb.Stats.Refused.Add(1)
		return err
	}
	lb.mu.Lock()
	lb.emergency = &claims
	lb.mu.Unlock()
	return nil
}

// Deactivate closes the emergency path.
func (lb *EdgeLB) Deactivate() {
	lb.mu.Lock()
	lb.emergency = nil
	lb.mu.Unlock()
}

// EmergencyActive reports whether the emergency path is open now.
func (lb *EdgeLB) EmergencyActive() bool {
	lb.mu.Lock()
	defer lb.mu.Unlock()
	return lb.emergency != nil && time.Now().Before(lb.emergency.ExpiresAt)
}

// Serve accepts connections until ln closes.
func (lb *EdgeLB) Serve(ln net.Listener) error {
	for {
		c, err := ln.Accept()
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return nil
			}
			return err
		}
		go lb.handle(c)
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

func (lb *EdgeLB) handle(client net.Conn) {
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
			lb.Stats.Emergency.Add(1)
			splice(client, up)
			return
		}
	}
	lb.Stats.Unavailable.Add(1)
	io.WriteString(client, "HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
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
