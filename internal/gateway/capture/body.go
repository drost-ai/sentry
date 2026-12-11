package capture

import (
	"errors"
	"io"
	"net/http"
	"sync"
	"sync/atomic"
	"time"

	"github.com/drost-ai/sentry/internal/contract"
)

// pumpChunk is the largest single read of the client body.
const pumpChunk = 32 << 10

// errForwardingEnded is returned to the upstream transport if it tries to
// keep reading the request body after the gateway has finished proxying.
var errForwardingEnded = errors.New("sentry: request body forwarding ended")

// errBodyDenied is returned to the upstream transport when a policy denied
// the request on a part of its body that arrived after forwarding began. The
// transport fails the request there: the upstream never has the whole body.
var errBodyDenied = errors.New("sentry: request denied on its body as it arrived")

type chunk struct {
	data []byte
	err  error
}

// bodyTap is the request body as seen by the upstream transport. A single
// pump goroutine is the only reader of the client body; it tees every byte
// into the capture and hands chunks either to the transport (forwarded) or,
// after proxying ends, to the gateway's bounded drain (received but not
// forwarded). The pump starts lazily on first use, so an unread body never
// triggers "100 Continue".
type bodyTap struct {
	src      io.ReadCloser
	tee      io.Writer
	declared int64
	// rc and idle bound each client read: a body that stops arriving for
	// longer than idle ends with a timeout instead of pinning the connection.
	rc            *http.ResponseController
	idle          time.Duration
	drainDeadline atomic.Int64 // unix nanos; 0 when not draining
	// Once the client body has ended, net/http reads the connection in the
	// background (to notice the client leaving) and treats any error there,
	// one caused by a read deadline included, as the connection dying: it
	// cancels the connection's context but keeps serving it, so every later
	// request on that kept-alive connection would arrive already canceled.
	// So the tap sets read deadlines only while its pump may still read the
	// body; dlMu orders them against the pump's last read.
	dlMu    sync.Mutex
	srcDone bool // the client body returned an error or io.EOF

	startOnce sync.Once
	started   atomic.Bool
	chunks    chan chunk
	stop      chan struct{}
	stopOnce  sync.Once
	pumpDone  chan struct{}

	cur  []byte
	rest []byte // read ahead by inspection beyond its buffer
	// guard, when set, decides what of the body may be forwarded. held is
	// what it has been given and has not let go; guardEnd, that it was
	// told the body ended.
	guard             *bodyGuard
	held              []byte
	guardEnd          bool
	draining          atomic.Bool
	received          atomic.Int64
	forwarded         atomic.Int64
	eof               atomic.Bool
	idleOut           atomic.Bool  // a read timed out before any drain began
	readErr           atomic.Value // error
	closedByTransport atomic.Bool
}

func newBodyTap(src io.ReadCloser, tee io.Writer, declared int64, rc *http.ResponseController, idle time.Duration) *bodyTap {
	return &bodyTap{src: src, tee: tee, declared: declared, rc: rc, idle: idle, chunks: make(chan chunk, 1), stop: make(chan struct{}), pumpDone: make(chan struct{})}
}

// deferredTee buffers inspected body bytes in memory in hit_only capture mode
// until the middleware knows whether the request matched a policy or detector.
// Drop discards the buffer and turns future writes into no-ops; Attach flushes
// the buffered bytes into the real spool writer and forwards future writes
// directly without dropping or reordering a byte.
type deferredTee struct {
	mu      sync.Mutex
	buf     []byte
	target  io.Writer
	dropped bool
}

func (d *deferredTee) Write(p []byte) (int, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.dropped {
		return len(p), nil
	}
	if d.target != nil {
		return d.target.Write(p)
	}
	d.buf = append(d.buf, p...)
	return len(p), nil
}

func (d *deferredTee) Attach(w io.Writer) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.target = w
	if len(d.buf) > 0 && w != nil {
		_, _ = w.Write(d.buf)
		d.buf = nil
	}
}

func (d *deferredTee) Drop() {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.dropped = true
	d.buf = nil
	d.target = nil
}

// armDeadline sets the read deadline for the next client read: the idle
// limit, or the drain deadline if that is sooner.
func (t *bodyTap) armDeadline() {
	if t.rc == nil || t.idle <= 0 {
		return
	}
	deadline := time.Now().Add(t.idle)
	if d := t.drainDeadline.Load(); d != 0 && time.Unix(0, d).Before(deadline) {
		deadline = time.Unix(0, d)
	}
	t.setDeadline(t.rc, deadline)
}

// setDeadline sets the client connection's read deadline unless the body
// has already ended.
func (t *bodyTap) setDeadline(rc *http.ResponseController, d time.Time) {
	t.dlMu.Lock()
	defer t.dlMu.Unlock()
	if rc != nil && !t.srcDone {
		rc.SetReadDeadline(d)
	}
}

// srcEnded records the pump's last read. When the body reached its end
// (net/http has started its background read and cleared the deadline), the
// tap clears it too: it never sets another on this request.
func (t *bodyTap) srcEnded(err error) {
	t.dlMu.Lock()
	defer t.dlMu.Unlock()
	t.srcDone = true
	if err == io.EOF && t.rc != nil {
		t.rc.SetReadDeadline(time.Time{})
	}
}

func (t *bodyTap) start() {
	t.startOnce.Do(func() {
		t.started.Store(true)
		go t.pump()
	})
}

func (t *bodyTap) pump() {
	defer close(t.pumpDone)
	for {
		buf := make([]byte, pumpChunk)
		t.armDeadline()
		n, err := t.src.Read(buf)
		if err != nil {
			t.srcEnded(err)
		}
		if n > 0 {
			t.received.Add(int64(n))
			t.tee.Write(buf[:n])
			select {
			case t.chunks <- chunk{data: buf[:n]}:
			case <-t.stop:
				return
			}
		}
		if err != nil {
			if err == io.EOF {
				t.eof.Store(true)
			} else {
				if isTimeout(err) && t.drainDeadline.Load() == 0 {
					t.idleOut.Store(true)
				}
				t.readErr.Store(err)
			}
			select {
			case t.chunks <- chunk{err: err}:
			case <-t.stop:
			}
			return
		}
	}
}

// guardWith puts the body's forwarding under a guard whose clauses have read
// the inspected prefix. Nothing has been forwarded yet.
func (t *bodyTap) guardWith(g *bodyGuard) {
	t.guard = g
	t.held, t.cur = t.cur, nil
}

// readGuarded serves the upstream transport under a guard: every byte is
// given to the guard before it may be forwarded, and only what the guard has
// let go is.
func (t *bodyTap) readGuarded(p []byte) (int, error) {
	for {
		if t.draining.Load() {
			return 0, errForwardingEnded
		}
		if n := min(int64(len(t.held)), t.guard.safe()-t.forwarded.Load()); n > 0 {
			n := copy(p, t.held[:n])
			t.held = t.held[n:]
			t.forwarded.Add(int64(n))
			return n, nil
		}
		if t.guard.deny() != nil {
			return 0, errBodyDenied
		}
		if t.guardEnd {
			return 0, io.EOF
		}
		data := t.rest
		if t.rest = nil; len(data) == 0 {
			t.start()
			var c chunk
			select {
			case c = <-t.chunks:
			case <-t.stop:
				return 0, errForwardingEnded
			}
			if c.err != nil {
				// Put the terminal chunk back for any later reader.
				select {
				case t.chunks <- c:
				default:
				}
				if c.err != io.EOF {
					return 0, c.err
				}
				t.guard.end()
				t.guardEnd = true
				continue
			}
			data = c.data
		}
		t.held = append(t.held, data...)
		t.guard.write(data)
	}
}

// Read serves the upstream transport.
func (t *bodyTap) Read(p []byte) (int, error) {
	if t.guard != nil {
		return t.readGuarded(p)
	}
	if t.draining.Load() {
		return 0, errForwardingEnded
	}
	if len(t.cur) == 0 && len(t.rest) > 0 {
		t.cur, t.rest = t.rest, nil
	}
	if len(t.cur) == 0 {
		t.start()
		var c chunk
		select {
		case c = <-t.chunks:
		case <-t.stop:
			return 0, errForwardingEnded
		}
		if c.err != nil {
			// Put the terminal chunk back for any later reader.
			select {
			case t.chunks <- c:
			default:
			}
			return 0, c.err
		}
		t.cur = c.data
	}
	n := copy(p, t.cur)
	t.cur = t.cur[n:]
	t.forwarded.Add(int64(n))
	return n, nil
}

// inspect reads the body ahead of forwarding, into buf (whose capacity
// bounds it), until it holds limit bytes, the body ends, the client stops or
// wait passes. The bytes are captured as usual and stay queued, in order,
// for forwarding. It returns them and why reading stopped
// (contract.InspectStop*). Nothing has been forwarded when it returns.
func (t *bodyTap) inspect(buf []byte, limit int64, wait time.Duration) ([]byte, string) {
	if t.declared == 0 && t.src == http.NoBody {
		return nil, contract.InspectStopEnd
	}
	t.start()
	timer := time.NewTimer(wait)
	defer timer.Stop()
	stop := ""
	for stop == "" {
		if int64(len(buf)) >= limit || t.declared >= 0 && int64(len(buf)) >= t.declared {
			stop = contract.InspectStopLimit
			break
		}
		select {
		case c := <-t.chunks:
			if c.err != nil {
				t.chunks <- c // the pump has exited; forwarding sees the end too
				switch {
				case c.err == io.EOF:
					stop = contract.InspectStopEnd
				case isTimeout(c.err):
					stop = contract.InspectStopDeadline
				default:
					stop = contract.InspectStopAborted
				}
				continue
			}
			if len(buf)+len(c.data) > cap(buf) {
				// Never grow past the reserved capacity: keep the rest
				// queued for forwarding.
				n := cap(buf) - len(buf)
				buf = append(buf, c.data[:n]...)
				t.rest = c.data[n:]
				stop = contract.InspectStopLimit
				continue
			}
			buf = append(buf, c.data...)
		case <-timer.C:
			stop = contract.InspectStopDeadline
		}
	}
	if stop == contract.InspectStopLimit && t.declared >= 0 && int64(len(buf)) == t.declared && len(t.rest) == 0 {
		stop = contract.InspectStopEnd // a declared length fully received
	}
	t.cur = buf
	return buf, stop
}

// Close is called by the transport. The client body stays open so the
// gateway can finish capturing bytes the upstream did not consume.
func (t *bodyTap) Close() error {
	t.closedByTransport.Store(true)
	return nil
}

// End states of request body reception, mapped to body accounting by the
// record builder together with the received/forwarded counters.
const (
	endNoBody      = "no_body"
	endNotReceived = "not_received"
	endEOF         = "eof"
	endTimeLimit   = "drain_time_limit"
	endByteLimit   = "drain_byte_limit"
	endAborted     = "client_aborted"
	endIdle        = "client_idle_timeout"
	// endInProgress marks an open-stage record built while the body may
	// still arrive.
	endInProgress = "in_progress"
)

// finish ends forwarding and, unless the client body already reached EOF,
// reads the remainder for evidence within the time and byte limits. When
// skipUnread is set (an early deny of a request that has not started sending
// its body, for example one waiting for 100 Continue) nothing is read. It
// always stops the pump and clears any read deadline it set before returning,
// so nothing reads the body after the handler returns.
func (t *bodyTap) finish(rc *http.ResponseController, timeout time.Duration, maxBytes int64, skipUnread bool) string {
	t.draining.Store(true)
	if !t.started.Load() {
		if t.declared == 0 {
			return endNoBody
		}
		if skipUnread {
			t.setDeadline(rc, time.Now())
			return endNotReceived
		}
	}
	t.drainDeadline.Store(time.Now().Add(timeout).UnixNano())
	t.setDeadline(rc, time.Now().Add(timeout))
	var end string
	defer func() {
		t.halt(rc)
		// A body that did not finish keeps an expired deadline, so the
		// server's post-handler discard fails fast and the connection
		// closes instead of waiting on the client. A body that ended
		// (even past a drain limit) has no deadline left.
		t.setDeadline(rc, time.Now())
	}()
	end = t.drainLoop(timeout, maxBytes)
	return end
}

func (t *bodyTap) drainLoop(timeout time.Duration, maxBytes int64) string {
	t.start()
	drained := int64(0)
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	for {
		select {
		case c := <-t.chunks:
			if c.err != nil {
				return t.terminalState()
			}
			drained += int64(len(c.data))
			if maxBytes > 0 && drained >= maxBytes {
				return endByteLimit
			}
		case <-t.pumpDone:
			return t.terminalState()
		case <-timer.C:
			return endTimeLimit
		}
	}
}

func (t *bodyTap) terminalState() string {
	switch {
	case t.eof.Load():
		return endEOF
	case t.idleOut.Load():
		return endIdle
	case isTimeout(t.readErr.Load()):
		return endTimeLimit
	default:
		return endAborted
	}
}

// halt stops the pump and waits for it to exit.
func (t *bodyTap) halt(rc *http.ResponseController) {
	t.stopOnce.Do(func() { close(t.stop) })
	if !t.started.Load() {
		return
	}
	select {
	case <-t.pumpDone:
		return
	default:
	}
	// Unblock a pump waiting on the network, then wait for it.
	t.setDeadline(rc, time.Now())
	select {
	case <-t.pumpDone:
	case <-time.After(5 * time.Second):
		t.src.Close()
		<-t.pumpDone
	}
}

func isTimeout(v any) bool {
	err, ok := v.(error)
	if !ok || err == nil {
		return false
	}
	var te interface{ Timeout() bool }
	return errors.As(err, &te) && te.Timeout()
}
