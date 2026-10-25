package capture

import (
	"errors"
	"io"
	"net/http"
	"sync"
	"sync/atomic"
	"time"
)

// errForwardingEnded is returned to the upstream transport if it tries to
// keep reading the request body after the gateway has finished proxying.
var errForwardingEnded = errors.New("sentry: request body forwarding ended")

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

	startOnce sync.Once
	started   atomic.Bool
	chunks    chan chunk
	stop      chan struct{}
	stopOnce  sync.Once
	pumpDone  chan struct{}

	cur               []byte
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
	t.rc.SetReadDeadline(deadline)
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
		buf := make([]byte, 32<<10)
		t.armDeadline()
		n, err := t.src.Read(buf)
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

// Read serves the upstream transport.
func (t *bodyTap) Read(p []byte) (int, error) {
	if t.draining.Load() {
		return 0, errForwardingEnded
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
			if rc != nil {
				rc.SetReadDeadline(time.Now())
			}
			return endNotReceived
		}
	}
	t.drainDeadline.Store(time.Now().Add(timeout).UnixNano())
	if rc != nil {
		rc.SetReadDeadline(time.Now().Add(timeout))
	}
	var end string
	defer func() {
		t.halt(rc)
		if rc != nil {
			if end == endEOF {
				rc.SetReadDeadline(time.Time{})
			} else {
				// The body did not finish: leave an expired deadline so the
				// server's post-handler discard fails fast and the
				// connection closes instead of waiting on the client.
				rc.SetReadDeadline(time.Now())
			}
		}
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
	if rc != nil {
		rc.SetReadDeadline(time.Now())
	}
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
