package capture

import (
	"bufio"
	"io"
	"net"
	"net/http"
	"sync"
	"sync/atomic"
	"time"
)

// responseTap records the response delivered to the client: the final
// status and headers at WriteHeader, every body byte (teed before the client
// write), the bytes the client connection accepted, and an upgraded
// connection when the response switches protocols.
type responseTap struct {
	w   http.ResponseWriter
	tee io.Writer

	mu            sync.Mutex
	status        int
	wroteHeader   bool
	header        http.Header
	firstByteAt   time.Time
	received      int64
	forwarded     int64
	writeErr      error
	informational []int

	hijacked   bool
	upgrade    *upgradeConn
	newUpgrade func(net.Conn, *bufio.Reader) *upgradeConn
}

func newResponseTap(w http.ResponseWriter, tee io.Writer, newUpgrade func(net.Conn, *bufio.Reader) *upgradeConn) *responseTap {
	return &responseTap{w: w, tee: tee, newUpgrade: newUpgrade}
}

func (t *responseTap) Header() http.Header { return t.w.Header() }

func (t *responseTap) WriteHeader(code int) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.wroteHeader {
		return
	}
	if code >= 100 && code < 200 && code != http.StatusSwitchingProtocols {
		t.informational = append(t.informational, code)
		t.w.WriteHeader(code)
		return
	}
	t.wroteHeader = true
	t.status = code
	t.header = t.w.Header().Clone()
	t.w.WriteHeader(code)
}

func (t *responseTap) Write(p []byte) (int, error) {
	t.mu.Lock()
	if !t.wroteHeader {
		t.mu.Unlock()
		t.WriteHeader(http.StatusOK)
		t.mu.Lock()
	}
	if t.firstByteAt.IsZero() && len(p) > 0 {
		t.firstByteAt = time.Now().UTC()
	}
	t.received += int64(len(p))
	t.mu.Unlock()
	t.tee.Write(p)
	n, err := t.w.Write(p)
	t.mu.Lock()
	t.forwarded += int64(n)
	if err != nil && t.writeErr == nil {
		t.writeErr = err
	}
	t.mu.Unlock()
	return n, err
}

// Flush forwards to the client connection.
func (t *responseTap) Flush() {
	http.NewResponseController(t.w).Flush()
}

// Unwrap exposes the underlying writer for deadline control.
func (t *responseTap) Unwrap() http.ResponseWriter { return t.w }

// Hijack takes over the client connection for a protocol switch. The
// returned connection records both directions into the capture.
func (t *responseTap) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	conn, brw, err := http.NewResponseController(t.w).Hijack()
	if err != nil {
		return nil, nil, err
	}
	uc := t.newUpgrade(conn, brw.Reader)
	t.mu.Lock()
	t.hijacked = true
	t.upgrade = uc
	t.mu.Unlock()
	return uc, brw, nil
}

// upgradeConn records bytes relayed after a 101 response. Reads drain any
// bytes the server had already buffered before falling through to the
// socket, so early client data is neither lost nor uncaptured.
type upgradeConn struct {
	net.Conn
	buffered *bufio.Reader
	c2s      io.Writer
	s2c      io.Writer
	idle     time.Duration

	clientBytes atomic.Int64
	serverBytes atomic.Int64
	readErr     atomic.Value
	writeErr    atomic.Value
	closed      atomic.Bool
}

func (u *upgradeConn) touch() {
	if u.idle > 0 {
		u.Conn.SetDeadline(time.Now().Add(u.idle))
	}
}

func (u *upgradeConn) Read(p []byte) (int, error) {
	u.touch()
	var n int
	var err error
	if u.buffered != nil && u.buffered.Buffered() > 0 {
		n, err = u.buffered.Read(p[:min(len(p), u.buffered.Buffered())])
	} else {
		n, err = u.Conn.Read(p)
	}
	if n > 0 {
		u.clientBytes.Add(int64(n))
		u.c2s.Write(p[:n])
	}
	if err != nil && err != io.EOF {
		u.readErr.CompareAndSwap(nil, err)
	}
	return n, err
}

func (u *upgradeConn) Write(p []byte) (int, error) {
	u.touch()
	n, err := u.Conn.Write(p)
	if n > 0 {
		u.serverBytes.Add(int64(n))
		u.s2c.Write(p[:n])
	}
	if err != nil {
		u.writeErr.CompareAndSwap(nil, err)
	}
	return n, err
}

func (u *upgradeConn) Close() error {
	u.closed.Store(true)
	return u.Conn.Close()
}
