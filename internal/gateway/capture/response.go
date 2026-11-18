package capture

import (
	"bufio"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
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

	completionProtocol int
	completionDeclared int64
	liveStarted        func() bool

	hijacked   bool
	upgrade    *upgradeConn
	newUpgrade func(net.Conn, *bufio.Reader) *upgradeConn
}

// Only ordinary bounded messages use the durable completion path. Streaming
// protocols and ambiguous framing keep their existing response lifecycle.
const completionBodyLimit = 16 << 10

func completionProtocol(r *http.Request, original http.Header) int {
	if (r.ProtoMajor != 2 && (r.ProtoMajor != 1 || r.ProtoMinor < 1)) ||
		r.Method == http.MethodHead || r.Method == http.MethodConnect ||
		r.ContentLength < 0 || r.ContentLength > completionBodyLimit ||
		len(r.Trailer) != 0 || len(r.TransferEncoding) != 0 ||
		original.Get("Upgrade") != "" || original.Get("Range") != "" ||
		original.Get("Expect") != "" || original.Get("Trailer") != "" {
		return 0
	}
	return r.ProtoMajor
}

func completionLength(header http.Header) int64 {
	lengths := header.Values("Content-Length")
	if len(lengths) != 1 || header.Get("Trailer") != "" ||
		header.Get("Content-Range") != "" || header.Get("Transfer-Encoding") != "" ||
		header.Get("Upgrade") != "" {
		return 0
	}
	for name := range header {
		if strings.HasPrefix(name, http.TrailerPrefix) {
			return 0
		}
	}
	media, _, _ := strings.Cut(header.Get("Content-Type"), ";")
	if strings.EqualFold(strings.TrimSpace(media), "text/event-stream") {
		return 0
	}
	n, err := strconv.ParseUint(lengths[0], 10, 32)
	if err != nil || n == 0 || n > completionBodyLimit {
		return 0
	}
	return int64(n)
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
	if t.completionProtocol != 0 && code == http.StatusOK && !t.liveStarted() {
		t.completionDeclared = completionLength(t.w.Header())
		if t.completionDeclared != 0 && t.completionProtocol == 1 {
			// The proxy flushes body chunks while copying. HTTP/1.1's
			// terminating chunk is generated only after the handler
			// has sealed the response and returned.
			t.w.Header().Del("Content-Length")
			t.w.Header().Set("Transfer-Encoding", "chunked")
		}
	}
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
	exceedsDeclaration := t.completionDeclared != 0 && t.received > t.completionDeclared
	t.mu.Unlock()
	t.tee.Write(p)
	var n int
	var err error
	if exceedsDeclaration {
		// Preserve the original length enforcement after H1 reframing.
		err = http.ErrContentLength
	} else {
		n, err = t.w.Write(p)
	}
	t.mu.Lock()
	t.forwarded += int64(n)
	if err != nil && t.writeErr == nil {
		t.writeErr = err
	}
	t.mu.Unlock()
	return n, err
}

// completionState is checked after the upstream handler has returned. The
// downstream writer must have accepted the whole declared payload before
// the HTTP message can finish successfully.
func (t *responseTap) completionState() (gated, complete bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.completionDeclared != 0, t.received == t.completionDeclared &&
		t.forwarded == t.completionDeclared && t.writeErr == nil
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
