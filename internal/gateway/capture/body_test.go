package capture

import (
	"io"
	"net/http"
	"sync"
	"testing"
	"time"
)

// deadlineConn stands in for the client connection behind a request body:
// it records the read deadlines the tap sets, and notes any deadline other
// than "none" set after the body has returned its end. net/http starts its
// own background read on the connection once the body has ended; a deadline
// set then fails that read, which net/http treats as the connection dying
// (it cancels the connection's context while keeping the connection).
type deadlineConn struct {
	http.ResponseWriter
	mu     sync.Mutex
	pieces [][]byte
	ended  bool
	late   []time.Time
}

func (c *deadlineConn) SetReadDeadline(d time.Time) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.ended && !d.IsZero() {
		c.late = append(c.late, d)
	}
	return nil
}

// Read returns the next piece; the last comes with io.EOF, as net/http
// returns a declared-length body's final bytes.
func (c *deadlineConn) Read(p []byte) (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.pieces) == 0 {
		c.ended = true
		return 0, io.EOF
	}
	n := copy(p, c.pieces[0])
	c.pieces = c.pieces[1:]
	if len(c.pieces) == 0 {
		c.ended = true
		return n, io.EOF
	}
	return n, nil
}

func (c *deadlineConn) Close() error { return nil }

func TestBodyTapLeavesNoDeadlineAfterTheBodyEnds(t *testing.T) {
	cases := []struct {
		name     string
		forward  bool  // the upstream transport reads the body
		maxBytes int64 // drain byte limit
	}{
		{name: "forwarded", forward: true},
		{name: "drained to its end"},
		{name: "drain byte limit reached by the last bytes", maxBytes: 100},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			for i := 0; i < 500; i++ {
				conn := &deadlineConn{pieces: [][]byte{make([]byte, 60), make([]byte, 40)}}
				rc := http.NewResponseController(conn)
				tap := newBodyTap(conn, io.Discard, 100, rc, time.Minute)
				if tc.forward {
					io.Copy(io.Discard, tap)
				}
				end := tap.finish(rc, time.Minute, tc.maxBytes, false)
				conn.mu.Lock()
				late := conn.late
				conn.mu.Unlock()
				if len(late) > 0 {
					t.Fatalf("iteration %d (end %s): deadline set after the body ended: %v", i, end, late)
				}
			}
		})
	}
}
