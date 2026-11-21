package fixture

import (
	"bufio"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func testEdgeListener(t *testing.T, lb *EdgeLB) (string, func()) {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- lb.Serve(listener) }()
	stopped := false
	closeListener := func() {
		if stopped {
			return
		}
		stopped = true
		listener.Close()
		select {
		case err := <-done:
			if err != nil {
				t.Error(err)
			}
		case <-time.After(2 * time.Second):
			t.Error("balancer did not return after listener close")
		}
	}
	t.Cleanup(closeListener)
	return listener.Addr().String(), closeListener
}

func unavailableEdge(t *testing.T) *EdgeLB {
	t.Helper()
	lb, err := NewEdgeLB("test-edge", nil, "", nil, filepath.Join(t.TempDir(), "state.json"))
	if err != nil {
		t.Fatal(err)
	}
	return lb
}

func openEdgeTestConn(t *testing.T, address string) net.Conn {
	t.Helper()
	conn, err := net.DialTimeout("tcp", address, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	return conn
}

func expectNoEdgeResponse(t *testing.T, conn net.Conn) {
	t.Helper()
	if err := conn.SetReadDeadline(time.Now().Add(100 * time.Millisecond)); err != nil {
		t.Fatal(err)
	}
	var one [1]byte
	n, err := conn.Read(one[:])
	var timeout net.Error
	if n != 0 || !errors.As(err, &timeout) || !timeout.Timeout() {
		t.Fatalf("balancer replied or closed before it received a complete request: bytes=%q err=%v", one[:n], err)
	}
}

func TestEdgeLBWaitsForHTTPRequestBeforeUnavailable(t *testing.T) {
	address, _ := testEdgeListener(t, unavailableEdge(t))
	conn := openEdgeTestConn(t, address)
	expectNoEdgeResponse(t, conn)
	if _, err := io.WriteString(conn, "GET / HTTP/1.1\r\nHost: localhost\r\n"); err != nil {
		t.Fatal(err)
	}
	expectNoEdgeResponse(t, conn)
	if _, err := io.WriteString(conn, "\r\n"); err != nil {
		t.Fatal(err)
	}
	if err := conn.SetReadDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatal(err)
	}
	response, err := http.ReadResponse(bufio.NewReader(conn), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusServiceUnavailable || !response.Close || response.ContentLength != 0 {
		t.Fatalf("unexpected unavailable response: %s close=%v length=%d", response.Status, response.Close, response.ContentLength)
	}
}

func TestEdgeLBUnavailableForRealHTTPClient(t *testing.T) {
	address, _ := testEdgeListener(t, unavailableEdge(t))
	transport := &http.Transport{DisableKeepAlives: true}
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport, Timeout: 2 * time.Second}
	for i := 0; i < 8; i++ {
		response, err := client.Get("http://" + address + "/unavailable")
		if err != nil {
			t.Fatalf("request %d: %v", i, err)
		}
		response.Body.Close()
		if response.StatusCode != http.StatusServiceUnavailable {
			t.Fatalf("request %d: got %s", i, response.Status)
		}
	}
}

func TestEdgeLBUnavailableDoesNotWaitForHTTP10Body(t *testing.T) {
	address, _ := testEdgeListener(t, unavailableEdge(t))
	conn := openEdgeTestConn(t, address)
	if err := conn.SetDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatal(err)
	}
	if _, err := io.WriteString(conn, "POST / HTTP/1.0\r\nContent-Length: 100000\r\n\r\n"); err != nil {
		t.Fatal(err)
	}
	response, err := http.ReadResponse(bufio.NewReader(conn), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	if response.Proto != "HTTP/1.0" || response.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("unexpected HTTP/1.0 unavailable response: %s %s", response.Proto, response.Status)
	}
}

func TestEdgeLBTLSPassthroughRemainsAvailable(t *testing.T) {
	upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.TLS == nil {
			t.Error("TLS did not reach the backend")
		}
		io.WriteString(w, "upstream")
	}))
	defer upstream.Close()
	lb := unavailableEdge(t)
	lb.SetBackends([]LBBackend{{Name: "tls", Addr: upstream.Listener.Addr().String(), Weight: 1}})
	address, _ := testEdgeListener(t, lb)
	client := upstream.Client()
	client.Timeout = 2 * time.Second
	response, err := client.Get("https://" + address + "/pass-through")
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	body, err := io.ReadAll(response.Body)
	if err != nil || response.StatusCode != http.StatusOK || string(body) != "upstream" {
		t.Fatalf("TLS backend response: status=%d body=%q err=%v", response.StatusCode, body, err)
	}
}

func expectEdgeClosed(t *testing.T, conn net.Conn, wait time.Duration) {
	t.Helper()
	if err := conn.SetReadDeadline(time.Now().Add(wait)); err != nil {
		t.Fatal(err)
	}
	var one [1]byte
	n, err := conn.Read(one[:])
	var timeout net.Error
	if n != 0 || err == nil || (errors.As(err, &timeout) && timeout.Timeout()) {
		t.Fatalf("expected closed connection without response: bytes=%q err=%v", one[:n], err)
	}
}

func TestEdgeLBUnavailableRejectsUnreadableConnections(t *testing.T) {
	address, _ := testEdgeListener(t, unavailableEdge(t))
	t.Run("TLS record without plaintext response", func(t *testing.T) {
		conn := openEdgeTestConn(t, address)
		if _, err := conn.Write([]byte{0x16}); err != nil {
			t.Fatal(err)
		}
		expectEdgeClosed(t, conn, 500*time.Millisecond)
	})
	t.Run("oversized header", func(t *testing.T) {
		conn := openEdgeTestConn(t, address)
		if err := conn.SetWriteDeadline(time.Now().Add(2 * time.Second)); err != nil {
			t.Fatal(err)
		}
		// The peer may close while this deliberately incomplete header is sent.
		_, _ = io.WriteString(conn, "GET / HTTP/1.1\r\nX-Long: "+strings.Repeat("x", http.DefaultMaxHeaderBytes))
		expectEdgeClosed(t, conn, 2*time.Second)
	})
	t.Run("idle read deadline", func(t *testing.T) {
		expectEdgeClosed(t, openEdgeTestConn(t, address), 2*time.Second)
	})
}

func TestEdgeLBClosingListenerInterruptsUnavailableHeaderRead(t *testing.T) {
	address, closeListener := testEdgeListener(t, unavailableEdge(t))
	conn := openEdgeTestConn(t, address)
	if _, err := io.WriteString(conn, "GET / HTTP/1.1\r\nHost: localhost\r\n"); err != nil {
		t.Fatal(err)
	}
	expectNoEdgeResponse(t, conn)
	closeListener()
	expectEdgeClosed(t, conn, 500*time.Millisecond)
}
