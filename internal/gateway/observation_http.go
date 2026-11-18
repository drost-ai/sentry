package gateway

import (
	"bufio"
	"context"
	"io"
	"net"
	"net/http"
	"strings"
	"sync/atomic"
)

type observationRequest struct {
	io.ReadCloser
	bytes atomic.Uint64
	eof   atomic.Bool
}

func (b *observationRequest) Read(p []byte) (int, error) {
	n, err := b.ReadCloser.Read(p)
	b.bytes.Add(uint64(n))
	if err == io.EOF {
		b.eof.Store(true)
	}
	return n, err
}

type observationExchange struct {
	request   observationRequest
	response  uint64
	status    int
	streaming bool
	upgraded  bool
	failed    bool
}

type observationHTTPKey struct{}

type observationWriter struct {
	http.ResponseWriter
	exchange *observationExchange
}

// Unwrap retains ResponseController flushing and HTTP/1 hijacking. The
// upgrade handshake and subsequent frames bypass the semantic body counters.
func (w observationWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }

func (w observationWriter) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	conn, rw, err := http.NewResponseController(w.ResponseWriter).Hijack()
	if err == nil {
		w.exchange.upgraded = true
	}
	return conn, rw, err
}

func (w observationWriter) WriteHeader(status int) {
	if status >= 200 || status == http.StatusSwitchingProtocols {
		w.exchange.status = status
	}
	w.ResponseWriter.WriteHeader(status)
}

func (w observationWriter) Write(p []byte) (int, error) {
	n, err := w.ResponseWriter.Write(p)
	w.exchange.response += uint64(n)
	if err != nil || n != len(p) {
		w.exchange.failed = true
	}
	return n, err
}

func (r *observationRecorder) observeHTTP(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		state := &observationExchange{}
		r.begin()
		finished := false
		defer func() {
			if !finished {
				state.failed = true
			}
			r.complete(req, state)
		}()
		if req.Body != nil && req.Body != http.NoBody {
			state.request.ReadCloser = req.Body
			req.Body = &state.request
		} else {
			state.request.eof.Store(true)
		}
		req = req.WithContext(context.WithValue(req.Context(), observationHTTPKey{}, state))
		next.ServeHTTP(observationWriter{w, state}, req)
		finished = true
	})
}

func observeProxyResponse(resp *http.Response) {
	if resp.Request == nil {
		return
	}
	state, _ := resp.Request.Context().Value(observationHTTPKey{}).(*observationExchange)
	if state == nil {
		return
	}
	media, _, _ := strings.Cut(resp.Header.Get("Content-Type"), ";")
	state.streaming = resp.StatusCode != http.StatusSwitchingProtocols &&
		(resp.ContentLength < 0 || strings.EqualFold(strings.TrimSpace(media), "text/event-stream"))
}
