// Package fixture is the harmless synthetic upstream application used by
// local demos and tests. It executes nothing, stores nothing outside memory
// and holds no Sentry state or keys. A separate introspection listener lets
// tests prove whether a request reached the upstream.
//
// One route, /api/diag, returns canned text that looks like command output
// when its input contains a synthetic marker. It simulates a vulnerable
// application's observable consequence; nothing is executed.
package fixture

import (
	"bufio"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Received is one request as the fixture saw it.
type Received struct {
	Seq          int       `json:"seq"`
	At           time.Time `json:"at"`
	Method       string    `json:"method"`
	Path         string    `json:"path"`
	RawQuery     string    `json:"raw_query,omitempty"`
	Marker       string    `json:"marker,omitempty"`
	BodyBytes    int64     `json:"body_bytes"`
	RemoteAddr   string    `json:"remote_addr"`
	ForwardedFor string    `json:"x_forwarded_for,omitempty"`
	Proto        string    `json:"proto"`
	Host         string    `json:"host"`
	Upgrade      string    `json:"upgrade,omitempty"`
	Trailers     int       `json:"trailers,omitempty"`
	RequestID    string    `json:"sentry_request_id,omitempty"`
	Attempt      string    `json:"sentry_attempt,omitempty"`
}

// App is the fixture application.
type App struct {
	mu       sync.Mutex
	received []Received
	seq      int
}

// New returns an empty fixture.
func New() *App { return &App{} }

func (a *App) record(r *http.Request, bodyBytes int64) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.seq++
	a.received = append(a.received, Received{
		Seq: a.seq, At: time.Now().UTC(), Method: r.Method, Path: r.URL.Path, RawQuery: r.URL.RawQuery, Marker: r.Header.Get("X-Fixture-Marker"),
		BodyBytes: bodyBytes, RemoteAddr: r.RemoteAddr, ForwardedFor: r.Header.Get("X-Forwarded-For"),
		Proto: r.Proto, Host: r.Host, Upgrade: r.Header.Get("Upgrade"), Trailers: len(r.Trailer),
		RequestID: r.Header.Get("Sentry-Request-Id"), Attempt: r.Header.Get("Sentry-Attempt"),
	})
	if len(a.received) > 10000 {
		a.received = a.received[len(a.received)-10000:]
	}
}

// Handler serves the application routes.
func (a *App) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /{$}", func(w http.ResponseWriter, r *http.Request) {
		a.record(r, 0)
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		io.WriteString(w, "drost sentry synthetic fixture\n")
	})
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) {
		a.record(r, 0)
		io.WriteString(w, "ok\n")
	})
	mux.HandleFunc("GET /api/search", func(w http.ResponseWriter, r *http.Request) {
		a.record(r, 0)
		writeJSON(w, 200, map[string]any{"query_length": len(r.URL.Query().Get("q")), "results": []string{}})
	})
	mux.HandleFunc("POST /api/search", func(w http.ResponseWriter, r *http.Request) {
		n, _ := io.Copy(io.Discard, r.Body)
		a.record(r, n)
		writeJSON(w, 200, map[string]any{"body_bytes": n, "results": []string{}})
	})
	mux.HandleFunc("POST /api/exchange", func(w http.ResponseWriter, r *http.Request) {
		// Answers with as many synthetic bytes as it received (at most
		// 1 MiB), never the request's own bytes: the E03 sustained
		// workload's request-and-response pair.
		n, err := io.Copy(io.Discard, io.LimitReader(r.Body, 1<<20))
		a.record(r, n)
		if err != nil {
			http.Error(w, "upload interrupted", http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "application/octet-stream")
		w.Header().Set("Content-Length", strconv.FormatInt(n, 10))
		io.Copy(w, &Pattern{Remaining: n})
	})
	mux.HandleFunc("GET /api/echo", func(w http.ResponseWriter, r *http.Request) {
		// Reflects input verbatim: used to test that reflected text is not
		// mistaken for a server-side consequence.
		a.record(r, 0)
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		io.WriteString(w, r.URL.Query().Get("msg"))
	})
	mux.HandleFunc("GET /api/diag", func(w http.ResponseWriter, r *http.Request) {
		a.record(r, 0)
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		host := rawParam(r.URL.RawQuery, "host")
		io.WriteString(w, "PING "+sanitize(host)+": synthetic diagnostics disabled\n")
		if strings.Contains(host, ";id") || strings.Contains(host, "|id") {
			// Simulated consequence text; no command runs.
			io.WriteString(w, "uid=33(www-data) gid=33(www-data) groups=33(www-data)\n")
		}
	})
	mux.HandleFunc("GET /api/items/{id}", func(w http.ResponseWriter, r *http.Request) {
		a.record(r, 0)
		writeJSON(w, 200, map[string]any{"id": sanitize(r.PathValue("id")), "name": "synthetic item"})
	})
	mux.HandleFunc("POST /upload", func(w http.ResponseWriter, r *http.Request) {
		h := sha256.New()
		n, err := io.Copy(h, r.Body)
		a.record(r, n)
		if err != nil {
			http.Error(w, "upload interrupted", http.StatusBadRequest)
			return
		}
		writeJSON(w, 200, map[string]any{"bytes": n, "sha256": hex.EncodeToString(h.Sum(nil))})
	})
	mux.HandleFunc("POST /upload/prefix", func(w http.ResponseWriter, r *http.Request) {
		// Reads only a prefix of the body and responds immediately, closing
		// the connection: models an upstream that rejects early.
		limit, _ := strconv.ParseInt(r.URL.Query().Get("read"), 10, 64)
		n, _ := io.CopyN(io.Discard, r.Body, limit)
		a.record(r, n)
		w.Header().Set("Connection", "close")
		writeJSON(w, 413, map[string]any{"read_bytes": n})
	})
	mux.HandleFunc("GET /download", func(w http.ResponseWriter, r *http.Request) {
		a.record(r, 0)
		size, _ := strconv.ParseInt(r.URL.Query().Get("size"), 10, 64)
		if size < 0 || size > 4<<30 {
			http.Error(w, "size out of range", http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "application/octet-stream")
		w.Header().Set("Content-Length", strconv.FormatInt(size, 10))
		io.Copy(w, &Pattern{Remaining: size})
	})
	mux.HandleFunc("GET /stream", func(w http.ResponseWriter, r *http.Request) {
		a.record(r, 0)
		chunks, _ := strconv.Atoi(r.URL.Query().Get("chunks"))
		interval, _ := strconv.Atoi(r.URL.Query().Get("interval_ms"))
		if chunks <= 0 || chunks > 10000 {
			chunks = 5
		}
		w.Header().Set("Content-Type", "text/plain")
		w.Header().Set("Trailer", "X-Fixture-Chunks")
		h := sha256.New()
		for i := 0; i < chunks; i++ {
			line := fmt.Sprintf("chunk %d\n", i)
			io.WriteString(w, line)
			h.Write([]byte(line))
			if f, ok := w.(http.Flusher); ok {
				f.Flush()
			}
			time.Sleep(time.Duration(interval) * time.Millisecond)
		}
		w.Header().Set("X-Fixture-Chunks", strconv.Itoa(chunks))
	})
	mux.HandleFunc("GET /echo-upgrade", func(w http.ResponseWriter, r *http.Request) {
		a.record(r, 0)
		if !strings.EqualFold(r.Header.Get("Upgrade"), "sentry-echo") {
			http.Error(w, "expected Upgrade: sentry-echo", http.StatusBadRequest)
			return
		}
		conn, brw, err := http.NewResponseController(w).Hijack()
		if err != nil {
			return
		}
		defer conn.Close()
		brw.WriteString("HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: sentry-echo\r\n\r\n")
		brw.Flush()
		conn.SetDeadline(time.Now().Add(30 * time.Second))
		scanner := bufio.NewScanner(brw.Reader)
		for scanner.Scan() {
			line := scanner.Text()
			if line == "bye" {
				brw.WriteString("bye\n")
				brw.Flush()
				return
			}
			brw.WriteString("echo: " + line + "\n")
			brw.Flush()
		}
	})
	mux.HandleFunc("GET /redirect", func(w http.ResponseWriter, r *http.Request) {
		a.record(r, 0)
		w.Header().Set("Location", "/api/items/"+sanitize(r.URL.Query().Get("to")))
		w.WriteHeader(http.StatusFound)
	})
	mux.HandleFunc("GET /events", func(w http.ResponseWriter, r *http.Request) {
		// Server-sent events: each event is flushed as it is produced.
		a.record(r, 0)
		count, _ := strconv.Atoi(r.URL.Query().Get("count"))
		interval, _ := strconv.Atoi(r.URL.Query().Get("interval_ms"))
		if count <= 0 || count > 100000 {
			count = 3
		}
		w.Header().Set("Content-Type", "text/event-stream")
		w.Header().Set("Cache-Control", "no-store")
		for i := 0; i < count; i++ {
			fmt.Fprintf(w, "id: %d\ndata: synthetic event %d\n\n", i, i)
			http.NewResponseController(w).Flush()
			select {
			case <-r.Context().Done():
				return
			case <-time.After(time.Duration(interval) * time.Millisecond):
			}
		}
	})
	mux.HandleFunc("POST /upload/trailers", func(w http.ResponseWriter, r *http.Request) {
		// Reads the whole body, then reports the request trailers it saw.
		n, _ := io.Copy(io.Discard, r.Body)
		a.record(r, n)
		trailers := map[string]string{}
		for k := range r.Trailer {
			trailers[k] = r.Trailer.Get(k)
		}
		w.Header().Set("Trailer", "X-Fixture-Body-Bytes")
		writeJSON(w, 200, map[string]any{"bytes": n, "trailers": trailers})
		w.Header().Set("X-Fixture-Body-Bytes", strconv.FormatInt(n, 10))
	})
	mux.HandleFunc("GET /gzip", func(w http.ResponseWriter, r *http.Request) {
		// A precompressed body: the gateway must relay the encoded bytes.
		a.record(r, 0)
		w.Header().Set("Content-Type", "text/plain")
		w.Header().Set("Content-Encoding", "gzip")
		gz := gzip.NewWriter(w)
		for i := 0; i < 1000; i++ {
			fmt.Fprintf(gz, "synthetic compressible line %d\n", i)
		}
		gz.Close()
	})
	mux.HandleFunc("GET /altsvc", func(w http.ResponseWriter, r *http.Request) {
		// An upstream advertising an alternative (HTTP/3) service.
		a.record(r, 0)
		w.Header().Set("Alt-Svc", `h3=":443"; ma=86400`)
		writeJSON(w, 200, map[string]any{"advertised": true})
	})
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		n, _ := io.Copy(io.Discard, io.LimitReader(r.Body, 1<<20))
		a.record(r, n)
		http.NotFound(w, r)
	})
	return mux
}

// IntrospectionHandler reports which requests reached the application.
func (a *App) IntrospectionHandler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /__fixture/received", func(w http.ResponseWriter, r *http.Request) {
		since, _ := strconv.Atoi(r.URL.Query().Get("since"))
		marker := r.URL.Query().Get("marker")
		a.mu.Lock()
		out := []Received{}
		for _, rec := range a.received {
			if rec.Seq > since && (marker == "" || rec.Marker == marker) {
				out = append(out, rec)
			}
		}
		last := a.seq
		a.mu.Unlock()
		writeJSON(w, 200, map[string]any{"received": out, "last_seq": last})
	})
	return mux
}

// Snapshot returns received requests after seq.
func (a *App) Snapshot(since int) []Received {
	a.mu.Lock()
	defer a.mu.Unlock()
	var out []Received
	for _, rec := range a.received {
		if rec.Seq > since {
			out = append(out, rec)
		}
	}
	return out
}

// Pattern produces a deterministic byte stream without allocation.
type Pattern struct {
	Remaining int64
	offset    int64
}

func (p *Pattern) Read(b []byte) (int, error) {
	if p.Remaining == 0 {
		return 0, io.EOF
	}
	if int64(len(b)) > p.Remaining {
		b = b[:p.Remaining]
	}
	for i := range b {
		v := p.offset + int64(i)
		b[i] = byte(v*31 + v>>8)
	}
	p.offset += int64(len(b))
	p.Remaining -= int64(len(b))
	return len(b), nil
}

// rawParam reads a query parameter splitting only on '&', the way a naive
// application might, so values containing ';' are kept (url.ParseQuery would
// drop them).
func rawParam(rawQuery, name string) string {
	for _, piece := range strings.Split(rawQuery, "&") {
		k, v, _ := strings.Cut(piece, "=")
		if k == name {
			if decoded, err := url.QueryUnescape(v); err == nil {
				return decoded
			}
			return v
		}
	}
	return ""
}

func sanitize(s string) string {
	var b strings.Builder
	for _, r := range s {
		if r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '.' || r == '-' {
			b.WriteRune(r)
		}
		if b.Len() >= 64 {
			break
		}
	}
	return b.String()
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(v)
}
