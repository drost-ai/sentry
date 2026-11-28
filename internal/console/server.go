package console

import (
	"context"
	"embed"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"time"

	"github.com/drost-ai/sentry/internal/apiclient"
)

//go:embed ui
var uiFiles embed.FS

// contentPolicy lets the page load only its own files and talk only to this
// server. The UI builds every node with text content, never markup.
const contentPolicy = "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; font-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'"

// actionHeader must accompany every request that makes the platform do
// something (an audited read, a release). A page on another site cannot send
// a custom header to this server, because the server never answers the
// browser's cross-origin permission request.
const actionHeader = "X-Drost-Console"

const pageTimeout = 20 * time.Second

// Server serves the console page and the views it renders. It has no login:
// it is meant to listen on loopback and be reached through a tunnel, and it
// refuses requests addressed to any other host name.
type Server struct {
	State *State
	// Pages builds the on-demand pages. Nil serves the live view only.
	Pages *Pages
	// AllowedHosts are host names, besides loopback, a request may be
	// addressed to (for example the name of a private tunnel endpoint).
	AllowedHosts []string
	// Interval is the time between pushed snapshots. Zero means one second.
	Interval time.Duration
}

// Handler returns the console's HTTP handler.
func (s *Server) Handler() http.Handler {
	sub, err := fs.Sub(uiFiles, "ui")
	if err != nil {
		panic(err)
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/snapshot", s.snapshot)
	mux.HandleFunc("GET /api/stream", s.stream)
	if p := s.Pages; p != nil {
		mux.HandleFunc("GET /api/incidents", page(func(ctx context.Context, _ *http.Request) (any, error) { return p.Incidents(ctx) }))
		mux.HandleFunc("GET /api/incidents/{id}", page(func(ctx context.Context, r *http.Request) (any, error) { return p.Incident(ctx, r.PathValue("id")) }))
		mux.HandleFunc("GET /api/investigations/{id}", page(func(ctx context.Context, r *http.Request) (any, error) {
			return p.Investigation(ctx, r.PathValue("id"))
		}))
		mux.HandleFunc("GET /api/controls", page(func(ctx context.Context, _ *http.Request) (any, error) { return p.Controls(ctx) }))
		mux.HandleFunc("GET /api/controls/{id}", page(func(ctx context.Context, r *http.Request) (any, error) { return p.Control(ctx, r.PathValue("id")) }))
		mux.HandleFunc("GET /api/evidence/{id}", page(func(ctx context.Context, r *http.Request) (any, error) { return p.Evidence(ctx, r.PathValue("id")) }))
		mux.HandleFunc("GET /api/health", page(func(ctx context.Context, _ *http.Request) (any, error) { return p.Health(ctx) }))
		mux.HandleFunc("GET /api/access", page(func(ctx context.Context, _ *http.Request) (any, error) { return p.Access(ctx) }))
		mux.HandleFunc("GET /api/sensors", page(func(ctx context.Context, _ *http.Request) (any, error) { return p.Sensors(ctx) }))
		mux.HandleFunc("POST /api/evidence/{id}/reveal", page(func(ctx context.Context, r *http.Request) (any, error) { return p.Reveal(ctx, r.PathValue("id")) }))
		mux.HandleFunc("POST /api/controls/{id}/release", page(func(ctx context.Context, r *http.Request) (any, error) { return p.Release(ctx, r.PathValue("id")) }))
	}
	mux.Handle("GET /", http.FileServer(http.FS(sub)))
	return s.guard(mux)
}

// page serves one on-demand page as JSON. An API failure is reported by its
// code only, never by its message.
func page(build func(context.Context, *http.Request) (any, error)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		ctx, cancel := context.WithTimeout(r.Context(), pageTimeout)
		defer cancel()
		out, err := build(ctx, r)
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		if err != nil {
			status, code := http.StatusBadGateway, "platform_unreachable"
			switch {
			case errors.Is(err, ErrNotFound):
				status, code = http.StatusNotFound, "not_found"
			case errors.Is(err, ErrNotEnabled):
				status, code = http.StatusForbidden, "not_enabled"
			case apiclient.Code(err) != "":
				code = string(apiclient.Code(err))
			}
			w.WriteHeader(status)
			json.NewEncoder(w).Encode(map[string]string{"error": code})
			return
		}
		json.NewEncoder(w).Encode(out)
	}
}

func (s *Server) guard(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Content-Security-Policy", contentPolicy)
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Cross-Origin-Resource-Policy", "same-origin")
		// The page files change with the binary and carry no validator, so
		// a browser must not reuse an older copy after an upgrade.
		h.Set("Cache-Control", "no-cache")
		api := strings.HasPrefix(r.URL.Path, "/api/")
		switch r.Method {
		case http.MethodGet, http.MethodHead:
		case http.MethodPost:
			if !api || r.Header.Get(actionHeader) == "" {
				http.Error(w, "this request must come from the console page", http.StatusForbidden)
				return
			}
		default:
			h.Set("Allow", "GET, HEAD")
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		if !s.hostAllowed(r.Host) {
			http.Error(w, "this console is not served under that host name", http.StatusMisdirectedRequest)
			return
		}
		// A browser says where a request comes from. Data and actions are
		// for the console's own page (or a non-browser client, which sends
		// no such header); another site may at most link to the page.
		if site := r.Header.Get("Sec-Fetch-Site"); api && site != "" && site != "same-origin" && !(site == "none" && r.Method != http.MethodPost) {
			http.Error(w, "this request must come from the console page", http.StatusForbidden)
			return
		}
		next.ServeHTTP(w, r)
	})
}

// hostAllowed defends a loopback listener against a page on another site
// that resolves its own name to 127.0.0.1.
func (s *Server) hostAllowed(hostport string) bool {
	host := hostport
	if h, _, err := net.SplitHostPort(hostport); err == nil {
		host = h
	}
	host = strings.ToLower(strings.Trim(host, "[]"))
	if host == "localhost" {
		return true
	}
	if ip, err := netip.ParseAddr(host); err == nil && ip.IsLoopback() {
		return true
	}
	for _, allowed := range s.AllowedHosts {
		if host == strings.ToLower(allowed) {
			return true
		}
	}
	return false
}

func (s *Server) snapshot(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	json.NewEncoder(w).Encode(s.State.Snapshot())
}

// stream pushes the whole bounded view once per interval as server-sent
// events. A view is small, so the browser needs no merge logic and a missed
// event costs nothing.
func (s *Server) stream(w http.ResponseWriter, r *http.Request) {
	flusher, ok := w.(http.Flusher)
	if !ok {
		http.Error(w, "streaming is not supported", http.StatusInternalServerError)
		return
	}
	interval := s.Interval
	if interval <= 0 {
		interval = time.Second
	}
	h := w.Header()
	h.Set("Content-Type", "text/event-stream")
	h.Set("Cache-Control", "no-store")
	h.Set("X-Accel-Buffering", "no")
	send := func() error {
		data, err := json.Marshal(s.State.Snapshot())
		if err != nil {
			return err
		}
		if _, err := fmt.Fprintf(w, "event: snapshot\ndata: %s\n\n", data); err != nil {
			return err
		}
		flusher.Flush()
		return nil
	}
	if send() != nil {
		return
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-r.Context().Done():
			return
		case <-ticker.C:
			if send() != nil {
				return
			}
		}
	}
}

// LoopbackAddress reports whether a listen address binds only loopback.
func LoopbackAddress(addr string) bool {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return false
	}
	if host == "localhost" {
		return true
	}
	ip, err := netip.ParseAddr(strings.Trim(host, "[]"))
	return err == nil && ip.IsLoopback()
}
