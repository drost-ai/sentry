package probe

import (
	"net"
	"net/http"
	"sync"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/modules/caddyhttp"
)

// The Caddy modules below adapt the same observation layer to Caddy's
// extension points: two listener wrappers (configured before and after the
// "tls" placeholder) and one HTTP middleware handler. They read the shared
// recorder registered under the configured name.

var (
	recordersMu sync.Mutex
	recorders   = map[string]*Recorder{}
)

// Register makes a recorder available to the Caddy modules by name.
func Register(name string, r *Recorder) {
	recordersMu.Lock()
	recorders[name] = r
	recordersMu.Unlock()
}

func lookup(name string) *Recorder {
	recordersMu.Lock()
	defer recordersMu.Unlock()
	return recorders[name]
}

func init() {
	caddy.RegisterModule(RawWrapper{})
	caddy.RegisterModule(PlainWrapper{})
	caddy.RegisterModule(SemanticHandler{})
}

// RawWrapper observes connections before TLS.
type RawWrapper struct {
	Recorder string `json:"recorder"`
}

// CaddyModule returns module information.
func (RawWrapper) CaddyModule() caddy.ModuleInfo {
	return caddy.ModuleInfo{ID: "caddy.listeners.sentry_raw_probe", New: func() caddy.Module { return new(RawWrapper) }}
}

// WrapListener implements caddy.ListenerWrapper.
func (w *RawWrapper) WrapListener(ln net.Listener) net.Listener {
	return Listener{Listener: ln, R: lookup(w.Recorder), Layer: PreTLS}
}

// PlainWrapper observes connections after the TLS listener.
type PlainWrapper struct {
	Recorder string `json:"recorder"`
}

// CaddyModule returns module information.
func (PlainWrapper) CaddyModule() caddy.ModuleInfo {
	return caddy.ModuleInfo{ID: "caddy.listeners.sentry_plain_probe", New: func() caddy.Module { return new(PlainWrapper) }}
}

// WrapListener implements caddy.ListenerWrapper.
func (w *PlainWrapper) WrapListener(ln net.Listener) net.Listener {
	return Listener{Listener: ln, R: lookup(w.Recorder), Layer: PostTLS}
}

// SemanticHandler observes requests as the Caddy HTTP handler chain sees
// them.
type SemanticHandler struct {
	Recorder string `json:"recorder"`
}

// CaddyModule returns module information.
func (SemanticHandler) CaddyModule() caddy.ModuleInfo {
	return caddy.ModuleInfo{ID: "http.handlers.sentry_semantic_probe", New: func() caddy.Module { return new(SemanticHandler) }}
}

// ServeHTTP implements caddyhttp.MiddlewareHandler.
func (h *SemanticHandler) ServeHTTP(w http.ResponseWriter, r *http.Request, next caddyhttp.Handler) error {
	rec := lookup(h.Recorder)
	obs := RequestObs(rec, r)
	cw := &countingBody{ReadCloser: r.Body}
	r.Body = cw
	defer func() {
		obs.BodyBytes = cw.n
		obs.Canceled = r.Context().Err() != nil
		rec.AddRequest(obs)
	}()
	return next.ServeHTTP(w, r)
}

var (
	_ caddy.ListenerWrapper       = (*RawWrapper)(nil)
	_ caddy.ListenerWrapper       = (*PlainWrapper)(nil)
	_ caddyhttp.MiddlewareHandler = (*SemanticHandler)(nil)
)
