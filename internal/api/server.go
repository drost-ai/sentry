// Package api serves the platform's v1 HTTP API. Routes come from
// contract.Routes; each request is authenticated, role-checked and, for JSON
// bodies, validated against the generated schema before its handler runs.
// Logs carry request IDs, route IDs, principal IDs and statuses only: never
// tokens, query strings, headers or bodies.
package api

import (
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"path"
	"strings"
	"sync"
	"time"

	"github.com/drost-ai/sentry/internal/action"
	"github.com/drost-ai/sentry/internal/auth"
	"github.com/drost-ai/sentry/internal/catalog"
	"github.com/drost-ai/sentry/internal/contract"
	"github.com/drost-ai/sentry/internal/detect"
	"github.com/drost-ai/sentry/internal/store"
)

// Call is the per-request context passed to handlers.
type Call struct {
	Route     contract.Route
	Principal contract.Principal
	RequestID string
	Request   *http.Request
	Writer    http.ResponseWriter
	server    *Server
	status    int
}

// Handler implements one route. It returns either a value to encode with the
// route's success status, or an error.
type Handler func(c *Call) (any, error)

// Options configure the server.
type Options struct {
	Store                 *store.Store
	Auth                  *auth.Service
	Logger                *slog.Logger
	AdminAllowNonLoopback bool
	Build                 string
	// ActivationKey signs emergency restoration activations (nil: none
	// can be issued).
	ActivationKey []byte
	// Custody reads archive custody (E03); nil when there never was an
	// archive.
	Custody CustodySource
	// Preserved reports whether a record has a preserved copy (E03).
	Preserved func(tx *store.Tx, evidenceID string) bool
	// FrontDoors are the targets' independent front doors whose audit
	// logs the platform reconciles (E04), by target.
	FrontDoors map[string]*FrontDoorTrust
}

// Server is the API server.
type Server struct {
	rawReadObserver func(RawReadSpan)
	metadataHistory MetadataService
	opts            Options
	mux             *http.ServeMux
	handlers        map[string]Handler
	log             *slog.Logger
	started         time.Time
	health          HealthSource

	grantRevoked GrantRevokedHook
	detector     *detect.Detector
	actions      *action.Service
	verifier     Verifier
	closing      chan struct{}
	closeOnce    sync.Once
}

// BeginShutdown releases long-polling requests so a graceful shutdown does
// not wait for their full wait period.
func (s *Server) BeginShutdown() {
	s.closeOnce.Do(func() { close(s.closing) })
}

// Closing is closed when shutdown begins.
func (s *Server) Closing() <-chan struct{} { return s.closing }

// SetGrantRevokedHook installs the hook run inside grant revocation.
func (s *Server) SetGrantRevokedHook(h GrantRevokedHook) { s.grantRevoked = h }

func jsonUnmarshal(data []byte, v any) error { return json.Unmarshal(data, v) }

// HealthSource reports component health (set by the platform assembly). It
// receives the caller's target scope; all is true for admins.
type HealthSource func(targets []string, all bool) []contract.ComponentHealth

// New creates a server with the identity and admin handlers registered.
func New(opts Options) *Server {
	logger := opts.Logger
	if logger == nil {
		logger = slog.New(slog.NewJSONHandler(discard{}, nil))
	}
	s := &Server{opts: opts, mux: http.NewServeMux(), handlers: map[string]Handler{}, log: logger, started: time.Now(), closing: make(chan struct{})}
	s.registerIdentity()
	s.registerAdmin()
	s.registerRestorations()
	s.registerOperatorRestorations()
	return s
}

type discard struct{}

func (discard) Write(p []byte) (int, error) { return len(p), nil }

// Handle registers a handler for a route ID.
func (s *Server) Handle(routeID string, h Handler) {
	if _, ok := contract.RouteByID(routeID); !ok {
		panic("api: unknown route " + routeID)
	}
	s.handlers[routeID] = h
}

// SetHealthSource installs the component health reporter.
func (s *Server) SetHealthSource(h HealthSource) { s.health = h }

// Registered reports whether a handler exists for routeID.
func (s *Server) Registered(routeID string) bool { _, ok := s.handlers[routeID]; return ok }

// Handler returns the root HTTP handler. Call after all Handle calls.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	for _, route := range contract.Routes {
		route := route
		h, ok := s.handlers[route.ID]
		if !ok && !route.Unavailable {
			continue
		}
		mux.HandleFunc(route.Method+" "+route.Path, func(w http.ResponseWriter, r *http.Request) {
			s.serve(route, h, w, r)
		})
	}
	mux.HandleFunc("/", s.notFound)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Reject non-canonical paths (dot segments, repeated or encoded
		// slashes) instead of letting the mux redirect them: route
		// parameters are opaque IDs, never filesystem paths.
		if r.URL.RawPath != "" || r.URL.Path != path.Clean(r.URL.Path) || strings.Contains(r.URL.Path, "//") {
			c := &Call{RequestID: contract.NewID("rq"), Request: r, Writer: w, server: s}
			w.Header().Set("X-Request-Id", c.RequestID)
			s.writeError(c, contract.Errorf(contract.ErrNotFound, "no such route"))
			return
		}
		mux.ServeHTTP(w, r)
	})
}

func (s *Server) serve(route contract.Route, h Handler, w http.ResponseWriter, r *http.Request) {
	start := time.Now()
	c := &Call{Route: route, RequestID: contract.NewID("rq"), Request: r, Writer: w, server: s}
	w.Header().Set("X-Request-Id", c.RequestID)
	w.Header().Set("Cache-Control", "no-store")
	defer func() {
		if v := recover(); v != nil {
			if v == http.ErrAbortHandler {
				panic(v)
			}
			s.log.Error("handler panic", "request_id", c.RequestID, "route", route.ID)
			s.writeError(c, contract.Errorf(contract.ErrInternal, "internal error"))
		}
		s.log.Info("request", "request_id", c.RequestID, "route", route.ID, "principal", c.Principal.PrincipalID, "status", c.status, "duration_ms", time.Since(start).Milliseconds())
	}()
	if route.Credential != "" {
		// The handler authenticates the caller by the credential in the
		// request (a service-account token); there is no principal yet.
		value, err := h(c)
		if err != nil {
			s.writeError(c, err)
			return
		}
		s.writeJSON(c, route.Status, value)
		return
	}
	principal, err := s.authenticate(r)
	if err != nil {
		w.Header().Set("WWW-Authenticate", `Bearer realm="sentry"`)
		s.writeError(c, err)
		return
	}
	c.Principal = principal
	if !roleAllowed(route, principal.Role) {
		s.audit(principal, "route."+route.ID, "", "denied", contract.ErrForbiddenRole)
		s.writeError(c, contract.Errorf(contract.ErrForbiddenRole, "role %s may not call %s", principal.Role, route.ID))
		return
	}
	if principal.Role == contract.RoleAdmin && !s.opts.AdminAllowNonLoopback && !loopbackPeer(r.RemoteAddr) {
		s.audit(principal, "route."+route.ID, "", "denied", contract.ErrForbiddenRole)
		s.writeError(c, contract.Errorf(contract.ErrForbiddenRole, "admin access is restricted to loopback peers in this profile"))
		return
	}
	if route.Unavailable {
		s.writeError(c, contract.Errorf(contract.ErrCapabilityUnavailable, "%s is not implemented in this build", route.ID))
		return
	}
	value, err := h(c)
	if err != nil {
		s.writeError(c, err)
		return
	}
	if c.status != 0 {
		return // handler streamed its own response
	}
	if value == nil {
		c.status = route.Status
		w.WriteHeader(route.Status)
		return
	}
	s.writeJSON(c, route.Status, value)
}

func roleAllowed(route contract.Route, role string) bool {
	for _, r := range route.Roles {
		if r == role {
			return true
		}
	}
	return false
}

func loopbackPeer(remote string) bool {
	host, _, err := net.SplitHostPort(remote)
	if err != nil {
		return false
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

func (s *Server) authenticate(r *http.Request) (contract.Principal, error) {
	header := r.Header.Get("Authorization")
	scheme, token, ok := strings.Cut(header, " ")
	if !ok || !strings.EqualFold(scheme, "Bearer") || token == "" {
		return contract.Principal{}, auth.ErrUnauthenticated
	}
	return s.opts.Auth.Authenticate(strings.TrimSpace(token))
}

func (s *Server) audit(p contract.Principal, op, target, outcome string, code contract.ErrorCode) {
	_ = s.opts.Store.UpdateLane(catalog.LaneInteractive, func(tx *store.Tx) error {
		return tx.Audit(contract.AuditEntry{Principal: p.PrincipalID, Operation: op, Target: target, Outcome: outcome, Code: string(code)})
	})
}

// MarkStreamed records that the handler wrote its own response.
func (c *Call) MarkStreamed(status int) { c.status = status }

// Server returns the owning server.
func (c *Call) Server() *Server { return c.server }

// DecodeJSON validates and decodes the request body into out.
func (c *Call) DecodeJSON(out any) error {
	ct := c.Request.Header.Get("Content-Type")
	if ct != "" && !strings.HasPrefix(strings.ToLower(ct), "application/json") {
		return contract.Errorf(contract.ErrUnsupportedMediaType, "request body must be application/json")
	}
	return contract.Decode(c.Request.Body, contract.MaxJSONRequestBytes, out)
}

// Param returns a path parameter.
func (c *Call) Param(name string) string { return c.Request.PathValue(name) }

func (s *Server) writeJSON(c *Call, status int, v any) {
	data, err := json.Marshal(v)
	if err != nil {
		s.writeError(c, err)
		return
	}
	c.status = status
	c.Writer.Header().Set("Content-Type", "application/json")
	c.Writer.WriteHeader(status)
	c.Writer.Write(append(data, '\n'))
}

func (s *Server) writeError(c *Call, err error) {
	var apiErr *contract.APIError
	if !errors.As(retrievalError(err), &apiErr) {
		switch {
		default:
			s.log.Error("internal error", "request_id", c.RequestID, "route", c.Route.ID, "error_class", fmt.Sprintf("%T", err))
			apiErr = contract.Errorf(contract.ErrInternal, "internal error")
		}
	}
	status := contract.StatusFor(apiErr.Code)
	c.status = status
	body := contract.ErrorBody{Error: contract.ErrorDetail{Code: apiErr.Code, Message: apiErr.Message, RequestID: c.RequestID, Violations: apiErr.Violations, Details: apiErr.Details}}
	data, _ := json.Marshal(body)
	c.Writer.Header().Set("Content-Type", "application/json")
	c.Writer.WriteHeader(status)
	c.Writer.Write(append(data, '\n'))
}

func (s *Server) notFound(w http.ResponseWriter, r *http.Request) {
	c := &Call{RequestID: contract.NewID("rq"), Request: r, Writer: w, server: s}
	w.Header().Set("X-Request-Id", c.RequestID)
	for _, route := range contract.Routes {
		if pathMatches(route.Path, r.URL.Path) && route.Method != r.Method {
			s.writeError(c, contract.Errorf(contract.ErrMethodNotAllowed, "method not allowed"))
			return
		}
	}
	s.writeError(c, contract.Errorf(contract.ErrNotFound, "no such route"))
}

func pathMatches(pattern, path string) bool {
	ps, xs := strings.Split(pattern, "/"), strings.Split(path, "/")
	if len(ps) != len(xs) {
		return false
	}
	for i := range ps {
		if strings.HasPrefix(ps[i], "{") {
			if xs[i] == "" {
				return false
			}
			continue
		}
		if ps[i] != xs[i] {
			return false
		}
	}
	return true
}
