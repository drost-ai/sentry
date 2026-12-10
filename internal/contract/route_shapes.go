package contract

import (
	"errors"
	"fmt"
	"time"
)

// FormatRouteShapeSnapshot identifies a sanitized, memory-only route metadata
// summary reported by a gateway running in hit_only capture mode.
const FormatRouteShapeSnapshot = "drost.sentry.route-shapes.v1"

// RouteShapeEntry summarizes observed HTTP metadata for one (method, canonical_path)
// pair without retaining query parameter values, headers, cookies or bodies.
type RouteShapeEntry struct {
	Method        string    `json:"method" schema:"pattern=^[A-Z!#$%&'*+.^_|~0-9-]{1,16}$"`
	CanonicalPath string    `json:"canonical_path" schema:"minLength=1;maxLength=512"`
	TotalSeen     int64     `json:"total_seen" schema:"min=1"`
	Status2xx     int64     `json:"status_2xx" schema:"min=0"`
	Status4xx     int64     `json:"status_4xx" schema:"min=0"`
	Status5xx     int64     `json:"status_5xx" schema:"min=0"`
	QueryKeys     []string  `json:"query_keys,omitempty" schema:"maxItems=32"`
	ContentTypes  []string  `json:"content_types,omitempty" schema:"maxItems=16"`
	LastSeenAt    time.Time `json:"last_seen_at"`
}

// RouteShapeSnapshot holds bounded sanitized route shapes for one target.
type RouteShapeSnapshot struct {
	Format    string            `json:"format" schema:"enum=drost.sentry.route-shapes.v1"`
	Target    string            `json:"target" schema:"pattern=^[a-z0-9][a-z0-9-]{0,62}$"`
	UpdatedAt time.Time         `json:"updated_at"`
	Routes    []RouteShapeEntry `json:"routes" schema:"maxItems=128"`
}

// Validate checks bounds and invariants of a route shape snapshot.
func (s *RouteShapeSnapshot) Validate() error {
	if s.Format != FormatRouteShapeSnapshot {
		return fmt.Errorf("unexpected format %q", s.Format)
	}
	if !ValidName(s.Target) {
		return errors.New("invalid target")
	}
	if len(s.Routes) > 128 {
		return errors.New("routes exceeds 128 entries")
	}
	for _, r := range s.Routes {
		if r.Method == "" || r.CanonicalPath == "" || r.CanonicalPath[0] != '/' {
			return errors.New("route shape entry requires method and canonical_path starting with /")
		}
		if r.TotalSeen < 1 {
			return errors.New("route shape total_seen must be positive")
		}
		if len(r.QueryKeys) > 32 || len(r.ContentTypes) > 16 {
			return errors.New("route shape metadata exceeds field limits")
		}
	}
	return nil
}
