package contract

import (
	"errors"
	"fmt"
	"time"
)

// FormatRouteShapeSnapshot identifies a sanitized, memory-only route metadata
// summary reported by a gateway running in hit_only capture mode.
const FormatRouteShapeSnapshot = "drost.sentry.route-shapes.v1"

// FieldShapeSummary summarizes observed byte lengths and character-class
// counts for one parameter or structured body field on a route. No raw field
// values, substrings or digests are ever stored.
//
// It describes the requests the gateway saw, not the requests the
// application's users send: an attacker's requests that no control matched
// are among them. Answered2xx, Answered4xx and Answered5xx say how the
// requests that carried the field were answered, which is the only thing the
// gateway knows about who sent them; a tester's requests can be left out at
// the gateway (shape_exclude_sources).
type FieldShapeSummary struct {
	Location      string `json:"location" schema:"enum=query|header|multipart|json|form"`
	Name          string `json:"name" schema:"minLength=1;maxLength=128"`
	Seen          int64  `json:"seen" schema:"min=1"`
	Answered2xx   int64  `json:"answered_2xx,omitempty" schema:"min=0"`
	Answered4xx   int64  `json:"answered_4xx,omitempty" schema:"min=0"`
	Answered5xx   int64  `json:"answered_5xx,omitempty" schema:"min=0"`
	MinLen        int    `json:"min_len" schema:"min=0"`
	MaxLen        int    `json:"max_len" schema:"min=0"`
	Empty         int64  `json:"empty,omitempty" schema:"min=0"`
	AlphaNumOnly  int64  `json:"alphanum_only,omitempty" schema:"min=0"`
	Identifier    int64  `json:"identifier,omitempty" schema:"min=0"`
	PathLike      int64  `json:"path_like,omitempty" schema:"min=0"`
	UUIDLike      int64  `json:"uuid_like,omitempty" schema:"min=0"`
	Numeric       int64  `json:"numeric,omitempty" schema:"min=0"`
	HasSpace      int64  `json:"has_space,omitempty" schema:"min=0"`
	HasQuotesMeta int64  `json:"has_quotes_meta,omitempty" schema:"min=0"`
	NonUTF8       int64  `json:"non_utf8,omitempty" schema:"min=0"`
}

// RouteShapeEntry summarizes observed HTTP metadata for one (method, canonical_path)
// pair without retaining query parameter values, headers, cookies or bodies.
type RouteShapeEntry struct {
	Method        string              `json:"method" schema:"pattern=^[A-Z!#$%&'*+.^_|~0-9-]{1,16}$"`
	CanonicalPath string              `json:"canonical_path" schema:"minLength=1;maxLength=512"`
	TotalSeen     int64               `json:"total_seen" schema:"min=1"`
	Status2xx     int64               `json:"status_2xx" schema:"min=0"`
	Status4xx     int64               `json:"status_4xx" schema:"min=0"`
	Status5xx     int64               `json:"status_5xx" schema:"min=0"`
	QueryKeys     []string            `json:"query_keys,omitempty" schema:"maxItems=32"`
	ContentTypes  []string            `json:"content_types,omitempty" schema:"maxItems=16"`
	FieldShapes   []FieldShapeSummary `json:"field_shapes,omitempty" schema:"maxItems=64"`
	LastSeenAt    time.Time           `json:"last_seen_at"`
}

// MaxRouteShapes bounds the routes of one snapshot.
const MaxRouteShapes = 128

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
	if len(s.Routes) > MaxRouteShapes {
		return fmt.Errorf("routes exceeds %d entries", MaxRouteShapes)
	}
	for _, r := range s.Routes {
		if r.Method == "" || r.CanonicalPath == "" || r.CanonicalPath[0] != '/' {
			return errors.New("route shape entry requires method and canonical_path starting with /")
		}
		if r.TotalSeen < 1 {
			return errors.New("route shape total_seen must be positive")
		}
		if len(r.QueryKeys) > 32 || len(r.ContentTypes) > 16 || len(r.FieldShapes) > 64 {
			return errors.New("route shape metadata exceeds field limits")
		}
		for _, fs := range r.FieldShapes {
			if fs.Name == "" || len(fs.Name) > 128 || fs.Seen < 1 || fs.MinLen < 0 || fs.MaxLen < fs.MinLen {
				return errors.New("invalid field shape summary")
			}
			if fs.Answered2xx < 0 || fs.Answered4xx < 0 || fs.Answered5xx < 0 || fs.Answered2xx+fs.Answered4xx+fs.Answered5xx > fs.Seen {
				return errors.New("field shape answered counts must be non-negative and at most seen")
			}
			switch fs.Location {
			case "query", "header", "multipart", "json", "form":
			default:
				return fmt.Errorf("invalid field shape location %q", fs.Location)
			}
		}
	}
	return nil
}
