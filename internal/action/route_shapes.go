package action

import (
	"sort"
	"time"

	"github.com/drost-ai/sentry/internal/contract"
	"github.com/drost-ai/sentry/internal/store"
)

// routeShapeRetention is how long a route stays in a target's shapes after it
// was last seen. Shapes are kept in memory only.
const routeShapeRetention = 24 * time.Hour

// ReportRouteShapes takes a gateway's bounded, sanitized in-memory route shape
// snapshot for its scoped target, without writing routine traffic metadata to
// disk.
//
// A snapshot is a window: the gateway's most recent requests. A gateway that
// has just restarted reports a window with almost nothing in it, and taking
// that as the whole picture would forget every route seen before. So each
// route keeps the fullest window reported for it (the one that saw most
// requests) until a fuller one arrives or the route has not been seen for
// routeShapeRetention. A count is therefore how many requests one recent
// window held, never a total.
func (s *Service) ReportRouteShapes(p contract.Principal, target string, snap contract.RouteShapeSnapshot) (contract.RouteShapeSnapshot, error) {
	if snap.Target != target {
		return contract.RouteShapeSnapshot{}, contract.Errorf(contract.ErrInvalidRequest, "snapshot target does not match path target")
	}
	if err := snap.Validate(); err != nil {
		return contract.RouteShapeSnapshot{}, contract.Errorf(contract.ErrInvalidRequest, "%s", err.Error())
	}
	if p.Target != "" && p.Target != target {
		return contract.RouteShapeSnapshot{}, contract.Errorf(contract.ErrTargetOutOfScope, "principal is not scoped to target %s", target)
	}
	now := s.now()
	reported := make([]contract.RouteShapeEntry, len(snap.Routes))
	for i, r := range snap.Routes {
		r.QueryKeys = append([]string(nil), r.QueryKeys...)
		r.ContentTypes = append([]string(nil), r.ContentTypes...)
		r.FieldShapes = append([]contract.FieldShapeSummary(nil), r.FieldShapes...)
		reported[i] = r
	}
	s.shapesMu.Lock()
	defer s.shapesMu.Unlock()
	if s.shapes == nil {
		s.shapes = make(map[string]contract.RouteShapeSnapshot)
	}
	merged := contract.RouteShapeSnapshot{
		Format: contract.FormatRouteShapeSnapshot, Target: target, UpdatedAt: now,
		Routes: mergeRouteShapes(s.shapes[target].Routes, reported, now),
	}
	s.shapes[target] = merged
	return merged, nil
}

// mergeRouteShapes is the shapes held for a target once a new window has
// been reported: for each route the fuller of the window held and the one
// reported, without the routes not seen for routeShapeRetention, and at most
// contract.MaxRouteShapes of them, those seen longest ago left out first.
func mergeRouteShapes(held, reported []contract.RouteShapeEntry, now time.Time) []contract.RouteShapeEntry {
	type route struct{ method, path string }
	kept := make(map[route]contract.RouteShapeEntry, len(held)+len(reported))
	for _, r := range held {
		if now.Sub(r.LastSeenAt) <= routeShapeRetention {
			kept[route{r.Method, r.CanonicalPath}] = r
		}
	}
	for _, r := range reported {
		k := route{r.Method, r.CanonicalPath}
		if old, ok := kept[k]; ok && old.TotalSeen > r.TotalSeen {
			// The window already held is fuller: it stays, and is known to be current.
			if r.LastSeenAt.After(old.LastSeenAt) {
				old.LastSeenAt = r.LastSeenAt
			}
			kept[k] = old
			continue
		}
		kept[k] = r
	}
	merged := make([]contract.RouteShapeEntry, 0, len(kept))
	for _, r := range kept {
		merged = append(merged, r)
	}
	byName := func(i, j int) bool {
		if merged[i].CanonicalPath != merged[j].CanonicalPath {
			return merged[i].CanonicalPath < merged[j].CanonicalPath
		}
		return merged[i].Method < merged[j].Method
	}
	if len(merged) > contract.MaxRouteShapes {
		sort.Slice(merged, func(i, j int) bool {
			if !merged[i].LastSeenAt.Equal(merged[j].LastSeenAt) {
				return merged[i].LastSeenAt.After(merged[j].LastSeenAt)
			}
			return byName(i, j)
		})
		merged = merged[:contract.MaxRouteShapes]
	}
	sort.Slice(merged, byName)
	return merged
}

// GetRouteShapes returns the latest sanitized in-memory route shapes for a target
// within the caller's scope.
func (s *Service) GetRouteShapes(p contract.Principal, target string) (contract.RouteShapeSnapshot, error) {
	err := s.store.View(func(tx *store.Tx) error {
		if !inScope(tx, p, target, s.now()) {
			return contract.Errorf(contract.ErrTargetOutOfScope, "target is out of scope")
		}
		return nil
	})
	if err != nil {
		return contract.RouteShapeSnapshot{}, err
	}
	s.shapesMu.RLock()
	snap, ok := s.shapes[target]
	s.shapesMu.RUnlock()
	if !ok {
		return contract.RouteShapeSnapshot{
			Format:    contract.FormatRouteShapeSnapshot,
			Target:    target,
			UpdatedAt: s.now(),
			Routes:    []contract.RouteShapeEntry{},
		}, nil
	}
	return snap, nil
}
