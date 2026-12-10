package action

import (
	"github.com/drost-ai/sentry/internal/contract"
	"github.com/drost-ai/sentry/internal/store"
)

// ReportRouteShapes stores a gateway's bounded, sanitized in-memory route shape
// snapshot for its scoped target without writing routine traffic metadata to disk.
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
	snap.UpdatedAt = s.now()
	copied := contract.RouteShapeSnapshot{
		Format:    contract.FormatRouteShapeSnapshot,
		Target:    target,
		UpdatedAt: snap.UpdatedAt,
		Routes:    make([]contract.RouteShapeEntry, len(snap.Routes)),
	}
	for i, r := range snap.Routes {
		r.QueryKeys = append([]string(nil), r.QueryKeys...)
		r.ContentTypes = append([]string(nil), r.ContentTypes...)
		r.FieldShapes = append([]contract.FieldShapeSummary(nil), r.FieldShapes...)
		copied.Routes[i] = r
	}
	s.shapesMu.Lock()
	if s.shapes == nil {
		s.shapes = make(map[string]contract.RouteShapeSnapshot)
	}
	s.shapes[target] = copied
	s.shapesMu.Unlock()
	return copied, nil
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
