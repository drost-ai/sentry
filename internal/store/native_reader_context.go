package store

import (
	"context"

	"github.com/drost-ai/sentry/internal/catalog"
)

// Installed once on the owned backend before Store initialization. The backend
// calls it before every View/Update snapshot, including Store's internal raw
// paths. Release runs after commit/rollback and before Store commit callbacks.
func (s *Store) nativeReadContext(ctx context.Context) (context.Context, func(), error) {
	ticket, err := s.nativeReaders.begin()
	if err != nil {
		return nil, nil, err
	}
	parent := ctx
	ctx = catalog.WithGroupReadGuard(ctx, func(state catalog.GroupState) error {
		if err := catalog.CheckGroupRead(parent, state); err != nil {
			return err
		}
		return ticket.pin(nativeResource{state.ID, state.Slot, state.Generation})
	})
	return ctx, ticket.release, nil
}
