package store

import (
	"context"
	"errors"
	"fmt"

	"github.com/drost-ai/sentry/internal/catalog"
)

// ErrNativeCollectionRetry is distinct from no-effect admission contention.
// A DB-only attempt may have committed; its resource remains fenced and fresh
// metadata must determine the next cleanup step. It never certifies completion.
var ErrNativeCollectionRetry = errors.New("native collection requires reconciliation")

type nativeCollectionInput struct {
	state   catalog.GroupState
	history string
}

func (s *Store) nativeCollectionInput(ctx context.Context, id string) (*nativeCollectionInput, error) {
	var input *nativeCollectionInput
	err := s.viewContext(ctx, func(tx *Tx) error {
		g, err := tx.nativeGroups()
		if err != nil {
			return err
		}
		state, found, err := g.GroupState(id)
		if err != nil {
			return err
		}
		if !found {
			return nil
		}
		if !state.Retired {
			return catalog.ErrGroupRetired
		}
		input = &nativeCollectionInput{state: state, history: tx.ArchivePlacementHistory()}
		return tx.err
	})
	return input, err
}

func checkNativeCollectionInput(tx *Tx, id string, input *nativeCollectionInput) error {
	g, err := tx.nativeGroups()
	if err != nil {
		return err
	}
	state, found, err := g.GroupState(id)
	if err != nil {
		return err
	}
	if input == nil {
		if found {
			return catalog.ErrGroupChanged
		}
		return nil
	}
	if !found || !state.Retired || state.ID != input.state.ID || state.Slot != input.state.Slot || state.Generation != input.state.Generation || tx.ArchivePlacementHistory() != input.history {
		return catalog.ErrGroupChanged
	}
	return tx.err
}

func nativeCollectionRetry(err error, attempted bool) error {
	if attempted {
		return fmt.Errorf("%w: %w", ErrNativeCollectionRetry, err)
	}
	return fmt.Errorf("%w: %w", ErrPayloadScopeBusy, err)
}
