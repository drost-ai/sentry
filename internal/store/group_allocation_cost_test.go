package store

import (
	"context"
	"fmt"
	"testing"

	"github.com/drost-ai/sentry/internal/catalog"
)

type registryForbiddenBackend struct{ catalog.Backend }
type registryForbiddenTx struct {
	catalog.Tx
	catalog.GroupTx
}

func (b registryForbiddenBackend) Update(ctx context.Context, fn func(catalog.Tx) error) error {
	return b.Backend.Update(ctx, func(tx catalog.Tx) error {
		return fn(registryForbiddenTx{Tx: tx, GroupTx: tx.(catalog.GroupTx)})
	})
}
func (registryForbiddenTx) Groups(bool) ([]catalog.GroupState, error) {
	return nil, fmt.Errorf("admission loaded the entire native registry")
}

func TestFreeCapacityDoesNotLoadLiveRegistryAndRespectsSavepoint(t *testing.T) {
	for _, count := range []int{8, 128} {
		t.Run(fmt.Sprint(count), func(t *testing.T) {
			e := newEnv(t)
			s := e.open(t, nil)
			defer s.Close()
			cfg := testGroupRetention()
			cfg.Slots = 256
			if err := s.ConfigureEvidenceGroups(cfg); err != nil {
				t.Fatal(err)
			}
			if err := s.Update(func(tx *Tx) error {
				for i := range count {
					id := fmt.Sprintf("occupied_%04d", i)
					if err := tx.CreateCatalogGroup(id); err != nil {
						return err
					}
					restore, err := tx.RouteGroup(id, "sensor_index")
					if err != nil {
						return err
					}
					err = tx.PutRaw("sensor_index", id, []byte("occupied"))
					restore()
					if err != nil {
						return err
					}
				}
				return nil
			}); err != nil {
				t.Fatal(err)
			}
			original := s.db
			s.db = registryForbiddenBackend{original}
			defer func() { s.db = original }()
			if err := s.Update(func(tx *Tx) error {
				got, err := tx.freeGroupSlots()
				if err != nil || got != cfg.Slots-count {
					return fmt.Errorf("initial free%d: %w", got, err)
				}
				sp := tx.Savepoint()
				if err := tx.CreateCatalogGroup("jg_pending"); err != nil {
					return err
				}
				if err := tx.Put("journal_groups", "jg_pending", JournalGroup{ID: "jg_pending"}); err != nil {
					return err
				}
				got, err = tx.freeGroupSlots()
				if err != nil || got != cfg.Slots-count-1 {
					return fmt.Errorf("pending free%d: %w", got, err)
				}
				tx.RollbackTo(sp)
				got, err = tx.freeGroupSlots()
				if err != nil || got != cfg.Slots-count {
					return fmt.Errorf("rolled-back free%d: %w", got, err)
				}
				return nil
			}); err != nil {
				t.Fatal(err)
			}
		})
	}
}
