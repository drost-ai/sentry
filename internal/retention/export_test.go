package retention

import (
	"github.com/drost-ai/sentry/internal/contract"
	"github.com/drost-ai/sentry/internal/store"
)

// EnableCatalogPairsForTest selects the experimental representation in an
// isolated fixture before any worker starts. It is absent from shipped code.
func EnableCatalogPairsForTest(s *Service) { s.catalogPairs = true }

// SetMetadataBatchForTest selects a supported adaptive batch before a pass.
func SetMetadataBatchForTest(m *Metadata, n int) {
	if n < 8 || n > 256 {
		panic("test metadata batch outside supported range")
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.batch = n
}

// CheckReceiptRangesForTest exercises the production batch/fallback boundary.
func CheckReceiptRangesForTest(tx *store.Tx, r contract.DeletionReceipt, budget int) (bool, int, error) {
	handled, err := checkRangeBatch(tx, r, &budget)
	if err == nil && !handled {
		for _, run := range r.Runs {
			if err = checkRangeInsert(tx, r, run); err != nil {
				break
			}
		}
	}
	return handled, budget, err
}

func EnableLifecycleCohortsForTest(s *Service) { s.catalogCohorts = true; s.catalogPairs = false }

// UpdateForExpiryObserverTest exercises known commit/rollback observation paths.
func UpdateForExpiryObserverTest(s *Service, fn func(*store.Tx) error) error { return s.update(fn) }
