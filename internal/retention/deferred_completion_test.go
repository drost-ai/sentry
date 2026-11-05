package retention_test

import (
	"errors"
	"testing"
	"time"

	"github.com/drost-ai/sentry/internal/retention"
	"github.com/drost-ai/sentry/internal/store"
)

// Completion must remove old wait markers in the same transaction, before a
// later queue revisit or metadata reclamation has to rediscover the outcome.
func TestCompletedExpiryRemovesDeferredMarkersAtomically(t *testing.T) {
	for _, cohort := range []bool{false, true} {
		t.Run(map[bool]string{false: "individual", true: "cohort"}[cohort], func(t *testing.T) {
			e := newEnv(t)
			if cohort {
				retention.EnableLifecycleCohortsForTest(e.ret)
			}
			id := e.commitInline("/deferred-completion", []byte("full bytes"))
			e.archiveAll()
			e.apply(e.spec(time.Hour, time.Hour))
			e.advance(2 * time.Hour)
			if err := e.st.Update(func(tx *store.Tx) error {
				for _, phase := range []string{retention.KindRaw, retention.KindDerived} {
					if err := tx.PutRaw("retention_deferred", e.binding.Target+"\x00"+phase+"\x00"+id, []byte("raw_pending")); err != nil {
						return err
					}
				}
				return nil
			}); err != nil {
				t.Fatal(err)
			}
			checked := false
			var boundaryErr error
			e.ret.Faults = &retention.Faults{BeforeDispatch: func() error {
				if checked {
					return nil
				}
				boundaryErr = e.st.View(func(tx *store.Tx) error {
					rec, err := tx.MetadataRecord(id)
					if err != nil {
						return err
					}
					if rec.DerivedExpiredAt == nil {
						return errors.New("fixture did not finish both phases")
					}
					checked = true
					for _, phase := range []string{retention.KindRaw, retention.KindDerived} {
						if tx.GetRaw("retention_deferred", e.binding.Target+"\x00"+phase+"\x00"+id) != nil {
							return errors.New("completed record retained a deferred marker")
						}
					}
					return nil
				})
				return boundaryErr
			}}
			e.run()
			if boundaryErr != nil {
				t.Fatal(boundaryErr)
			}
			if !checked {
				t.Fatal("completion boundary was not observed")
			}
		})
	}
}
