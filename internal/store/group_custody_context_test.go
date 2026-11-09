package store

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/drost-ai/sentry/internal/catalog"
	"github.com/drost-ai/sentry/internal/contract"
)

func TestCustodyPreparationContextReachesNativeReaders(t *testing.T) {
	s, id, _ := sealedMembershipFixture(t, 3)
	if err := s.SealGroupCustody(context.Background(), id); err != nil {
		t.Fatal(err)
	}
	for _, operation := range []string{"seal", "claim"} {
		t.Run(operation, func(t *testing.T) {
			base, cancel := context.WithCancel(context.Background())
			defer cancel()
			entered := make(chan struct{})
			var once sync.Once
			ctx := catalog.WithGroupReadGuard(base, func(state catalog.GroupState) error {
				if state.ID == id+"_d" {
					once.Do(func() { close(entered) })
					<-base.Done()
					return base.Err()
				}
				return nil
			})
			result := make(chan error, 1)
			go func() {
				if operation == "seal" {
					result <- s.SealGroupCustody(ctx, id)
				} else {
					_, err := s.PrepareCustodyClaim(ctx, id, contract.NewID("sg"), 3)
					result <- err
				}
			}()
			select {
			case <-entered:
			case <-time.After(3 * time.Second):
				cancel()
				<-result
				t.Fatal("caller context never reached the native read guard")
			}
			cancel()
			select {
			case err := <-result:
				if !errors.Is(err, context.Canceled) {
					t.Fatal("cancellation lost", err)
				}
			case <-time.After(3 * time.Second):
				t.Fatal("cancelled preparation retained a reader")
			}
			if err := s.View(func(tx *Tx) error { _, err := tx.GroupCustodyMembers(id, 1, 3); return err }); err != nil {
				t.Fatal("cancelled read poisoned next snapshot", err)
			}
		})
	}
}
