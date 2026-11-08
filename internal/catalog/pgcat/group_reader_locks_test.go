package pgcat

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/drost-ai/sentry/internal/catalog"
)

// Scoped Store pins are insufficient if a query for one resource locks every
// physical partition. Check the actual backend's lock behavior independently.
func TestNativePhysicalDropDoesNotWaitForUnrelatedReader(t *testing.T) {
	for _, global := range []bool{false, true} {
		t.Run(fmt.Sprint("global=", global), func(t *testing.T) {
			_, db := setup(t)
			b := open(t, db)
			defer b.Close()
			if err := b.Update(ctx, func(raw catalog.Tx) error {
				g := raw.(catalog.GroupTx)
				if err := g.PrepareGroupSlots(8); err != nil {
					return err
				}
				for _, id := range []string{"reader", "collected"} {
					if err := g.CreateGroup(id); err != nil {
						return err
					}
					if err := g.PutGroup(id, "records", []byte(id), []byte("actual")); err != nil {
						return err
					}
				}
				return g.RetireGroup("collected")
			}); err != nil {
				t.Fatal(err)
			}
			entered, release := make(chan struct{}), make(chan struct{})
			done := make(chan error, 1)
			go func() {
				done <- b.View(ctx, func(raw catalog.Tx) error {
					var err error
					if global {
						_, err = raw.(catalog.GroupTx).GetGroupedMany("records", [][]byte{[]byte("reader")})
					} else {
						_, err = raw.(catalog.GroupBatchReader).GetGroupMany("reader", "records", [][]byte{[]byte("reader")})
					}
					if err != nil {
						close(entered)
						return err
					}
					close(entered)
					<-release
					value, err := raw.(catalog.GroupTx).GetGroup("reader", "records", []byte("reader"))
					if err == nil && string(value) != "actual" {
						return fmt.Errorf("unrelated collection changed snapshot bytes")
					}
					return err
				})
			}()
			<-entered
			bounded, cancel := context.WithTimeout(ctx, 2*time.Second)
			err := b.Update(bounded, func(raw catalog.Tx) error { return raw.(catalog.GroupTx).PhysicalDropGroup("collected") })
			cancel()
			close(release)
			readErr := <-done
			if err != nil {
				t.Fatal("unrelated reader delayed physical slot collection", err)
			}
			if readErr != nil {
				t.Fatal(readErr)
			}
		})
	}
}
