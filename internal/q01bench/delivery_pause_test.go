package q01bench

import (
	"context"
	"fmt"
	"os"
	"time"
)

// This test-only control pauses delivery between complete attempts, leaving
// capture, stable identities and durable outbox accounting untouched. It never
// declares loss, acknowledges pending records or pauses the other producer.
func (g *gen) awaitDeliveryResume(ctx context.Context, p int, captured <-chan struct{}) error {
	if len(g.cfg.DeliveryPauseFiles) == 0 {
		return nil
	}
	if len(g.cfg.DeliveryPauseFiles) != producers || p < 0 || p >= producers {
		return fmt.Errorf("invalid delivery pause configuration")
	}
	path := g.cfg.DeliveryPauseFiles[p]
	if path == "" {
		return nil
	}
	defer g.deliveryPaused[p].Store(false)
	waited := false
	for {
		info, err := os.Lstat(path)
		if os.IsNotExist(err) {
			if waited {
				if g.outboxes[p] == nil {
					return fmt.Errorf("resume lacks durable producer outbox")
				}
				g.captureMu[p].Lock()
				through, err := generatorThrough(g.outboxes[p])
				if err == nil {
					g.deliveryResumeThrough[p].Store(through)
					g.deliveryResumedUnixNS[p].Store(time.Now().UTC().UnixNano())
				}
				g.captureMu[p].Unlock()
				return err
			}
			return nil
		}
		if err != nil {
			return fmt.Errorf("delivery pause guard unreadable: %w", err)
		}
		if !info.Mode().IsRegular() {
			return fmt.Errorf("delivery pause guard is not a regular file")
		}
		waited = true
		g.deliveryPaused[p].Store(true)
		timer := time.NewTimer(20 * time.Millisecond)
		select {
		case <-ctx.Done():
			timer.Stop()
			return ctx.Err()
		case <-captured:
			timer.Stop()
			return fmt.Errorf("capture ended while delivery pause remains; pending outbox was retained")
		case <-timer.C:
		}
	}
}
