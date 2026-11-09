package q01bench

import (
	"context"
	"encoding/binary"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestDeliveryPauseIsPerProducerAndResumesWithoutAcknowledging(t *testing.T) {
	path := filepath.Join(t.TempDir(), "source0.pause")
	if err := os.WriteFile(path, []byte("qualification"), 0600); err != nil {
		t.Fatal(err)
	}
	_, sp, _ := durableSenderFixture(t)
	defer sp.Close()
	cursor := make([]byte, 8)
	binary.BigEndian.PutUint64(cursor, 3)
	if _, err := sp.Commit(nil, map[string][]byte{generatorCursor: cursor}); err != nil {
		t.Fatal(err)
	}
	g := &gen{cfg: genConfig{DeliveryPauseFiles: []string{path, ""}}}
	g.cfg.Target = "target"
	g.outboxes[0] = sp

	captured := make(chan struct{})
	done := make(chan error, 1)
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	go func() { done <- g.awaitDeliveryResume(ctx, 0, captured) }()
	for !g.deliveryPaused[0].Load() {
		select {
		case <-ctx.Done():
			t.Fatal("pause not observed")
		default:
			time.Sleep(time.Millisecond)
		}
	}
	if err := g.awaitDeliveryResume(ctx, 1, captured); err != nil {
		t.Fatal(err)
	}
	if g.terminal[0].Load() != 0 || g.settled[0].Load() != 0 || g.sent.Load() != 0 {
		t.Fatal("pause forged completion")
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if g.deliveryPaused[0].Load() {
		t.Fatal("pause flag stayed set")
	}
	if g.deliveryResumeThrough[0].Load() != 3 || g.deliveryResumedUnixNS[0].Load() == 0 {
		t.Fatal("actual durable resume boundary not published")
	}

}
func TestDeliveryPauseFailsClosedOnUnsafeGuardAndShutdown(t *testing.T) {
	dir := t.TempDir()
	g := &gen{cfg: genConfig{DeliveryPauseFiles: []string{dir, ""}}}
	if err := g.awaitDeliveryResume(context.Background(), 0, make(chan struct{})); err == nil {
		t.Fatal("directory guard admitted")
	}
	path := filepath.Join(dir, "pause")
	if err := os.WriteFile(path, []byte("q"), 0600); err != nil {
		t.Fatal(err)
	}
	g.cfg.DeliveryPauseFiles[0] = path
	closed := make(chan struct{})
	close(closed)
	if err := g.awaitDeliveryResume(context.Background(), 0, closed); err == nil {
		t.Fatal("shutdown discarded pending-pause state")
	}
}
