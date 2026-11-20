package sizing

import (
	"context"
	"errors"
	"path/filepath"
	"testing"
	"time"

	"go.etcd.io/bbolt"
)

func TestSizingReportLockAllowsCollectorAndCancelsBlockedRead(t *testing.T) {
	path := filepath.Join(t.TempDir(), storeName)
	writer, err := bbolt.Open(path, 0600, nil)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancelled := make(chan error, 1)
	go func() {
		reader, err := openSizingDB(ctx, path, true)
		if reader != nil {
			reader.Close()
		}
		cancelled <- err
	}()
	select {
	case err := <-cancelled:
		t.Fatalf("read returned before the live collector released the lock: %v", err)
	case <-time.After(80 * time.Millisecond):
	}
	cancel()
	select {
	case err := <-cancelled:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("exclusive collector lock hid cancellation: %v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("reader did not cancel within the lock budget")
	}

	released := make(chan error, 1)
	read := make(chan error, 1)
	go func() {
		time.Sleep(200 * time.Millisecond)
		released <- writer.Close()
	}()
	go func() {
		reader, err := openSizingDB(t.Context(), path, true)
		if reader != nil {
			err = errors.Join(err, reader.Close())
		}
		read <- err
	}()
	if err := <-released; err != nil {
		t.Fatal(err)
	}
	if err := <-read; err != nil {
		t.Fatalf("reader did not run after the collector released the writer lock: %v", err)
	}
}
