package platform

import (
	"context"
	"errors"
	"path/filepath"
	"testing"
	"time"

	"github.com/drost-ai/sentry/internal/catalog"
	"github.com/drost-ai/sentry/internal/seal"
	"github.com/drost-ai/sentry/internal/store"
)

func TestBackgroundWorkerPinsDirectoryUntilItExits(t *testing.T) {
	dir := t.TempDir()
	key := filepath.Join(dir, "key.json")
	if _, err := seal.GenerateKeyFile(key, "platform"); err != nil {
		t.Fatal(err)
	}
	st, err := store.Open(store.Options{Dir: filepath.Join(dir, "state"), KeyFile: key, Installation: "lifetime-test"})
	if err != nil {
		t.Fatal(err)
	}
	p := &Platform{Store: st}
	entered, release, exited := make(chan struct{}), make(chan struct{}), make(chan struct{})
	p.AddBackground(func(context.Context) { close(entered); <-release })
	go func() { p.background[0](context.Background()); close(exited) }()
	<-entered
	closing := make(chan error, 1)
	go func() { closing <- p.Close() }()
	deadline := time.Now().Add(5 * time.Second)
	for {
		err := st.View(func(*store.Tx) error { return nil })
		if errors.Is(err, store.ErrStoreClosed) {
			break
		}
		if time.Now().After(deadline) {
			close(release)
			t.Fatal("Close did not begin")
		}
		time.Sleep(time.Millisecond)
	}
	other, err := store.ReserveStateDirectory(st.Dir())
	if !errors.Is(err, catalog.ErrLocked) {
		if other != nil {
			other.Close()
		}
		close(release)
		t.Fatalf("background worker lost directory ownership: %v", err)
	}
	close(release)
	<-exited
	if err := <-closing; err != nil {
		t.Fatal(err)
	}
	other, err = store.ReserveStateDirectory(st.Dir())
	if err != nil {
		t.Fatal(err)
	}
	other.Close()
	// A registration invoked after Close must not execute its body.
	p.AddBackground(func(context.Context) { t.Error("started after Close") })
	p.background[1](context.Background())
}
