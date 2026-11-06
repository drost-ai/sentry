package store

import (
	"context"
	"errors"
	"github.com/drost-ai/sentry/internal/catalog"
	"sync"
	"testing"
	"time"
)

func TestArchiveEffectPinsReadersAndNeverRunsInsideGuardTransaction(t *testing.T) {
	e := newEnv(t)
	s := e.open(t, nil)
	defer s.Close()
	entered, release := make(chan struct{}), make(chan struct{})
	var releaseOnce sync.Once
	endRead := func() { releaseOnce.Do(func() { close(release) }) }
	defer endRead()
	readDone := make(chan error, 1)
	go func() { readDone <- s.View(func(*Tx) error { close(entered); <-release; return nil }) }()
	<-entered
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	effects := 0
	guard := func(tx *Tx) error {
		var version int
		found, err := tx.GetForShare("meta", "schema_version", &version)
		if err != nil {
			return err
		}
		if !found || version != SchemaVersion {
			return ErrIntegrity
		}
		return nil
	}
	err := s.CollectArchiveEffect(ctx, guard, func() error { effects++; return nil })
	if !errors.Is(err, context.DeadlineExceeded) || effects != 0 {
		t.Fatal("collection crossed an earlier reader", err, effects)
	}
	endRead()
	if err := <-readDone; err != nil {
		t.Fatal(err)
	}
	if err := s.CollectArchiveEffect(context.Background(), guard, func() error {
		// Direct backend entry avoids Store's payload gate and proves only
		// that the database writer has been released before external I/O.
		rawCtx, stop := context.WithTimeout(context.Background(), time.Second)
		defer stop()
		if err := s.db.Update(rawCtx, func(_ catalog.Tx) error { return nil }); err != nil {
			return err
		}
		effects++
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if effects != 1 {
		t.Fatal("effect repeated", effects)
	}
	if err := s.CollectArchiveEffect(context.Background(), func(tx *Tx) error { return tx.PutRaw("meta", "forbidden_guard_write", []byte("no")) }, func() error { effects++; return nil }); err == nil || effects != 1 {
		t.Fatal("guard writes published or effect ran", err, effects)
	}
	if err := s.View(func(tx *Tx) error {
		if tx.GetRaw("meta", "forbidden_guard_write") != nil {
			t.Fatal("guard mutation committed")
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}
