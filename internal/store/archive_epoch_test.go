package store

import (
	"context"
	"errors"
	"testing"
	"time"
)

func awaitArchiveCollection(t *testing.T, p *payloadScope) {
	t.Helper()
	deadline := time.After(time.Second)
	for {
		p.mu.Lock()
		active := p.archiveCollect
		p.mu.Unlock()
		if active {
			return
		}
		select {
		case <-deadline:
			t.Fatal("archive collector never started")
		case <-time.After(time.Millisecond):
		}
	}
}

func TestArchiveEpochDrainsEarlierReadersAndAdmitsLaterTraffic(t *testing.T) {
	var p payloadScope
	old, err := p.shared(context.Background(), false)
	if err != nil {
		t.Fatal(err)
	}
	defer old()
	entered, done := make(chan func(), 1), make(chan error, 1)
	go func() {
		release, err := p.collectArchive(context.Background())
		if err == nil {
			entered <- release
		}
		done <- err
	}()
	awaitArchiveCollection(t, &p)
	// A later ordinary reader can stay open without prolonging this epoch.
	later, err := p.shared(context.Background(), false)
	if err != nil {
		t.Fatal(err)
	}
	defer later()
	select {
	case release := <-entered:
		release()
		t.Fatal("crossed earlier reader")
	default:
	}
	old()
	var finish func()
	select {
	case finish = <-entered:
	case <-time.After(time.Second):
		t.Fatal("later reader blocked collection")
	}
	defer finish()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if release, err := p.collect(context.Background()); !errors.Is(err, errPayloadScopeBusy) {
		if release != nil {
			release()
		}
		t.Fatal("native collection crossed archive effect", err)
	}
	backup := make(chan func(), 1)
	go func() {
		release, err := p.shared(context.Background(), true)
		if err == nil {
			backup <- release
		}
	}()
	select {
	case release := <-backup:
		release()
		t.Fatal("backup crossed active effect")
	case <-time.After(20 * time.Millisecond):
	}
	finish()
	select {
	case release := <-backup:
		release()
	case <-time.After(time.Second):
		t.Fatal("backup not reopened")
	}
}

func TestArchiveEpochCancellationKeepsAllOlderReaderGenerations(t *testing.T) {
	var p payloadScope
	old, err := p.shared(context.Background(), false)
	if err != nil {
		t.Fatal(err)
	}
	defer old()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		release, err := p.collectArchive(ctx)
		if release != nil {
			release()
		}
		done <- err
	}()
	awaitArchiveCollection(t, &p)
	cancel()
	if err := <-done; !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	newer, err := p.shared(context.Background(), false)
	if err != nil {
		t.Fatal(err)
	}
	defer newer()
	entered := make(chan func(), 1)
	go func() {
		release, err := p.collectArchive(context.Background())
		if err != nil {
			done <- err
			return
		}
		entered <- release
	}()
	awaitArchiveCollection(t, &p)
	newer()
	select {
	case release := <-entered:
		release()
		t.Fatal("forgot reader from cancelled collector's epoch")
	case err := <-done:
		t.Fatal(err)
	case <-time.After(20 * time.Millisecond):
	}
	old()
	select {
	case release := <-entered:
		release()
	case <-time.After(time.Second):
		t.Fatal("old epoch did not drain")
	}
}

func TestArchiveEffectAllowsStoreTrafficDuringExternalIO(t *testing.T) {
	e := newEnv(t)
	s := e.open(t, nil)
	if err := s.CollectArchiveEffect(context.Background(), func(*Tx) error { return nil }, func() error {
		// The effect itself still performs no Store work. Concurrent application
		// traffic must finish while external I/O is in progress.
		done := make(chan error, 1)
		go func() {
			if err := s.View(func(*Tx) error { return nil }); err != nil {
				done <- err
				return
			}
			done <- s.Update(func(tx *Tx) error { return tx.PutRaw("test", "during-archive", []byte("ok")) })
		}()
		select {
		case err := <-done:
			return err
		case <-time.After(time.Second):
			return errors.New("external archive I/O blocked ordinary traffic")
		}
	}); err != nil {
		t.Fatal(err)
	}
}
