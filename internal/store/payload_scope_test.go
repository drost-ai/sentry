package store

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/drost-ai/sentry/internal/catalog"
)

func awaitPayloadExclusive(t *testing.T, p *payloadScope) {
	t.Helper()
	deadline := time.NewTimer(2 * time.Second)
	defer deadline.Stop()
	tick := time.NewTicker(time.Millisecond)
	defer tick.Stop()
	for {
		p.mu.Lock()
		yes := p.exclusive
		p.mu.Unlock()
		if yes {
			return
		}
		select {
		case <-deadline.C:
			t.Fatal("collector never closed transaction admission")
		case <-tick.C:
		}
	}
}
func closeOnce(ch chan struct{}) func() {
	var once sync.Once
	return func() { once.Do(func() { close(ch) }) }
}

func TestPayloadCollectionDrainsSnapshotsBeforeFilesystemWork(t *testing.T) {
	e := newEnv(t)
	s := e.open(t, nil)
	viewEntered, viewRelease := make(chan struct{}), make(chan struct{})
	endView := closeOnce(viewRelease)
	t.Cleanup(endView)
	var originalActive atomic.Bool
	var excludeNew atomic.Bool
	viewDone := make(chan error, 1)
	go func() {
		viewDone <- s.View(func(*Tx) error {
			originalActive.Store(true)
			close(viewEntered)
			<-viewRelease
			originalActive.Store(false)
			return nil
		})
	}()
	<-viewEntered
	fsEntered, fsRelease := make(chan struct{}), make(chan struct{})
	endFS := closeOnce(fsRelease)
	t.Cleanup(endFS)
	gcDone := make(chan error, 1)
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	go func() {
		gcDone <- s.withPayloadCollection(ctx, func() error {
			if originalActive.Load() {
				return errors.New("filesystem work crossed active snapshot")
			}
			close(fsEntered)
			<-fsRelease
			return nil
		})
	}()
	awaitPayloadExclusive(t, &s.payloads)
	excludeNew.Store(true)
	select {
	case <-fsEntered:
		t.Fatal("collector crossed an earlier catalog snapshot")
	default:
	}
	// A collector waiting for snapshots must not hold the database writer.
	rawDone := make(chan error, 1)
	rawEntered := make(chan struct{})
	go func() {
		rawDone <- s.db.Update(context.Background(), func(catalog.Tx) error { close(rawEntered); return nil })
	}()
	select {
	case <-rawEntered:
	case <-time.After(time.Second):
		t.Fatal("collector waited while owning the database writer")
	}
	nextEntered := make(chan struct{})
	nextDone := make(chan error, 1)
	go func() {
		nextDone <- s.View(func(*Tx) error {
			if excludeNew.Load() {
				return errors.New("snapshot passed queued or active collection")
			}
			close(nextEntered)
			return nil
		})
	}()
	select {
	case <-nextEntered:
		t.Fatal("new catalog snapshot passed pending collection")
	default:
	}
	endView()
	if err := <-viewDone; err != nil {
		t.Fatal(err)
	}
	// bbolt may wait for the old reader while growing its mmap at commit;
	// entry to the write callback, not commit completion, tests the gate.
	if err := <-rawDone; err != nil {
		t.Fatal(err)
	}
	select {
	case <-fsEntered:
	case <-time.After(time.Second):
		t.Fatal("drained collector did not enter filesystem work")
	}
	select {
	case <-nextEntered:
		t.Fatal("snapshot entered during filesystem collection")
	default:
	}
	excludeNew.Store(false)
	endFS()
	if err := <-gcDone; err != nil {
		t.Fatal(err)
	}
	if err := <-nextDone; err != nil {
		t.Fatal(err)
	}
}

func TestBackupSnapshotPostponesCollectionWithoutBlockingNewReads(t *testing.T) {
	e := newEnv(t)
	s := e.open(t, nil)
	entered, release := make(chan struct{}), make(chan struct{})
	end := closeOnce(release)
	t.Cleanup(end)
	done := make(chan error, 1)
	go func() {
		done <- s.Snapshot(context.Background(), func(*Tx, catalog.Tx, []string) error { close(entered); <-release; return nil })
	}()
	<-entered
	called := false
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	err := s.withPayloadCollection(ctx, func() error { called = true; return nil })
	if !errors.Is(err, errPayloadScopeBusy) || called {
		t.Fatal("collection did not defer to backup", err, called)
	}
	another := make(chan error, 1)
	go func() { another <- s.View(func(*Tx) error { return nil }) }()
	select {
	case err := <-another:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(time.Second):
		t.Fatal("backup postponed collection blocked a new snapshot")
	}
	end()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if err := s.withPayloadCollection(context.Background(), func() error { return nil }); err != nil {
		t.Fatal(err)
	}
}

func TestPayloadCollectionCancellationReopensAdmission(t *testing.T) {
	var p payloadScope
	leave, err := p.shared(context.Background(), false)
	if err != nil {
		t.Fatal(err)
	}
	defer leave()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() {
		release, err := p.collect(ctx)
		if release != nil {
			release()
		}
		done <- err
	}()
	awaitPayloadExclusive(t, &p)
	cancel()
	if err := <-done; !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	// Original snapshot is still active; cancellation must release only the
	// collector's exclusion and allow a second reader to enter.
	release, err := p.shared(context.Background(), false)
	if err != nil {
		t.Fatal(err)
	}
	release()
}

func TestPayloadGateReleasesBeforeCommitCallbacks(t *testing.T) {
	e := newEnv(t)
	s := e.open(t, nil)
	callbackEntered, callbackRelease := make(chan struct{}), make(chan struct{})
	endCallback := closeOnce(callbackRelease)
	t.Cleanup(endCallback)
	updated := make(chan error, 1)
	callbackResult := make(chan error, 1)
	go func() {
		updated <- s.Update(func(tx *Tx) error {
			tx.OnCommit(func() {
				close(callbackEntered)
				<-callbackRelease
				callbackResult <- s.View(func(*Tx) error { return nil })
			})
			return tx.PutRaw("test", "callback", []byte("value"))
		})
	}()
	<-callbackEntered
	fsEntered, fsRelease := make(chan struct{}), make(chan struct{})
	endFS := closeOnce(fsRelease)
	t.Cleanup(endFS)
	gcDone := make(chan error, 1)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	go func() {
		gcDone <- s.withPayloadCollection(ctx, func() error { close(fsEntered); <-fsRelease; return nil })
	}()
	select {
	case <-fsEntered:
	case <-time.After(time.Second):
		endCallback()
		t.Fatal("payload gate remained held during commit callback")
	}
	endFS()
	if err := <-gcDone; err != nil {
		t.Fatal(err)
	}
	endCallback()
	if err := <-callbackResult; err != nil {
		t.Fatal(err)
	}
	if err := <-updated; err != nil {
		t.Fatal(err)
	}
}
