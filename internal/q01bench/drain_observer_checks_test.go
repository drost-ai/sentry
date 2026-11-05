package q01bench

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestObserverProgressesBeforeProducerShutdownCompletes(t *testing.T) {
	release := make(chan struct{})
	var once sync.Once
	defer once.Do(func() { close(release) })
	var observed atomic.Int32
	done := make(chan error, 1)
	go func() {
		a, b := stopWithObservation(func() error { <-release; return nil }, func() error {
			if observed.Add(1) == 3 {
				once.Do(func() { close(release) })
			}
			return nil
		}, time.Millisecond)
		done <- errors.Join(a, b)
	}()
	select {
	case err := <-done:
		if err != nil || observed.Load() < 3 {
			t.Fatalf("observer did not run during shutdown: %d %v", observed.Load(), err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("observer stopped while producer was shutting down")
	}
}

func TestObserverFailureStillJoinsProducerAndKeepsBothErrors(t *testing.T) {
	release := make(chan struct{})
	var once sync.Once
	defer once.Do(func() { close(release) })
	observed := make(chan struct{})
	done := make(chan [2]error, 1)
	readErr := errors.New("read failed")
	stopErr := errors.New("stop failed")
	go func() {
		a, b := stopWithObservation(func() error { <-release; return stopErr }, func() error { close(observed); return readErr }, time.Millisecond)
		done <- [2]error{a, b}
	}()
	<-observed
	select {
	case <-done:
		t.Fatal("returned before producer shutdown joined")
	default:
	}
	once.Do(func() { close(release) })
	select {
	case got := <-done:
		if !errors.Is(got[0], stopErr) || !errors.Is(got[1], readErr) {
			t.Fatalf("errors lost: %v", got)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("shutdown did not join")
	}
}

func TestDrainObservesLateEventsAndRefusesReadFailure(t *testing.T) {
	at := time.Date(2026, 11, 5, 0, 0, 0, 0, time.UTC)
	start := at
	var head uint64
	var seen []uint64
	err := drainWithClock(start.Add(time.Second), 10*time.Millisecond, time.Millisecond, func() error { seen = append(seen, head); return nil }, func() uint64 { return head }, func() time.Time { return at }, func(d time.Duration) {
		at = at.Add(d)
		if at.Sub(start) >= 2*time.Millisecond {
			head = 1
		}
	})
	if err != nil || len(seen) < 3 || seen[0] != 0 || seen[len(seen)-1] != 1 {
		t.Fatalf("late event not observed during drain: %v %v", seen, err)
	}
	failure := errors.New("journal disappeared")
	if err := observeDrain(time.Now().Add(time.Second), time.Second, time.Millisecond, func() error { return failure }, func() uint64 { return 0 }); !errors.Is(err, failure) {
		t.Fatalf("read failure ignored: %v", err)
	}
}

func TestDrainBoundaryDoesNotHideEarlierReadFailures(t *testing.T) {
	past, future := time.Now().Add(-time.Second), time.Now().Add(time.Hour)
	if !drainBoundaryReached(context.DeadlineExceeded, past, true) {
		t.Fatal("declared boundary not recognized")
	}
	for _, c := range []struct {
		err     error
		at      time.Time
		limited bool
	}{{context.DeadlineExceeded, future, true}, {context.DeadlineExceeded, past, false}, {errors.New("read failed"), past, true}} {
		if drainBoundaryReached(c.err, c.at, c.limited) {
			t.Fatal("unexpected read failure hidden as normal drain end")
		}
	}
}
