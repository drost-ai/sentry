package pgcat

import (
	"context"
	"errors"
	"reflect"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/drost-ai/sentry/internal/catalog"
)

func awaitAdmissionQueue(t *testing.T, q *singleAdmission, high, ordinary int) {
	t.Helper()
	end := time.Now().Add(3 * time.Second)
	for time.Now().Before(end) {
		q.mu.Lock()
		ready := len(q.high) == high && len(q.ordinary) == ordinary
		q.mu.Unlock()
		if ready {
			return
		}
		time.Sleep(time.Millisecond)
	}
	t.Fatal("admission requests did not queue")
}

func TestSingleAdmissionPreservesFIFOAndBoundsPreference(t *testing.T) {
	var q singleAdmission
	first, err := q.acquire(context.Background(), false)
	if err != nil {
		t.Fatal(err)
	}
	var sequence []string
	var mu sync.Mutex
	var wg sync.WaitGroup
	defer func() { first(); wg.Wait() }()
	start := func(label string, high bool) {
		wg.Add(1)
		go func() {
			defer wg.Done()
			release, err := q.acquire(context.Background(), high)
			if err != nil {
				t.Error(err)
				return
			}
			mu.Lock()
			sequence = append(sequence, label)
			mu.Unlock()
			release()
		}()
	}
	for i, label := range []string{"n1", "n2", "n3"} {
		start(label, false)
		awaitAdmissionQueue(t, &q, 0, i+1)
	}
	for i, label := range []string{"h1", "h2", "h3", "h4", "h5", "h6", "h7"} {
		start(label, true)
		awaitAdmissionQueue(t, &q, i+1, 3)
	}
	first()
	wg.Wait()
	want := []string{"h1", "h2", "n1", "h3", "h4", "n2", "h5", "h6", "n3", "h7"}
	if !reflect.DeepEqual(sequence, want) {
		t.Fatal(sequence, want)
	}
}

func TestSingleAdmissionCancellationCannotLeakOrOverlapGrant(t *testing.T) {
	var q singleAdmission
	var active, peak atomic.Int32
	var wg sync.WaitGroup
	for i := 0; i < 200; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			if i%3 == 0 {
				go cancel()
			}
			release, err := q.acquire(ctx, i%2 == 0)
			if err != nil {
				if !errors.Is(err, context.Canceled) {
					t.Error(err)
				}
				return
			}
			n := active.Add(1)
			for old := peak.Load(); n > old; old = peak.Load() {
				if peak.CompareAndSwap(old, n) {
					break
				}
			}
			if n != 1 {
				t.Error("writers overlapped", n)
			}
			active.Add(-1)
			release()
			release()
		}(i)
	}
	wg.Wait()
	q.mu.Lock()
	defer q.mu.Unlock()
	if q.busy || len(q.high) != 0 || len(q.ordinary) != 0 || active.Load() != 0 || peak.Load() != 1 {
		t.Fatal("admission leaked", q.busy, len(q.high), len(q.ordinary), active.Load(), peak.Load())
	}
}

func TestPriorityBackendKeepsOneRealWriterAndCurrentOrdering(t *testing.T) {
	_, db := setup(t)
	b, err := Open(ctx, Options{DSN: db.RuntimeDSN, Schema: "sentry_cat", AllowInsecureLocal: true, ExperimentalIngestPriority: true})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { b.Close() })
	entered, release := make(chan struct{}), make(chan struct{})
	releaseFirst := sync.OnceFunc(func() { close(release) })
	defer releaseFirst()
	first := make(chan error, 1)
	go func() { first <- b.Update(ctx, func(catalog.Tx) error { close(entered); <-release; return nil }) }()
	<-entered
	var mu sync.Mutex
	var order []string
	results := make(chan error, 3)
	for i, spec := range []struct {
		label string
		lane  catalog.WriteLane
	}{{"ordinary", catalog.LaneRetention}, {"ingest1", catalog.LaneIngest}, {"ingest2", catalog.LaneIngest}} {
		go func(label string, lane catalog.WriteLane) {
			results <- b.Update(catalog.WithWriteLane(ctx, lane), func(tx catalog.Tx) error {
				mu.Lock()
				order = append(order, label)
				mu.Unlock()
				return tx.Put("admission", []byte(label), []byte("committed"))
			})
		}(spec.label, spec.lane)
		if i == 0 {
			awaitAdmissionQueue(t, &b.admission, 0, 1)
		} else {
			awaitAdmissionQueue(t, &b.admission, i, 1)
		}
	}
	releaseFirst()
	if err := <-first; err != nil {
		t.Fatal(err)
	}
	for range 3 {
		if err := <-results; err != nil {
			t.Fatal(err)
		}
	}
	if !reflect.DeepEqual(order, []string{"ingest1", "ingest2", "ordinary"}) {
		t.Fatal(order)
	}
	stats := b.WriterStats()
	if stats.Mode != 1 || stats.Peak != 1 || stats.Active != 0 {
		t.Fatal("priority created overlapping database writers", stats)
	}
	if _, err := Open(ctx, Options{ExperimentalWriterLanes: 3, ExperimentalIngestPriority: true}); err == nil {
		t.Fatal("priority combined with concurrent writers")
	}
}

func awaitClassQueue(t *testing.T, q *singleAdmission, interactive, high, ordinary int) {
	t.Helper()
	end := time.Now().Add(3 * time.Second)
	for time.Now().Before(end) {
		q.mu.Lock()
		ready := len(q.interactive) == interactive && len(q.high) == high && len(q.ordinary) == ordinary
		q.mu.Unlock()
		if ready {
			return
		}
		time.Sleep(time.Millisecond)
	}
	t.Fatal("admission requests did not queue")
}

// A write a principal's request is waiting on (the audit of a raw read)
// goes ahead of queued ingest and maintenance work, at most four in a row
// while they wait; the 2:1 ingest preference among the rest is unchanged.
func TestSingleAdmissionServesInteractiveWorkFirstBoundedly(t *testing.T) {
	var q singleAdmission
	first, err := q.acquire(context.Background(), false)
	if err != nil {
		t.Fatal(err)
	}
	var sequence []string
	var mu sync.Mutex
	var wg sync.WaitGroup
	start := func(label string, class admissionClass) {
		wg.Add(1)
		go func() {
			defer wg.Done()
			release, err := q.acquireClass(context.Background(), class)
			if err != nil {
				t.Error(err)
				return
			}
			mu.Lock()
			sequence = append(sequence, label)
			mu.Unlock()
			release()
		}()
	}
	start("n1", admitOrdinary)
	awaitClassQueue(t, &q, 0, 0, 1)
	start("h1", admitIngest)
	awaitClassQueue(t, &q, 0, 1, 1)
	start("h2", admitIngest)
	awaitClassQueue(t, &q, 0, 2, 1)
	for i, label := range []string{"i1", "i2", "i3", "i4", "i5", "i6"} {
		start(label, admitInteractive)
		awaitClassQueue(t, &q, i+1, 2, 1)
	}
	first()
	wg.Wait()
	want := []string{"i1", "i2", "i3", "i4", "h1", "i5", "i6", "h2", "n1"}
	if !reflect.DeepEqual(sequence, want) {
		t.Fatal(sequence, want)
	}
}

// With nothing else waiting, interactive work is never held back, and a
// cancelled interactive waiter leaves its queue.
func TestSingleAdmissionInteractiveAloneAndCancelled(t *testing.T) {
	var q singleAdmission
	first, err := q.acquireClass(context.Background(), admitInteractive)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		_, err := q.acquireClass(ctx, admitInteractive)
		done <- err
	}()
	awaitClassQueue(t, &q, 1, 0, 0)
	cancel()
	if err := <-done; !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	awaitClassQueue(t, &q, 0, 0, 0)
	first()
	for i := 0; i < 10; i++ {
		release, err := q.acquireClass(context.Background(), admitInteractive)
		if err != nil {
			t.Fatal(err)
		}
		release()
	}
	q.mu.Lock()
	busy := q.busy
	q.mu.Unlock()
	if busy {
		t.Fatal("admission left busy")
	}
}

// The catalog routes the interactive lane to the interactive class and the
// control writer.
func TestInteractiveLaneIsValidAndNamed(t *testing.T) {
	if !catalog.LaneInteractive.Valid() || catalog.LaneInteractive.String() != "interactive" {
		t.Fatal("interactive lane")
	}
}
