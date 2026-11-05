package preparedpublication

import (
	"context"
	"errors"
	"io"
	"os"
	"os/exec"
	"reflect"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/drost-ai/sentry/internal/archive/objstore"
	"github.com/drost-ai/sentry/internal/catalog"
	"github.com/drost-ai/sentry/internal/contract"
)

func retireAll(t *testing.T, f fixture, p Prepared) {
	t.Helper()
	for _, fact := range p.reservation.Facts {
		if err := f.r.Retire(ctx, fact.Identity, eligible); err != nil {
			t.Fatal(err)
		}
	}
}
func assertPresent(t *testing.T, f fixture, p Prepared, present bool) {
	t.Helper()
	_, err := f.r.parts[p.reservation.Lease.Partition].Reader.Head(ctx, p.version.Key, p.version.VersionID)
	if present && err != nil {
		t.Fatal("required bytes absent", err)
	}
	if !present && !errors.Is(err, objstore.ErrNotFound) {
		t.Fatal("retired bytes still present", err)
	}
}

type blockedReader struct {
	objstore.Store
	entered, release chan struct{}
	once             sync.Once
}

func (b *blockedReader) GetRange(c context.Context, k, v string, o, n int64) (io.ReadCloser, error) {
	b.once.Do(func() {
		close(b.entered)
		select {
		case <-b.release:
		case <-c.Done():
		}
	})
	return b.Store.GetRange(c, k, v, o, n)
}

type deleteStore struct {
	objstore.Store
	mu                    sync.Mutex
	keys, versions        []string
	entered, release      chan struct{}
	failBefore, loseAfter bool
	after                 func()
}

func (d *deleteStore) DeleteVersion(c context.Context, k, v string) error {
	d.mu.Lock()
	d.keys = append(d.keys, k)
	d.versions = append(d.versions, v)
	first := len(d.keys) == 1
	d.mu.Unlock()
	if first && d.entered != nil {
		close(d.entered)
		select {
		case <-d.release:
		case <-c.Done():
			return c.Err()
		}
	}
	if first && d.failBefore {
		return objstore.ErrLocked
	}
	err := d.Store.DeleteVersion(c, k, v)
	if first && err == nil && d.after != nil {
		d.after()
	}
	if first && d.loseAfter && err == nil {
		return errors.New("test: deletion response lost")
	}
	return err
}
func TestReadPinKeepsBytesThroughConcurrentRetirement(t *testing.T) {
	both(t, func(t *testing.T, f fixture) {
		p := prepare(t, f, 0, 2)
		if _, err := f.r.Publish(ctx, p, validate); err != nil {
			t.Fatal(err)
		}
		reader := &blockedReader{Store: f.r.parts[0].Reader, entered: make(chan struct{}), release: make(chan struct{})}
		f.r.parts[0].Reader = reader
		done := make(chan error, 1)
		go func() {
			got, _, err := f.r.Read(ctx, p.reservation.Facts[0].Identity)
			if err == nil && !reflect.DeepEqual(got, f.records(0, 2)[0]) {
				err = ErrInvalid
			}
			done <- err
		}()
		<-reader.entered
		retireAll(t, f, p)
		out, err := f.r.Collect(ctx, p.ID(), eligible)
		if err != nil || !out.Blocked {
			close(reader.release)
			t.Fatal("collection ignored a live read", out, err)
		}
		assertPresent(t, f, p, true)
		close(reader.release)
		if err := <-done; err != nil {
			t.Fatal("admitted read lost bytes", err)
		}
		out, err = f.r.Collect(ctx, p.ID(), eligible)
		if err != nil || out.State != "collected" || out.Blocked {
			t.Fatal("read release did not unblock collection", out, err)
		}
		assertPresent(t, f, p, false)
		if _, _, err := f.r.Read(ctx, p.reservation.Facts[0].Identity); !errors.Is(err, ErrRetired) {
			t.Fatal("collected record lookup is not truthful", err)
		}
	})
}
func TestCollectionKeepsLiveAndProtectedMembers(t *testing.T) {
	both(t, func(t *testing.T, f fixture) {
		p := prepare(t, f, 0, 3)
		if _, err := f.r.Publish(ctx, p, validate); err != nil {
			t.Fatal(err)
		}
		if err := f.r.Retire(ctx, p.reservation.Facts[0].Identity, eligible); err != nil {
			t.Fatal(err)
		}
		if out, err := f.r.Collect(ctx, p.ID(), eligible); err != nil || !out.Blocked {
			t.Fatal("live exception dropped", out, err)
		}
		if _, _, err := f.r.Read(ctx, p.reservation.Facts[1].Identity); err != nil {
			t.Fatal(err)
		}
		retireAll(t, f, p)
		f.setGuard(t, guard{Active: true, Held: true, Settled: true, Consumed: true})
		if out, err := f.r.Collect(ctx, p.ID(), eligible); err != nil || !out.Blocked {
			t.Fatal("new physical protection ignored", out, err)
		}
		assertPresent(t, f, p, true)
		f.setGuard(t, guard{Active: true, Settled: true, Consumed: true})
		out, err := f.r.Collect(ctx, p.ID(), eligible)
		if err != nil || out.State != "collected" {
			t.Fatal(out, err)
		}
		assertPresent(t, f, p, false)
		again, err := f.r.Collect(ctx, p.ID(), eligible)
		if err != nil || again.Version != out.Version || again.State != "collected" {
			t.Fatal("collection replay changed", again, err)
		}
	})
}
func TestCancelledStageCannotBeCollectedBeforeItStopsWriting(t *testing.T) {
	both(t, func(t *testing.T, f fixture) {
		entered, release := make(chan struct{}), make(chan struct{})
		f.r.parts[0].Writer = blockingStore{f.r.parts[0].Writer, entered, release}
		done := make(chan Prepared, 1)
		errs := make(chan error, 1)
		go func() { p, err := f.r.Prepare(ctx, f.leases[0], f.records(0, 1)); done <- p; errs <- err }()
		<-entered
		pending, _, err := f.r.Pending(ctx, "", 1)
		if err != nil || len(pending) != 1 {
			close(release)
			t.Fatal(pending, err)
		}
		id := pending[0].IntentID
		if _, err := f.r.Recover(ctx, id); !errors.Is(err, ErrBusy) {
			close(release)
			t.Fatal("recovery raced active staging", err)
		}
		if err := f.r.Cancel(ctx, id); err != nil {
			close(release)
			t.Fatal(err)
		}
		if out, err := f.r.Collect(ctx, id, eligible); err != nil || !out.Blocked {
			close(release)
			t.Fatal("late stage can recreate collected object", out, err)
		}
		close(release)
		p := <-done
		if err := <-errs; err != nil {
			t.Fatal(err)
		}
		out, err := f.r.Collect(ctx, id, eligible)
		if err != nil || out.State != "collected" {
			t.Fatal(out, err)
		}
		assertPresent(t, f, p, false)
		if _, err := f.r.Publish(ctx, p, validate); !errors.Is(err, ErrConflict) {
			t.Fatal("cancelled stage was acknowledged", err)
		}
	})
}
func TestDeletionFailuresKeepExactVersionAndResume(t *testing.T) {
	for _, lost := range []bool{false, true} {
		t.Run(map[bool]string{false: "locked", true: "lost-response"}[lost], func(t *testing.T) {
			both(t, func(t *testing.T, f fixture) {
				p := prepare(t, f, 0, 2)
				if _, err := f.r.Publish(ctx, p, validate); err != nil {
					t.Fatal(err)
				}
				retireAll(t, f, p)
				d := &deleteStore{Store: f.r.parts[0].Deleter, failBefore: !lost, loseAfter: lost}
				f.r.parts[0].Deleter = d
				if out, err := f.r.Collect(ctx, p.ID(), eligible); err == nil || out.State == "collected" {
					t.Fatal("unconfirmed deletion reported complete", out, err)
				}
				pending, _, err := f.r.Pending(ctx, "", 128)
				if err != nil || len(pending) != 1 || pending[0].State != "gc_pending" || pending[0].Version != p.version {
					t.Fatal("retry lost its exact object version", pending, err)
				}
				out, err := f.r.Collect(ctx, p.ID(), eligible)
				if err != nil || out.State != "collected" {
					t.Fatal("retry failed", out, err)
				}
				assertPresent(t, f, p, false)
				d.mu.Lock()
				defer d.mu.Unlock()
				if len(d.versions) != 2 || d.versions[0] != p.version.VersionID || d.versions[1] != p.version.VersionID || d.keys[0] != p.version.Key || d.keys[1] != p.version.Key {
					t.Fatal("retry changed deletion scope", d.keys, d.versions)
				}
			})
		})
	}
}
func TestRestoreWaitsForInFlightPhysicalDeletion(t *testing.T) {
	both(t, func(t *testing.T, f fixture) {
		p := prepare(t, f, 0, 1)
		if _, err := f.r.Publish(ctx, p, validate); err != nil {
			t.Fatal(err)
		}
		retireAll(t, f, p)
		keep := prepare(t, f, 1, 1)
		if _, err := f.r.Publish(ctx, keep, validate); err != nil {
			t.Fatal(err)
		}
		d := &deleteStore{Store: f.r.parts[0].Deleter, entered: make(chan struct{}), release: make(chan struct{})}
		f.r.parts[0].Deleter = d
		collected := make(chan error, 1)
		go func() { _, err := f.r.Collect(ctx, p.ID(), eligible); collected <- err }()
		<-d.entered
		restored := make(chan *Repository, 1)
		restoreErr := make(chan error, 1)
		go func() { r, err := f.r.Reincarnate(ctx); restored <- r; restoreErr <- err }()
		deadline := time.Now().Add(2 * time.Second)
		for {
			select {
			case <-restored:
				close(d.release)
				t.Fatal("restore crossed an in-flight delete")
			default:
			}
			f.r.life.mu.Lock()
			waiting := f.r.life.exclusive
			f.r.life.mu.Unlock()
			if waiting {
				break
			}
			if time.Now().After(deadline) {
				close(d.release)
				t.Fatal("restore did not enter quiescence")
			}
			time.Sleep(time.Millisecond)
		}
		select {
		case <-restored:
			close(d.release)
			t.Fatal("restore crossed an in-flight delete")
		default:
		}
		if _, _, err := f.r.Read(ctx, keep.reservation.Facts[0].Identity); !errors.Is(err, ErrBusy) {
			close(d.release)
			t.Fatal("new I/O entered during quiescence", err)
		}
		close(d.release)
		if err := <-collected; err != nil {
			t.Fatal(err)
		}
		next := <-restored
		if err := <-restoreErr; err != nil {
			t.Fatal(err)
		}
		if _, _, err := next.Read(ctx, keep.reservation.Facts[0].Identity); err != nil {
			t.Fatal("unrelated evidence lost across restore", err)
		}
		if _, err := f.r.Collect(ctx, p.ID(), eligible); !errors.Is(err, ErrStale) {
			t.Fatal("old history performed deletion work", err)
		}
	})
}
func TestStalePinsAndObsoleteReservationsAreRecoverable(t *testing.T) {
	both(t, func(t *testing.T, f fixture) {
		p := prepare(t, f, 0, 1)
		if yes, err := f.r.CancelAbandoned(ctx, p.ID()); err != nil || yes {
			t.Fatal("current ready work was called abandoned", yes, err)
		}
		if _, err := f.r.Acquire(ctx, 0, "replacement"); err != nil {
			t.Fatal(err)
		}
		if yes, err := f.r.CancelAbandoned(ctx, p.ID()); err != nil || !yes {
			t.Fatal("obsolete owner not fenced", yes, err)
		}
		stale := operationPin{p.ID(), contract.NewEpoch(), contract.NewEpoch(), "stage"}
		if err := f.db.Update(ctx, func(tx catalog.Tx) error { return put(tx, pinsBucket, pinKey(p.ID(), stale.Token), stale) }); err != nil {
			t.Fatal(err)
		}
		out, err := f.r.Collect(ctx, p.ID(), eligible)
		if err != nil || out.State != "collected" || out.ReapedPins != 1 {
			t.Fatal("dead session pin was not recovered", out, err)
		}
		assertPresent(t, f, p, false)
	})
}
func TestLifetimeLockChild(t *testing.T) {
	path := os.Getenv("SENTRY_PUBLICATION_LOCK_PROBE")
	if path == "" {
		return
	}
	l, err := OpenLifetime(path)
	if !errors.Is(err, catalog.ErrLocked) {
		if l != nil {
			l.Close()
		}
		t.Fatalf("scope ownership not exclusive: %v", err)
	}
}
func TestLocalScopeExcludesAnotherProcessAndRejectsOldHandles(t *testing.T) {
	f := setup(t, "bbolt")
	cmd := exec.Command(os.Args[0], "-test.run=^TestLifetimeLockChild$")
	cmd.Env = append(os.Environ(), "SENTRY_PUBLICATION_LOCK_PROBE="+f.r.life.path)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("child lock check: %v %s", err, out)
	}
	if err := f.r.life.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := f.r.Acquire(ctx, 0, "after-close"); !errors.Is(err, ErrClosed) {
		t.Fatal("closed scope handle was reused", err)
	}
	next, err := OpenLifetime(f.r.life.path)
	if err != nil {
		t.Fatal(err)
	}
	defer next.Close()
	if next.id != f.r.life.id || next.session == f.r.life.session {
		t.Fatal("reopen changed durable identity or reused session")
	}
}

func TestProtectionAdmissionCannotCrossLogicalRetirement(t *testing.T) {
	both(t, func(t *testing.T, f fixture) {
		p := prepare(t, f, 0, 1)
		if _, err := f.r.Publish(ctx, p, validate); err != nil {
			t.Fatal(err)
		}
		id := p.reservation.Facts[0].Identity
		claim := func(tx catalog.Tx, id contract.EvidenceIdentity) error {
			return put(tx, guardBucket, id.Target, guard{Active: true, Held: true, Consumed: true, Settled: true})
		}
		if err := f.r.ClaimProtection(ctx, id, claim); err != nil {
			t.Fatal(err)
		}
		if err := f.r.Retire(ctx, id, eligible); !errors.Is(err, ErrConflict) {
			t.Fatal("accepted protection lost", err)
		}
		f.setGuard(t, guard{Active: true, Consumed: true, Settled: true})
		if err := f.r.Retire(ctx, id, eligible); err != nil {
			t.Fatal(err)
		}
		if err := f.r.ClaimProtection(ctx, id, claim); !errors.Is(err, ErrRetired) {
			t.Fatal("late claim reported protection", err)
		}
		out, err := f.r.Collect(ctx, p.ID(), eligible)
		if err != nil || out.State != "collected" {
			t.Fatal(out, err)
		}
	})
}
func TestReopenedScopeRejectsPriorSessionPreparation(t *testing.T) {
	f := setup(t, "bbolt")
	p := prepare(t, f, 0, 1)
	if err := f.r.life.Close(); err != nil {
		t.Fatal(err)
	}
	life, err := OpenLifetime(f.r.life.path)
	if err != nil {
		t.Fatal(err)
	}
	defer life.Close()
	parts := make([]Partition, len(f.r.parts))
	for i := range parts {
		parts[i], err = life.LocalPartition(f.r.installation, i)
		if err != nil {
			t.Fatal(err)
		}
	}
	next, err := Open(ctx, f.db, f.r.key, f.r.installation, f.r.history, parts, life)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := next.Publish(ctx, p, validate); !errors.Is(err, ErrStale) {
		t.Fatal("old process preparation revived", err)
	}
	if yes, err := next.CancelAbandoned(ctx, p.ID()); err != nil || !yes {
		t.Fatal("dead session reservation not recoverable", yes, err)
	}
	if out, err := next.Collect(ctx, p.ID(), eligible); err != nil || out.State != "collected" {
		t.Fatal(out, err)
	}
}

type failPinRelease struct {
	catalog.Backend
	fail atomic.Bool
}
type pinDeleteTx struct {
	catalog.Tx
	owner *failPinRelease
}

func (b *failPinRelease) Update(c context.Context, fn func(catalog.Tx) error) error {
	return b.Backend.Update(c, func(tx catalog.Tx) error { return fn(pinDeleteTx{tx, b}) })
}
func (t pinDeleteTx) Delete(bucket string, key []byte) error {
	if bucket == pinsBucket && t.owner.fail.Swap(false) {
		return errors.New("test: pin cleanup failed")
	}
	return t.Tx.Delete(bucket, key)
}
func TestEndedReadWithFailedPinCleanupIsRecoverable(t *testing.T) {
	both(t, func(t *testing.T, f fixture) {
		p := prepare(t, f, 0, 1)
		if _, err := f.r.Publish(ctx, p, validate); err != nil {
			t.Fatal(err)
		}
		wrapper := &failPinRelease{Backend: f.db}
		wrapper.fail.Store(true)
		f.r.db = wrapper
		if _, _, err := f.r.Read(ctx, p.reservation.Facts[0].Identity); err != nil {
			t.Fatal(err)
		}
		out, err := f.r.Collect(ctx, p.ID(), eligible)
		if err != nil || !out.Blocked || out.ReapedPins != 1 {
			t.Fatal("finished read left an unrecoverable pin", out, err)
		}
		assertPresent(t, f, p, true)
		retireAll(t, f, p)
		out, err = f.r.Collect(ctx, p.ID(), eligible)
		if err != nil || out.State != "collected" {
			t.Fatal(out, err)
		}
	})
}

func TestContradictoryCancellationCannotDeletePublishedBytes(t *testing.T) {
	both(t, func(t *testing.T, f fixture) {
		p := prepare(t, f, 0, 1)
		if _, err := f.r.Publish(ctx, p, validate); err != nil {
			t.Fatal(err)
		}
		if err := f.db.Update(ctx, func(tx catalog.Tx) error {
			in, err := f.r.loadIntent(tx, p.ID())
			if err != nil {
				return err
			}
			in.State = "cancelled"
			return put(tx, intentsBucket, p.ID(), in)
		}); err != nil {
			t.Fatal(err)
		}
		if out, err := f.r.Collect(ctx, p.ID(), eligible); err == nil || out.State == "collected" {
			t.Fatal("contradictory cancellation deleted referenced evidence", out, err)
		}
		assertPresent(t, f, p, true)
	})
}
