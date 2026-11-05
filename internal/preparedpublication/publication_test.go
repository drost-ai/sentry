package preparedpublication

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"path/filepath"
	"reflect"
	"sync"
	"testing"
	"time"

	"github.com/drost-ai/sentry/internal/archive/objstore"
	"github.com/drost-ai/sentry/internal/catalog"
	"github.com/drost-ai/sentry/internal/catalog/boltcat"
	"github.com/drost-ai/sentry/internal/catalog/pgcat"
	"github.com/drost-ai/sentry/internal/contract"
	"github.com/drost-ai/sentry/internal/pgtest"
	"github.com/drost-ai/sentry/internal/seal"
	"github.com/jackc/pgx/v5"
)

var ctx = context.Background()

const guardBucket = "prototype_test_current_guards"

type guard struct{ Active, Held, Settled, Consumed bool }
type fixture struct {
	db     catalog.Backend
	pg     *pgtest.Database
	r      *Repository
	leases []Lease
	epoch  string
}

func setup(t *testing.T, kind string) fixture {
	t.Helper()
	var db catalog.Backend
	var pg *pgtest.Database
	if kind == "bbolt" {
		var err error
		db, err = boltcat.Open(filepath.Join(t.TempDir(), "catalog.db"))
		if err != nil {
			t.Fatal(err)
		}
	} else {
		pg = pgtest.Shared(t).NewDatabase(t)
		if _, err := pgcat.Migrate(ctx, pgcat.MigrateOptions{OwnerDSN: pg.OwnerDSN, Schema: "publication_test", RuntimeRole: "sentry_runtime", AllowInsecureLocal: true}); err != nil {
			t.Fatal(err)
		}
		var err error
		db, err = pgcat.Open(ctx, pgcat.Options{DSN: pg.RuntimeDSN, Schema: "publication_test", Owner: t.Name(), AllowInsecureLocal: true, ExperimentalWriterLanes: 3})
		if err != nil {
			t.Fatal(err)
		}
	}
	t.Cleanup(func() { db.Close() })
	key, err := seal.NewKey(bytes.Repeat([]byte{7}, 32))
	if err != nil {
		t.Fatal(err)
	}
	life, err := OpenLifetime(filepath.Join(t.TempDir(), "scope"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := life.Close(); err != nil {
			t.Error(err)
		}
	})
	parts := make([]Partition, 2)
	for i := range parts {
		parts[i], err = life.LocalPartition("sentry-test", i)
		if err != nil {
			t.Fatal(err)
		}
	}
	r, err := Open(ctx, db, key, "sentry-test", "history-one", parts, life)
	if err != nil {
		t.Fatal(err)
	}
	f := fixture{db: db, pg: pg, r: r, epoch: contract.NewEpoch()}
	for i := range parts {
		l, err := r.Acquire(ctx, i, "preparer")
		if err != nil {
			t.Fatal(err)
		}
		f.leases = append(f.leases, l)
	}
	f.setGuard(t, guard{Active: true, Settled: true, Consumed: true})
	return f
}
func both(t *testing.T, fn func(*testing.T, fixture)) {
	for _, kind := range []string{"bbolt", "postgresql"} {
		t.Run(kind, func(t *testing.T) { fn(t, setup(t, kind)) })
	}
}
func (f fixture) records(part, n int) []Record {
	var out []Record
	for seq := uint64(1); len(out) < n; seq++ {
		id := contract.EvidenceIdentity{Installation: "sentry-test", Target: "hot-target", Producer: "producer", Epoch: f.epoch, Sequence: seq}
		p, _ := f.r.Route(id)
		if p == part {
			out = append(out, Record{id, []byte("full evidence payload " + id.String())})
		}
	}
	return out
}
func (f fixture) setGuard(t *testing.T, g guard) {
	t.Helper()
	if err := f.db.Update(ctx, func(tx catalog.Tx) error { return put(tx, guardBucket, "hot-target", g) }); err != nil {
		t.Fatal(err)
	}
}
func validate(tx catalog.Tx, ids []contract.EvidenceIdentity) error {
	for _, id := range ids {
		var g guard
		yes, err := get(tx, guardBucket, id.Target, &g)
		if err != nil {
			return err
		}
		if !yes || !g.Active {
			return ErrConflict
		}
	}
	return nil
}
func eligible(tx catalog.Tx, id contract.EvidenceIdentity) (bool, error) {
	var g guard
	raw, err := tx.GetForShare(guardBucket, []byte(id.Target))
	if err != nil {
		return false, err
	}
	if json.Unmarshal(raw, &g) != nil {
		return false, ErrInvalid
	}
	return !g.Held && g.Settled && g.Consumed, nil
}
func prepare(t *testing.T, f fixture, p, n int) Prepared {
	t.Helper()
	v, err := f.r.Prepare(ctx, f.leases[p], f.records(p, n))
	if err != nil {
		t.Fatal(err)
	}
	return v
}
func events(t *testing.T, f fixture) []Event {
	t.Helper()
	var out []Event
	if err := f.db.View(ctx, func(tx catalog.Tx) error {
		return tx.Scan(eventsBucket, catalog.ScanOptions{}, func(_, v []byte) error {
			var e Event
			if err := json.Unmarshal(v, &e); err != nil {
				return err
			}
			out = append(out, e)
			return nil
		})
	}); err != nil {
		t.Fatal(err)
	}
	return out
}
func TestIndependentPreparationAndAtomicPublication(t *testing.T) {
	both(t, func(t *testing.T, f fixture) {
		p0, p1 := prepare(t, f, 0, 8), prepare(t, f, 1, 8)
		for _, p := range []Prepared{p0, p1} {
			for _, a := range p.reservation.Facts {
				if _, _, err := f.r.Read(ctx, a.Identity); !errors.Is(err, ErrUnavailable) {
					t.Fatal("staged record visible", err)
				}
			}
		}
		if len(events(t, f)) != 0 {
			t.Fatal("preparation published events")
		}
		var wg sync.WaitGroup
		results := make([][]Receipt, 2)
		errs := make([]error, 2)
		for i, p := range []Prepared{p0, p1} {
			wg.Go(func() {
				results[i], errs[i] = f.r.Publish(catalog.WithWriteLane(ctx, catalog.WriteLane(i)), p, validate)
			})
		}
		wg.Wait()
		for _, err := range errs {
			if err != nil {
				t.Fatal(err)
			}
		}
		ev := events(t, f)
		if len(ev) != 16 {
			t.Fatal("publication count", len(ev))
		}
		for i, e := range ev {
			if e.Sequence != uint64(i+1) || e.Operation != "published" {
				t.Fatal("global order", ev)
			}
		}
		for part, p := range []Prepared{p0, p1} {
			want := f.records(part, 8)
			for i, a := range want {
				got, rc, err := f.r.Read(ctx, a.Identity)
				if err != nil || !reflect.DeepEqual(got, a) || rc != results[part][i] {
					t.Fatal("full payload or receipt changed", err)
				}
			}
			again, err := f.r.Publish(ctx, p, validate)
			if err != nil || !reflect.DeepEqual(again, results[part]) {
				t.Fatal("publication replay", again, err)
			}
		}
		if len(events(t, f)) != 16 {
			t.Fatal("replay produced another event")
		}
	})
}

type blockingStore struct {
	objstore.Store
	entered, release chan struct{}
}

func (s blockingStore) PutIfAbsent(ctx context.Context, k string, b io.ReadSeeker, n int64, sum string) (objstore.Version, error) {
	close(s.entered)
	select {
	case <-s.release:
	case <-ctx.Done():
		return objstore.Version{}, ctx.Err()
	}
	return s.Store.PutIfAbsent(ctx, k, b, n, sum)
}
func TestObjectPreparationDoesNotHoldCatalogWriter(t *testing.T) {
	both(t, func(t *testing.T, f fixture) {
		entered, release := make(chan struct{}), make(chan struct{})
		f.r.parts[0].Writer = blockingStore{f.r.parts[0].Writer, entered, release}
		defer close(release)
		done := make(chan error, 1)
		go func() { _, err := f.r.Prepare(ctx, f.leases[0], f.records(0, 2)); done <- err }()
		<-entered
		callCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
		defer cancel()
		if err := f.db.Update(callCtx, func(tx catalog.Tx) error { return tx.Put("other_work", []byte("key"), []byte("value")) }); err != nil {
			t.Fatal("object I/O held writer", err)
		}
		// Release and join before closing the catalog; defer above closes the channel.
		t.Cleanup(func() {
			select {
			case err := <-done:
				if err != nil {
					t.Error(err)
				}
			case <-time.After(5 * time.Second):
				t.Error("preparer did not exit")
			}
		})
	})
}
func TestCurrentOwnerAuthorityCancellationAndHistory(t *testing.T) {
	both(t, func(t *testing.T, f fixture) {
		p := prepare(t, f, 0, 2)
		f.setGuard(t, guard{Active: false})
		if out, err := f.r.Publish(ctx, p, validate); err == nil || out != nil {
			t.Fatal("withdrawn authority published", out, err)
		}
		f.setGuard(t, guard{Active: true, Settled: true, Consumed: true})
		if err := f.r.Cancel(ctx, p.ID()); err != nil {
			t.Fatal(err)
		}
		if _, err := f.r.Publish(ctx, p, validate); !errors.Is(err, ErrConflict) {
			t.Fatal("cancelled work published", err)
		}
		p = prepare(t, f, 0, 2)
		if _, err := f.r.Acquire(ctx, 0, "replacement"); err != nil {
			t.Fatal(err)
		}
		if _, err := f.r.Publish(ctx, p, validate); !errors.Is(err, ErrStale) {
			t.Fatal("replaced owner published", err)
		}
		p = prepare(t, f, 1, 2)
		r2, err := f.r.Reincarnate(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := f.r.Publish(ctx, p, validate); !errors.Is(err, ErrStale) {
			t.Fatal("old repository published", err)
		}
		if _, err := r2.Publish(ctx, p, validate); !errors.Is(err, ErrStale) {
			t.Fatal("old preparation crossed restore", err)
		}
		if len(events(t, f)) != 0 {
			t.Fatal("rejected operation left an event")
		}
	})
}
func TestRecoveredPreparationAndPublishedBytesSurviveRestore(t *testing.T) {
	both(t, func(t *testing.T, f fixture) {
		p := prepare(t, f, 0, 3)
		reopened, err := Open(ctx, f.db, f.r.key, f.r.installation, f.r.history, f.r.parts, f.r.life)
		if err != nil {
			t.Fatal(err)
		}
		recovered, err := reopened.Recover(ctx, p.ID())
		if err != nil {
			t.Fatal(err)
		}
		a, err := reopened.Publish(ctx, recovered, validate)
		if err != nil {
			t.Fatal(err)
		}
		if err := reopened.Cancel(ctx, p.ID()); !errors.Is(err, ErrConflict) {
			t.Fatal("published intent cancelled", err)
		}
		next, err := reopened.Reincarnate(ctx)
		if err != nil {
			t.Fatal(err)
		}
		for i, want := range f.records(0, 3) {
			got, rc, err := next.Read(ctx, want.Identity)
			if err != nil || !reflect.DeepEqual(got, want) || rc != a[i] {
				t.Fatal("restore lost published identity or bytes", err)
			}
		}
	})
}
func TestRetirementUsesCurrentGuardsAndKeepsIdentityFence(t *testing.T) {
	both(t, func(t *testing.T, f fixture) {
		p := prepare(t, f, 0, 2)
		if _, err := f.r.Publish(ctx, p, validate); err != nil {
			t.Fatal(err)
		}
		id := p.reservation.Facts[0].Identity
		for _, g := range []guard{{Active: true, Held: true, Consumed: true, Settled: true}, {Active: true, Consumed: false, Settled: true}, {Active: true, Consumed: true, Settled: false}} {
			f.setGuard(t, g)
			if err := f.r.Retire(ctx, id, eligible); !errors.Is(err, ErrConflict) {
				t.Fatal("retired protected/unread/unsettled record", err)
			}
			if _, _, err := f.r.Read(ctx, id); err != nil {
				t.Fatal("refused retirement changed visibility", err)
			}
		}
		f.setGuard(t, guard{Active: true, Consumed: true, Settled: true})
		if err := f.r.Retire(ctx, id, eligible); err != nil {
			t.Fatal(err)
		}
		if _, _, err := f.r.Read(ctx, id); !errors.Is(err, ErrRetired) {
			t.Fatal("retired record still visible", err)
		}
		p2 := prepare(t, f, 0, 2)
		if _, err := f.r.Publish(ctx, p2, validate); !errors.Is(err, ErrRetired) {
			t.Fatal("retired identity resurrected", err)
		}
		if len(events(t, f)) != 3 {
			t.Fatal("retirement replay or failed publish wrote an event")
		}
		if err := f.r.Retire(ctx, id, eligible); err != nil {
			t.Fatal(err)
		}
		if len(events(t, f)) != 3 {
			t.Fatal("repeat retirement changed history")
		}
	})
}
func TestPayloadMismatchAndCiphertextCorruptionRefused(t *testing.T) {
	both(t, func(t *testing.T, f fixture) {
		p := prepare(t, f, 0, 2)
		if _, err := f.r.Publish(ctx, p, validate); err != nil {
			t.Fatal(err)
		}
		changed := f.records(0, 2)
		changed[0].Payload = []byte("different evidence")
		p2, err := f.r.Prepare(ctx, f.leases[0], changed)
		if err != nil {
			t.Fatal(err)
		}
		if out, err := f.r.Publish(ctx, p2, validate); !errors.Is(err, ErrConflict) || out != nil {
			t.Fatal("different content replayed successfully", out, err)
		}
		p.version.Checksum = "wrong"
		if _, err := f.r.readObject(ctx, p.reservation, p.version); err == nil {
			t.Fatal("changed object checksum accepted")
		}
		if len(events(t, f)) != 2 {
			t.Fatal("conflict changed journal")
		}
	})
}
func TestRealSerializationRetryDiscardsAbortedReceipt(t *testing.T) {
	f := setup(t, "postgresql")
	p := prepare(t, f, 0, 2)
	probe := f.pg.FailCommitOnce(t, "publication_test", intentsBucket, []byte(p.ID()), func(c context.Context, conn *pgx.Conn) error {
		raw, _ := json.Marshal(guard{Active: false, Settled: true, Consumed: true})
		_, err := conn.Exec(c, "UPDATE publication_test.catalog_entries SET value=$1 WHERE bucket=$2 AND key=$3", raw, guardBucket, []byte("hot-target"))
		return err
	})
	out, err := f.r.Publish(ctx, p, validate)
	probe.Wait(t)
	if err == nil || out != nil {
		t.Fatal("aborted attempt escaped its response", out, err)
	}
	if len(events(t, f)) != 0 {
		t.Fatal("aborted publication left events")
	}
	f.setGuard(t, guard{Active: true, Settled: true, Consumed: true})
	out, err = f.r.Publish(ctx, p, validate)
	if err != nil || len(out) != 2 || out[0].JournalSeq != 1 {
		t.Fatal("retry gap or missing publication", out, err)
	}
}

func TestPublicationReplayRefusesMissingOrChangedBinding(t *testing.T) {
	both(t, func(t *testing.T, f fixture) {
		p := prepare(t, f, 0, 2)
		rc, err := f.r.Publish(ctx, p, validate)
		if err != nil {
			t.Fatal(err)
		}
		id := p.reservation.Facts[0].Identity.EvidenceID()
		var original []byte
		if err := f.db.View(ctx, func(tx catalog.Tx) error {
			var err error
			original, err = tx.Get(recordsBucket, []byte(id))
			return err
		}); err != nil {
			t.Fatal(err)
		}
		for _, kind := range []string{"missing", "sequence", "identity", "intent", "slot"} {
			if err := f.db.Update(ctx, func(tx catalog.Tx) error {
				if kind == "missing" {
					return tx.Delete(recordsBucket, []byte(id))
				}
				var b binding
				if err := json.Unmarshal(original, &b); err != nil {
					return err
				}
				switch kind {
				case "sequence":
					b.Receipt.JournalSeq++
				case "identity":
					b.Fact.Identity.Sequence++
				case "intent":
					b.IntentID = contract.NewID("pb")
				case "slot":
					b.Index++
				}
				return put(tx, recordsBucket, id, b)
			}); err != nil {
				t.Fatal(err)
			}
			if out, err := f.r.Publish(ctx, p, validate); err == nil || out != nil {
				t.Fatal("invalid replay accepted", kind, out, err)
			}
		}
		if err := f.db.Update(ctx, func(tx catalog.Tx) error { return tx.Put(recordsBucket, []byte(id), original) }); err != nil {
			t.Fatal(err)
		}
		got, err := f.r.Publish(ctx, p, validate)
		if err != nil || !reflect.DeepEqual(rc, got) {
			t.Fatal("restored replay", got, err)
		}
	})
}
func TestCancellationWhileBytesAreStillBeingPrepared(t *testing.T) {
	both(t, func(t *testing.T, f fixture) {
		entered, release := make(chan struct{}), make(chan struct{})
		f.r.parts[0].Writer = blockingStore{f.r.parts[0].Writer, entered, release}
		done := make(chan Prepared, 1)
		errs := make(chan error, 1)
		go func() { p, err := f.r.Prepare(ctx, f.leases[0], f.records(0, 1)); done <- p; errs <- err }()
		<-entered
		var id string
		if err := f.db.View(ctx, func(tx catalog.Tx) error {
			return tx.Scan(intentsBucket, catalog.ScanOptions{}, func(k, _ []byte) error { id = string(k); return catalog.ErrStop })
		}); err != nil {
			close(release)
			t.Fatal(err)
		}
		if err := f.r.Cancel(ctx, id); err != nil {
			close(release)
			t.Fatal(err)
		}
		close(release)
		p := <-done
		if err := <-errs; err != nil {
			t.Fatal(err)
		}
		if _, err := f.r.Publish(ctx, p, validate); !errors.Is(err, ErrConflict) {
			t.Fatal("late staging bypassed cancellation", err)
		}
		if len(events(t, f)) != 0 {
			t.Fatal("cancelled preparation published an event")
		}
	})
}

func TestOpenRefusesAnotherKeyAndPreparationIsBounded(t *testing.T) {
	both(t, func(t *testing.T, f fixture) {
		key, err := seal.NewKey(bytes.Repeat([]byte{8}, 32))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := Open(ctx, f.db, key, f.r.installation, f.r.history, f.r.parts, f.r.life); !errors.Is(err, ErrInvalid) {
			t.Fatal("another key accepted", err)
		}
		for _, records := range [][]Record{nil, f.records(0, MaxMembers+1), append(f.records(0, 1), f.records(0, 1)...), f.records(1, 1)} {
			if _, err := f.r.Prepare(ctx, f.leases[0], records); err == nil {
				t.Fatal("invalid batch accepted")
			}
		}
		large := f.records(0, 1)
		large[0].Payload = make([]byte, MaxPlain+1)
		if _, err := f.r.Prepare(ctx, f.leases[0], large); err == nil {
			t.Fatal("oversized batch accepted")
		}
		count := 0
		if err := f.db.View(ctx, func(tx catalog.Tx) error {
			return tx.Scan(intentsBucket, catalog.ScanOptions{}, func(_, _ []byte) error { count++; return nil })
		}); err != nil {
			t.Fatal(err)
		}
		if count != 0 {
			t.Fatal("invalid batch reserved work", count)
		}
	})
}
