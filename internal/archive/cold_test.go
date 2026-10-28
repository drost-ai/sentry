package archive_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/drost-ai/sentry/internal/archive"
	"github.com/drost-ai/sentry/internal/archive/objstore"
	"github.com/drost-ai/sentry/internal/contract"
	"github.com/drost-ai/sentry/internal/keys"
	"github.com/drost-ai/sentry/internal/store"
	"github.com/drost-ai/sentry/internal/work"
)

// drain runs the due items of one queue through handle under its lease.
func (e *env) drain(queue, leaseName string, handle work.Handler) {
	e.t.Helper()
	l, err := work.Acquire(e.st, leaseName, leaseName+"-test", 365*24*time.Hour)
	if err != nil {
		e.t.Fatal(err)
	}
	for i := 0; i < 100; i++ {
		var items []work.Item
		e.st.View(func(tx *store.Tx) error {
			var err error
			items, err = work.Due(tx, queue, e.now(), 64)
			return err
		})
		if len(items) == 0 {
			return
		}
		progressed := false
		for _, it := range items {
			if err := handle(ctx, l, it); err != nil {
				e.t.Fatalf("%s item %s: %v", queue, it.Key, err)
			}
			if cur := e.item(queue, it.Key); cur == nil || cur.DueAt.After(e.now()) {
				progressed = true
			}
		}
		if !progressed {
			e.t.Fatalf("%s items stay due", queue)
		}
	}
}

func (e *env) item(queue, key string) *work.Item {
	var it *work.Item
	e.st.View(func(tx *store.Tx) error {
		var err error
		it, err = work.Get(tx, queue, key)
		return err
	})
	return it
}

func (e *env) reconcile() { e.drain(archive.QueueCustody, archive.ReconcilerLease, e.ar.Reconcile) }
func (e *env) evict()     { e.drain(archive.QueueEvict, archive.EvictorLease, e.ar.Evict) }

// archiveAll seals and commits everything queued.
func (e *env) archiveAll() {
	e.t.Helper()
	e.advance(e.cfg.SegmentMaxAge + time.Second)
	if err := e.step(e.lease("archiver-test")); err != nil {
		e.t.Fatal(err)
	}
}

// blobFiles lists the platform's committed blob files.
func (e *env) blobFiles() map[string]bool {
	out := map[string]bool{}
	filepath.Walk(filepath.Join(e.dir, "blobs"), func(p string, info os.FileInfo, err error) error {
		if err == nil && !info.IsDir() && strings.HasSuffix(p, ".ssb") {
			out[p] = true
		}
		return nil
	})
	return out
}

// commitTracked commits a record and returns its new blob file.
func (e *env) commitTracked(uri string, body []byte) (string, string) {
	e.t.Helper()
	before := e.blobFiles()
	id := e.commit(uri, body)
	for p := range e.blobFiles() {
		if !before[p] {
			return id, p
		}
	}
	e.t.Fatal("no new blob file")
	return "", ""
}

type rawRead struct {
	record []byte
	body   []byte
	source string
	err    error
}

// read reads a record the way the public API does: envelope, then body.
func read(st *store.Store, id string) rawRead {
	rec, meta, err := st.RawRecord(id)
	if err != nil {
		return rawRead{err: err}
	}
	env, _ := json.Marshal(rec)
	body, err := st.OpenBody(id, contract.PartRequestBody)
	if err != nil {
		return rawRead{err: err}
	}
	defer body.Close()
	data, err := io.ReadAll(body)
	if err == nil && !body.Verified() {
		err = errors.New("body did not verify")
	}
	if body.Source != meta.Source {
		err = fmt.Errorf("envelope from %s, body from %s", meta.Source, body.Source)
	}
	return rawRead{record: env, body: data, source: meta.Source, err: err}
}

// faultyStore wraps a reader role: getRange may fail or alter reads.
type faultyStore struct {
	objstore.Store
	getRange func(key string, r io.ReadCloser, err error) (io.ReadCloser, error)
}

func (f faultyStore) GetRange(ctx context.Context, key, versionID string, off, n int64) (io.ReadCloser, error) {
	r, err := f.Store.GetRange(ctx, key, versionID, off, n)
	return f.getRange(key, r, err)
}

type flipped struct{ io.ReadCloser }

func (f flipped) Read(p []byte) (int, error) {
	n, err := f.ReadCloser.Read(p)
	if n > 0 {
		p[0] ^= 0x01
	}
	return n, err
}

// unavailableKeys fails every unwrap as an unavailable provider would.
type unavailableKeys struct{ keys.Provider }

func (unavailableKeys) Unwrap(context.Context, keys.WrappedKey, keys.Binding) ([]byte, error) {
	return nil, &keys.ErrKeyUnavailable{Provider: "local", Reason: "test outage"}
}

// E03-A22 (SC-08): the same evidence IDs return the same verified bytes
// before upload, after commitment and after local eviction; only the
// source changes.
func TestRetrievalBeforeAndAfterLocalEviction(t *testing.T) {
	forBoth(t, func(t *testing.T, kind string) {
		e := newEnv(t, kind, archive.Config{SegmentMaxAge: time.Minute, EvictLocalAfter: time.Hour})
		e.st.SetColdReader(archive.NewCold(e.st, e.reader, e.kp))
		bodies := map[string][]byte{}
		for i := 0; i < 3; i++ {
			b := bytes.Repeat([]byte(fmt.Sprintf("evicted body %d;", i)), 9000+i)
			bodies[e.commit(fmt.Sprintf("/evict/%d", i), b)] = b
		}
		first := map[string]rawRead{}
		for id, b := range bodies {
			r := read(e.st, id)
			if r.err != nil || r.source != store.SourceLocal || !bytes.Equal(r.body, b) {
				t.Fatalf("read before upload: %v %s", r.err, r.source)
			}
			first[id] = r
		}
		e.archiveAll()
		for id, b := range bodies {
			e.checkCommitted(id, b)
			if r := read(e.st, id); r.err != nil || r.source != store.SourceLocal {
				t.Fatalf("read after commit: %v %s", r.err, r.source)
			}
		}
		// Not yet due: nothing is evicted.
		e.evict()
		if len(e.blobFiles()) != 3 {
			t.Fatal("evicted before the configured delay")
		}
		e.advance(time.Hour)
		e.evict()
		if n := len(e.blobFiles()); n != 0 {
			t.Fatalf("%d blob files remain after eviction", n)
		}
		for id, b := range bodies {
			var present bool
			e.st.View(func(tx *store.Tx) error { present, _, _ = tx.LocalCopy(id); return nil })
			if present {
				t.Fatalf("%s still has a local copy", id)
			}
			r := read(e.st, id)
			if r.err != nil || r.source != store.SourceArchive || !bytes.Equal(r.body, b) || !bytes.Equal(r.record, first[id].record) {
				t.Fatalf("read after eviction: %v %s", r.err, r.source)
			}
			if err := e.st.VerifyRecord(id); err != nil {
				t.Fatal(err)
			}
			if obs, _, _ := e.st.Observation(id); obs.Durability.Archive != contract.ArchiveCommitted {
				t.Fatalf("archive state %s", obs.Durability.Archive)
			}
		}
		// A transaction (which cannot reach the archive) is told so.
		for id := range bodies {
			if err := e.st.View(func(tx *store.Tx) error { _, _, err := tx.RawRecord(id); return err }); !errors.Is(err, store.ErrEvicted) {
				t.Fatalf("in-transaction read of an evicted record: %v", err)
			}
			if prefix, err := e.st.BodyPrefix(id, contract.PartRequestBody, 32); err != nil || !bytes.Equal(prefix, bodies[id][:32]) {
				t.Fatalf("archived prefix: %v", err)
			}
			break
		}
	})
}

// E03-A22 (SC-08): unavailable, missing, key-unavailable and corrupt
// archive reads are distinct; none serves unverified bytes; a missing
// version is reconciled before anything is declared lost.
func TestColdReadFailuresAreDistinct(t *testing.T) {
	forBoth(t, func(t *testing.T, kind string) {
		e := newEnv(t, kind, archive.Config{SegmentMaxAge: time.Minute, EvictLocalAfter: time.Minute})
		body := bytes.Repeat([]byte("distinct failure body "), 5000)
		id := e.commit("/fail", body)
		e.archiveAll()
		e.advance(time.Minute)
		e.evict()
		cold := func(reader objstore.Store, kp keys.Provider) {
			e.st.SetColdReader(archive.NewCold(e.st, reader, kp))
		}
		expect := func(want error, what string) {
			t.Helper()
			r := read(e.st, id)
			if !errors.Is(r.err, want) {
				t.Fatalf("%s: %v (want %v)", what, r.err, want)
			}
			for _, other := range []error{store.ErrArchiveUnavailable, store.ErrCopyMissing, store.ErrKeyUnavailable, store.ErrIntegrity} {
				if other != want && errors.Is(r.err, other) {
					t.Fatalf("%s: %v is also %v", what, r.err, other)
				}
			}
		}
		// Store unreachable: archive_unavailable, never a loss.
		cold(faultyStore{Store: e.reader, getRange: func(_ string, r io.ReadCloser, err error) (io.ReadCloser, error) {
			if r != nil {
				r.Close()
			}
			return nil, errors.New("connection refused")
		}}, e.kp)
		expect(store.ErrArchiveUnavailable, "outage")
		// Read denied by the store: also unavailable.
		cold(faultyStore{Store: e.reader, getRange: func(_ string, r io.ReadCloser, err error) (io.ReadCloser, error) {
			if r != nil {
				r.Close()
			}
			return nil, objstore.ErrDenied
		}}, e.kp)
		expect(store.ErrArchiveUnavailable, "denied")
		// Key provider unavailable.
		cold(e.reader, unavailableKeys{e.kp})
		expect(store.ErrKeyUnavailable, "key")
		// Bytes altered in transit or at rest: integrity, and the body is
		// never delivered as complete.
		cold(faultyStore{Store: e.reader, getRange: func(_ string, r io.ReadCloser, err error) (io.ReadCloser, error) {
			if err != nil {
				return nil, err
			}
			return flipped{r}, nil
		}}, e.kp)
		expect(store.ErrIntegrity, "corrupt")
		if kind == "s3" {
			// A real protocol-level outage of the fixture.
			cold(e.reader, e.kp)
			e.control.Fault("GetObject", "fail", 1000, 503, "SlowDown")
			expect(store.ErrArchiveUnavailable, "fixture 503")
			e.control.ClearFaults()
		}
		e.reconcile()
		if c := e.custody(id); c.State != contract.ArchiveCommitted {
			t.Fatalf("an outage changed custody: %+v", c.History)
		}
		// Healthy again.
		cold(e.reader, e.kp)
		if r := read(e.st, id); r.err != nil || !bytes.Equal(r.body, body) {
			t.Fatalf("read after outage: %v", r.err)
		}
		// The exact version is gone from the store: missing, then lost
		// only after the reconciler confirms the version is not found and
		// no local copy remains.
		seg := e.segment(e.custody(id).SegmentID)
		if err := e.deleter.DeleteVersion(ctx, seg.ObjectKey, seg.VersionID); err != nil {
			t.Fatal(err)
		}
		cold(e.reader, e.kp)
		expect(store.ErrCopyMissing, "missing version")
		if it := e.item(archive.QueueCustody, id); it == nil {
			t.Fatal("a missing version did not queue custody reconciliation")
		}
		if c := e.custody(id); c.State != contract.ArchiveCommitted {
			t.Fatal("a read failure alone changed custody")
		}
		e.reconcile()
		c := e.custody(id)
		last := c.History[len(c.History)-1]
		if c.State != contract.ArchiveLost || last.Transition != contract.CustodyLost || !strings.Contains(last.Reason, "not found") {
			t.Fatalf("custody after reconciliation: %+v", c.History)
		}
		if obs, _, _ := e.st.Observation(id); obs.Durability.Archive != contract.ArchiveLost {
			t.Fatalf("observation archive %s", obs.Durability.Archive)
		}
		expect(store.ErrCopyMissing, "lost")
		var ids []string
		e.st.View(func(tx *store.Tx) error {
			ids, _, _ = archive.CustodyView{}.Exceptions(tx, "demo-web", contract.ArchiveLost, "", 10)
			return nil
		})
		if len(ids) != 1 || ids[0] != id {
			t.Fatalf("lost exceptions %v", ids)
		}
	})
}

// E03-A21 (SC-08): overdue is a timeout, never a loss; loss needs
// evidence (no committed copy and a local copy that fails); recovery
// appends history and never re-ingests the observation.
func TestCustodyOverdueLostAndRecovered(t *testing.T) {
	forBoth(t, func(t *testing.T, kind string) {
		e := newEnv(t, kind, archive.Config{SegmentMaxAge: time.Minute, OverdueAfter: 10 * time.Minute, LostRecheck: time.Hour})
		e.st.SetColdReader(archive.NewCold(e.st, e.reader, e.kp))
		slow := []byte("waits beyond the pending bound")
		a := e.commit("/overdue", slow)
		lostBody := bytes.Repeat([]byte("this local copy will be damaged "), 100)
		b, blob := e.commitTracked("/lost", lostBody)
		e.reconcile()
		if e.custody(a).State != contract.ArchivePending {
			t.Fatal("overdue before the bound")
		}
		checkPending(t, e, 2, 0)
		e.advance(11 * time.Minute)
		e.reconcile()
		checkPending(t, e, 2, 11*time.Minute)
		for _, id := range []string{a, b} {
			c := e.custody(id)
			last := c.History[len(c.History)-1]
			if c.State != contract.ArchiveOverdue || last.Transition != contract.CustodyOverdue || !strings.Contains(last.Reason, "not a loss claim") {
				t.Fatalf("custody of %s: %+v", id, c.History)
			}
		}
		// More time alone never proves loss.
		e.advance(48 * time.Hour)
		e.reconcile()
		if e.custody(b).State != contract.ArchiveOverdue {
			t.Fatal("elapsed time produced a loss")
		}
		// b's only copy is damaged before it was archived.
		saved, _ := os.ReadFile(blob)
		os.Remove(blob)
		e.archiveAll()
		e.reconcile()
		cb := e.custody(b)
		if cb.State != contract.ArchiveLost || !strings.Contains(cb.History[len(cb.History)-1].Reason, "no committed copy exists and the local copy is missing") {
			t.Fatalf("custody of b: %+v", cb.History)
		}
		ca := e.custody(a)
		if ca.State != contract.ArchiveCommitted || ca.History[len(ca.History)-1].Transition != contract.CustodyRecovered {
			t.Fatalf("custody of a: %+v", ca.History)
		}
		if it := e.item(archive.QueueRecords, b); it != nil {
			t.Fatal("a lost record is still queued for archival")
		}
		checkPending(t, e, 0, 0)
		if r := read(e.st, b); !errors.Is(r.err, store.ErrCopyMissing) {
			t.Fatalf("read of the damaged record: %v", r.err)
		}
		// Archiving again does not resurrect it.
		e.archiveAll()
		if e.custody(b).State != contract.ArchiveLost {
			t.Fatal("lost record changed without new evidence")
		}
		// The copy is restored (for example from a backup): the recheck
		// verifies it, appends recovered and archives it again.
		os.WriteFile(blob, saved, 0o600)
		e.advance(time.Hour)
		e.reconcile()
		cb = e.custody(b)
		if cb.State != contract.ArchivePending || cb.History[len(cb.History)-1].Transition != contract.CustodyRecovered {
			t.Fatalf("custody of b after restore: %+v", cb.History)
		}
		// Requeued now: the index orders it by its new queue time.
		checkPending(t, e, 1, 0)
		e.archiveAll()
		checkPending(t, e, 0, 0)
		e.checkCommitted(b, lostBody)
		var transitions []string
		for _, h := range e.custody(b).History {
			transitions = append(transitions, h.Transition)
		}
		if strings.Join(transitions, ",") != "queued,overdue,lost,recovered,committed" {
			t.Fatalf("history of b: %v", transitions)
		}
		if r := read(e.st, b); r.err != nil || !bytes.Equal(r.body, lostBody) {
			t.Fatalf("read after recovery: %v", r.err)
		}
		// Custody changes are journal events (the first, queued revision
		// is carried by observation.recorded with archive pending);
		// observations were recorded exactly once each.
		recorded, changed := 0, 0
		events, _, _, _, err := e.st.ReadEvents(0, 1000, 1<<20, func(*contract.Event) bool { return true })
		if err != nil {
			t.Fatal(err)
		}
		for _, ev := range events {
			switch ev.Type {
			case contract.EventObservationRecorded:
				recorded++
			case contract.EventCustodyChanged:
				changed++
			}
		}
		if recorded != 2 || changed != 6 {
			t.Fatalf("%d observation.recorded, %d custody.changed events", recorded, changed)
		}
		var exc []string
		e.st.View(func(tx *store.Tx) error {
			for _, s := range []string{contract.ArchiveOverdue, contract.ArchiveLost} {
				ids, _, _ := archive.CustodyView{}.Exceptions(tx, "demo-web", s, "", 10)
				exc = append(exc, ids...)
			}
			return nil
		})
		if len(exc) != 0 {
			t.Fatalf("exceptions remain %v", exc)
		}
	})
}

// checkPending checks the health overview's pending count and oldest age
// (from the pending index) and that the index agrees with custody.
func checkPending(t *testing.T, e *env, n int, oldest time.Duration) {
	t.Helper()
	st, err := overview(e)
	if err != nil || st.Pending != n || st.OldestPending != oldest {
		t.Fatalf("overview %+v (want %d pending, oldest %s): %v", st, n, oldest, err)
	}
	var problems []store.Problem
	e.st.View(func(tx *store.Tx) error {
		problems, err = archive.ValidateIndexes(tx, 10)
		return err
	})
	if err != nil || len(problems) != 0 {
		t.Fatalf("index problems %+v: %v", problems, err)
	}
}

// SC-14: custody rows written before the pending index existed are
// indexed once at start; until then the overview cannot see them.
func TestPendingIndexBackfill(t *testing.T) {
	e := newEnv(t, "local", archive.Config{SegmentMaxAge: time.Minute})
	if _, err := archive.IndexPending(e.st); err != nil {
		t.Fatal(err)
	}
	ids := []string{e.commit("/a", []byte("a")), e.commit("/b", []byte("b"))}
	e.advance(5 * time.Second)
	ids = append(ids, e.commit("/c", []byte("c")))
	checkPending(t, e, 3, 5*time.Second)
	// Rewrite the state as an earlier build left it: rows without
	// pending_key, no index and no marker.
	if err := e.st.Update(func(tx *store.Tx) error {
		for _, id := range ids {
			var row map[string]any
			if _, err := tx.Get("custody", id, &row); err != nil {
				return err
			}
			delete(row, "pending_key")
			if err := tx.Put("custody", id, row); err != nil {
				return err
			}
		}
		var keys []string
		tx.ForEach("custody_pending", "", "", func(k string, _ []byte) error { keys = append(keys, k); return nil })
		for _, k := range keys {
			if err := tx.Delete("custody_pending", k); err != nil {
				return err
			}
		}
		return tx.Delete("archive_meta", "pending_index")
	}); err != nil {
		t.Fatal(err)
	}
	if st, _ := overview(e); st.Pending != 0 {
		t.Fatalf("overview before backfill %+v", st)
	}
	if n, err := archive.IndexPending(e.st); err != nil || n != 3 {
		t.Fatalf("backfill %d: %v", n, err)
	}
	checkPending(t, e, 3, 5*time.Second)
	if n, _ := archive.IndexPending(e.st); n != 0 {
		t.Fatal("backfill ran twice")
	}
	e.advance(2 * time.Minute)
	e.archiveAll()
	checkPending(t, e, 0, 0)
}
