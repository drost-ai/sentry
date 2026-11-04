package store

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"go.etcd.io/bbolt"

	"github.com/drost-ai/sentry/internal/catalog"
	"github.com/drost-ai/sentry/internal/catalog/boltcat"
	"github.com/drost-ai/sentry/internal/contract"
)

// E03 SC-02: the transaction overlay. Reads see the transaction's own
// writes, scans merge them in key order, and a savepoint rolls back part
// of a transaction (writes, counters and OnCommit callbacks) on any
// backend.
func TestOverlayReadsScansAndSavepoints(t *testing.T) {
	s := newEnv(t).open(t, nil)
	defer s.Close()
	if err := s.Update(func(tx *Tx) error {
		for _, k := range []string{"a1", "a3", "a5", "b1"} {
			if err := tx.PutRaw("ov", k, []byte("committed-"+k)); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	scan := func(tx *Tx, reverse bool) string {
		var out []string
		fn := func(k string, v []byte) error { out = append(out, k+"="+string(v)); return nil }
		if reverse {
			tx.ForEachReverse("ov", "a", fn)
		} else {
			tx.ForEach("ov", "a", "", fn)
		}
		return strings.Join(out, " ")
	}
	ran := 0
	err := s.Update(func(tx *Tx) error {
		tx.PutRaw("ov", "a2", []byte("new"))
		tx.PutRaw("ov", "a3", []byte("changed"))
		tx.Delete("ov", "a5")
		if got := string(tx.GetRaw("ov", "a3")); got != "changed" {
			return fmt.Errorf("own write not read: %q", got)
		}
		if tx.GetRaw("ov", "a5") != nil {
			return errors.New("own delete not read")
		}
		if got := scan(tx, false); got != "a1=committed-a1 a2=new a3=changed" {
			return fmt.Errorf("merged scan %q", got)
		}
		if got := scan(tx, true); got != "a3=changed a2=new a1=committed-a1" {
			return fmt.Errorf("merged reverse scan %q", got)
		}
		seq1, _ := tx.NextSequence("ctr")
		sp := tx.Savepoint()
		tx.PutRaw("ov", "a4", []byte("rolled-back"))
		tx.PutRaw("ov", "a1", []byte("rolled-back"))
		tx.Delete("ov", "a2")
		seq2, _ := tx.NextSequence("ctr")
		tx.OnCommit(func() { ran += 100 })
		if seq2 != seq1+1 {
			return fmt.Errorf("sequence %d after %d", seq2, seq1)
		}
		tx.RollbackTo(sp)
		if got := scan(tx, false); got != "a1=committed-a1 a2=new a3=changed" {
			return fmt.Errorf("after rollback %q", got)
		}
		if n, _ := tx.NextSequence("ctr"); n != seq2 {
			return fmt.Errorf("counter not rolled back: %d", n)
		}
		tx.OnCommit(func() { ran++ })
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if ran != 1 {
		t.Fatalf("on-commit after rollback-to ran %d", ran)
	}
	s.View(func(tx *Tx) error {
		if got := scan(tx, false); got != "a1=committed-a1 a2=new a3=changed" {
			t.Fatalf("committed %q", got)
		}
		if tx.Sequence("ctr") != 2 {
			t.Fatalf("counter %d", tx.Sequence("ctr"))
		}
		return nil
	})
	// Deleting keys ahead of a scan from inside it hides them; the scan
	// never visits a key it already deleted.
	err = s.Update(func(tx *Tx) error {
		var seen []string
		err := tx.ForEach("ov", "a", "", func(k string, _ []byte) error {
			seen = append(seen, k)
			if k == "a1" {
				tx.Delete("ov", "a3")
			}
			return nil
		})
		if err != nil || strings.Join(seen, ",") != "a1,a2" {
			return fmt.Errorf("scan with delete ahead: %v %v", seen, err)
		}
		return errors.New("roll back")
	})
	if err == nil || err.Error() != "roll back" {
		t.Fatal(err)
	}
}

// failingTx is a catalog transaction whose reads fail.
type failingTx struct{ catalog.Tx }

var errBackend = errors.New("synthetic backend read failure")

func (failingTx) Get(string, []byte) ([]byte, error)         { return nil, errBackend }
func (failingTx) GetForShare(string, []byte) ([]byte, error) { return nil, errBackend }

type failingBackend struct{ catalog.Backend }

func (b failingBackend) Update(ctx context.Context, fn func(catalog.Tx) error) error {
	return b.Backend.Update(ctx, func(tx catalog.Tx) error { return fn(failingTx{tx}) })
}

func (b failingBackend) View(ctx context.Context, fn func(catalog.Tx) error) error {
	return b.Backend.View(ctx, func(tx catalog.Tx) error { return fn(failingTx{tx}) })
}

// A failed backend read is never mistaken for an absent key: the
// transaction fails with the backend error even when the function itself
// treats nil as "absent" and returns success.
func TestBackendReadErrorsFailTheTransaction(t *testing.T) {
	e := newEnv(t)
	s := e.open(t, nil)
	s.Update(func(tx *Tx) error { return tx.PutRaw("b", "k", []byte("v")) })
	real := s.db
	s.db = failingBackend{real}
	defer func() { s.db = real; s.Close() }()
	err := s.Update(func(tx *Tx) error {
		if tx.GetRaw("b", "k") == nil {
			return tx.PutRaw("b", "k", []byte("overwritten because the read looked absent"))
		}
		return nil
	})
	if !errors.Is(err, errBackend) {
		t.Fatalf("update after a failed read: %v", err)
	}
	if err := s.View(func(tx *Tx) error { _, err := tx.Get("b", "k", new(string)); return err }); !errors.Is(err, errBackend) {
		t.Fatalf("view: %v", err)
	}
	s.db = real
	s.View(func(tx *Tx) error {
		if string(tx.GetRaw("b", "k")) != "v" {
			t.Fatal("a failed transaction changed state")
		}
		return nil
	})
}

// E03 SC-02: the blob directory is bound to its catalog. A new catalog
// refuses a directory holding another catalog's blobs, and a catalog
// refuses a directory whose marker names another catalog.
func TestBlobDirectoryOwnership(t *testing.T) {
	e := newEnv(t)
	if e.postgres() {
		t.Skip("bbolt catalog file ownership; TestNewPostgresCatalogRefusesExistingBlobs covers PostgreSQL")
	}
	s := e.open(t, nil)
	receipt := stageAndCommit(t, s, 1, []byte("owned body"))
	id := s.CatalogID()
	if !contract.ValidID("ct", id) {
		t.Fatalf("catalog id %q", id)
	}
	s.Close()
	marker, err := os.ReadFile(filepath.Join(e.dir, "blobs", ownerFile))
	if err != nil {
		t.Fatal(err)
	}
	var o blobOwner
	json.Unmarshal(marker, &o)
	if o.CatalogID != id || o.Installation != testInstallation || o.Format != formatBlobOwner {
		t.Fatalf("marker %s", marker)
	}
	info, _ := os.Stat(filepath.Join(e.dir, "blobs", ownerFile))
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("marker mode %v", info.Mode().Perm())
	}

	// A new catalog file next to the same blob directory: refused, and the
	// blobs are untouched.
	os.Rename(filepath.Join(e.dir, "catalog.db"), filepath.Join(e.dir, "catalog.db.moved"))
	if _, err := Open(Options{Dir: e.dir, KeyFile: e.keyFile, Installation: testInstallation}); err == nil || !strings.Contains(err.Error(), "never adopts") {
		t.Fatalf("new catalog over existing blobs: %v", err)
	}
	os.Remove(filepath.Join(e.dir, "catalog.db"))
	os.Rename(filepath.Join(e.dir, "catalog.db.moved"), filepath.Join(e.dir, "catalog.db"))
	s = e.open(t, nil)
	if err := s.VerifyRecord(receipt.EvidenceID); err != nil {
		t.Fatalf("blob lost after a refused adoption: %v", err)
	}
	s.Close()

	// A marker naming another catalog: refused.
	o.CatalogID = contract.NewID("ct")
	data, _ := json.Marshal(o)
	os.WriteFile(filepath.Join(e.dir, "blobs", ownerFile), data, 0o600)
	if _, err := Open(Options{Dir: e.dir, KeyFile: e.keyFile, Installation: testInstallation}); err == nil || !strings.Contains(err.Error(), "refusing to manage it") {
		t.Fatalf("foreign marker: %v", err)
	}
	// A missing marker on a catalog that already claimed its directory:
	// refused (the operator restores it; nothing is re-adopted silently).
	os.Remove(filepath.Join(e.dir, "blobs", ownerFile))
	if _, err := Open(Options{Dir: e.dir, KeyFile: e.keyFile, Installation: testInstallation}); err == nil || !strings.Contains(err.Error(), "no owner marker") {
		t.Fatalf("missing marker: %v", err)
	}
	os.WriteFile(filepath.Join(e.dir, "blobs", ownerFile), marker, 0o600)
	s = e.open(t, nil)
	defer s.Close()
	if err := s.VerifyRecord(receipt.EvidenceID); err != nil {
		t.Fatal(err)
	}
}

// E03 SC-02: an E01/E02 catalog (schema_version 1, no catalog ID, bbolt
// bucket sequences as counters) is converted once: its journal head, audit
// sequence and records are kept, its own blob directory is claimed, and
// the E02 binary's check ("unsupported catalog schema version") refuses
// the result.
func TestSchemaOneCatalogIsConvertedOnce(t *testing.T) {
	e := newEnv(t)
	if e.postgres() {
		t.Skip("schema 1 catalogs exist only as bbolt files")
	}
	s := e.open(t, nil)
	receipt := stageAndCommit(t, s, 1, []byte("legacy body"))
	head := s.JournalHead()
	s.Close()
	// Rewrite it as an E02 build left it: schema 1, no catalog ID or
	// counters bucket (bucket sequences hold the counters), no marker.
	b, err := boltcat.Open(filepath.Join(e.dir, "catalog.db"))
	if err != nil {
		t.Fatal(err)
	}
	db := b.DB()
	if err := db.Update(func(tx *bbolt.Tx) error {
		meta := tx.Bucket([]byte(bucketMeta))
		meta.Put([]byte("schema_version"), []byte("1"))
		meta.Delete([]byte("catalog_id"))
		meta.Delete([]byte("blob_owner_pending"))
		counters := tx.Bucket([]byte("\x00counters"))
		for _, name := range []string{bucketJournal, bucketAudit} {
			if v := counters.Get([]byte(name)); len(v) == 8 {
				tx.Bucket([]byte(name)).SetSequence(binary.BigEndian.Uint64(v))
			}
		}
		return tx.DeleteBucket([]byte("\x00counters"))
	}); err != nil {
		t.Fatal(err)
	}
	b.Close()
	os.Remove(filepath.Join(e.dir, "blobs", ownerFile))

	s = e.open(t, nil)
	if s.Recovery().UpgradedFrom != 1 || s.JournalHead() != head {
		t.Fatalf("conversion: %+v head %d want %d", s.Recovery(), s.JournalHead(), head)
	}
	if err := s.VerifyRecord(receipt.EvidenceID); err != nil {
		t.Fatal(err)
	}
	second := stageAndCommit(t, s, 2, []byte("after conversion"))
	if second.JournalSeq != head+1 {
		t.Fatalf("journal continued at %d, want %d", second.JournalSeq, head+1)
	}
	s.Close()
	s = e.open(t, nil)
	defer s.Close()
	if s.Recovery().UpgradedFrom != 0 {
		t.Fatal("converted twice")
	}
	s.View(func(tx *Tx) error {
		if v := string(tx.GetRaw(bucketMeta, "schema_version")); v != fmt.Sprint(SchemaVersion) {
			t.Fatalf("schema %s", v)
		}
		return nil
	})
}

// stageAndCommit commits record seq of a fixed epoch with one request body.
func stageAndCommit(t *testing.T, s *Store, seq uint64, body []byte) contract.RecordReceipt {
	t.Helper()
	const epoch = "seamepoch0000000aaaa"
	if _, err := s.RegisterEpoch(binding, epoch); err != nil {
		t.Fatal(err)
	}
	rec := makeRecord(epoch, seq, "/seam", nil, body, nil)
	stageAll(t, s, rec, body, nil)
	receipt, err := s.CommitRecord(binding, rec, project)
	if err != nil {
		t.Fatal(err)
	}
	return receipt
}

// E03 SC-02: runtime orphan collection removes only old, unreferenced,
// idle files of this catalog's own directory: never a committed blob, a
// blob being read, or a staging file still in flight.
func TestCollectOrphansSparesReferencedBusyAndYoungFiles(t *testing.T) {
	e := newEnv(t)
	now := time.Date(2026, 10, 26, 12, 0, 0, 0, time.UTC)
	s, err := e.tryOpen(Options{Dir: e.dir, KeyFile: e.keyFile, Installation: testInstallation, Clock: func() time.Time { return now }})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	receipt := stageAndCommit(t, s, 1, []byte("referenced body"))
	var committed string
	s.View(func(tx *Tx) error {
		var entry recordEntry
		tx.Get(bucketRecords, receipt.EvidenceID, &entry)
		committed = entry.Blobs[0].BlobID
		return nil
	})
	shard := filepath.Join(e.dir, "blobs", "zz")
	os.MkdirAll(shard, 0o700)
	orphan, busyOrphan, young := contract.NewID("bl"), contract.NewID("bl"), contract.NewID("bl")
	for _, id := range []string{orphan, busyOrphan, young} {
		os.WriteFile(filepath.Join(shard, id+".ssb"), []byte("x"), 0o600)
	}
	staleStaging, liveStaging := contract.NewID("bl"), contract.NewID("bl")
	for _, id := range []string{staleStaging, liveStaging} {
		os.WriteFile(filepath.Join(e.dir, "blobs", "staging", id+".tmp"), []byte("x"), 0o600)
	}
	past := now.Add(-2 * time.Hour)
	for _, p := range []string{filepath.Join(shard, orphan+".ssb"), filepath.Join(shard, busyOrphan+".ssb"), filepath.Join(e.dir, "blobs", "staging", staleStaging+".tmp"), filepath.Join(e.dir, "blobs", "staging", liveStaging+".tmp")} {
		os.Chtimes(p, past, past)
	}
	os.Chtimes(filepath.Join(e.dir, "blobs", committed[3:5], committed+".ssb"), past, past)
	defer s.leases.reading(busyOrphan)()
	defer s.leases.inFlight(liveStaging)()
	body, err := s.OpenBody(receipt.EvidenceID, contract.PartRequestBody)
	if err != nil {
		t.Fatal(err)
	}
	if s.Readers(committed) != 1 {
		t.Fatalf("reader lease not held: %d", s.Readers(committed))
	}
	rep, err := s.CollectOrphans(time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	body.Close()
	if s.Readers(committed) != 0 {
		t.Fatal("reader lease not released")
	}
	// The pre-snapshot ownership check also counts the committed body's
	// active reader, before it consults that body's catalog reference.
	if rep.RemovedOrphans != 1 || rep.RemovedStaging != 1 || rep.SkippedBusy != 3 {
		t.Fatalf("report %+v", rep)
	}
	exists := func(p string) bool { _, err := os.Stat(p); return err == nil }
	if exists(filepath.Join(shard, orphan+".ssb")) || !exists(filepath.Join(shard, busyOrphan+".ssb")) || !exists(filepath.Join(shard, young+".ssb")) ||
		exists(filepath.Join(e.dir, "blobs", "staging", staleStaging+".tmp")) || !exists(filepath.Join(e.dir, "blobs", "staging", liveStaging+".tmp")) {
		t.Fatal("collection removed the wrong files")
	}
	if err := s.VerifyRecord(receipt.EvidenceID); err != nil {
		t.Fatalf("committed blob affected: %v", err)
	}
}

// E03 SC-03: a new PostgreSQL catalog (a fresh database) pointed at a blob
// directory that holds another catalog's evidence refuses to start, and a
// catalog whose rows exist refuses a directory claimed by another catalog.
func TestNewPostgresCatalogRefusesExistingBlobs(t *testing.T) {
	e := newEnv(t)
	if !e.postgres() {
		t.Skip("PostgreSQL catalog (SENTRY_TEST_CATALOG=postgresql)")
	}
	s := e.open(t, nil)
	receipt := stageAndCommit(t, s, 1, []byte("pg-owned body"))
	s.Close()
	fresh := newEnv(t)
	fresh.dir, fresh.keyFile = e.dir, e.keyFile
	if _, err := fresh.tryOpen(Options{Dir: e.dir, KeyFile: e.keyFile, Installation: testInstallation}); err == nil || !strings.Contains(err.Error(), "never adopts") {
		t.Fatalf("fresh database over existing blobs: %v", err)
	}
	s = e.open(t, nil)
	defer s.Close()
	if err := s.VerifyRecord(receipt.EvidenceID); err != nil {
		t.Fatal(err)
	}
}

// E03-A07 (SC-03): concurrent committing and failing transactions never let
// a durable consumer skip or repeat an event. A reader that only polls (no
// wakeups) sees every committed event exactly once, in a gap-free sequence,
// and never an event of a rolled-back transaction.
func TestJournalOrderUnderConcurrentCommitsAndFailures(t *testing.T) {
	e := newEnv(t)
	s := e.open(t, nil)
	defer s.Close()
	const writers, each = 6, 40
	var committed sync.Map
	var wg sync.WaitGroup
	done := make(chan struct{})
	seen := map[string]int{}
	var readErr error
	stopCh := make(chan struct{})
	go func() {
		defer close(done)
		var after uint64
		stopping := false
		for {
			events, last, head, _, err := s.ReadEvents(after, 50, 50, nil)
			if err != nil {
				readErr = err
				return
			}
			for _, ev := range events {
				if ev.Sequence != after+1 {
					readErr = fmt.Errorf("gap or repeat: event %d after %d", ev.Sequence, after)
					return
				}
				after = ev.Sequence
				seen[ev.Subject.ID]++
			}
			after = max(after, last)
			if stopping && after == head {
				return
			}
			select {
			case <-stopCh:
				stopping = true
			default:
			}
		}
	}()
	for w := 0; w < writers; w++ {
		wg.Add(1)
		go func(w int) {
			defer wg.Done()
			for i := 0; i < each; i++ {
				id := fmt.Sprintf("w%d-%d", w, i)
				fail := i%5 == 4
				err := s.UpdateLane(catalog.WriteLane(w%3), func(tx *Tx) error {
					for j := 0; j <= i%3; j++ {
						if _, err := tx.AppendEvent(contract.Event{Type: contract.EventGrantChanged, Subject: contract.Subject{Kind: "test", ID: fmt.Sprintf("%s/%d", id, j)}}); err != nil {
							return err
						}
					}
					if fail {
						return errors.New("rolled back after appending")
					}
					return nil
				})
				if err == nil {
					for j := 0; j <= i%3; j++ {
						committed.Store(fmt.Sprintf("%s/%d", id, j), true)
					}
				} else if !fail {
					t.Error(err)
				}
			}
		}(w)
	}
	wg.Wait()
	close(stopCh)
	<-done
	if readErr != nil {
		t.Fatal(readErr)
	}
	n := 0
	committed.Range(func(k, _ any) bool {
		n++
		if seen[k.(string)] != 1 {
			t.Errorf("committed event %s seen %d times", k, seen[k.(string)])
		}
		return true
	})
	if len(seen) != n {
		t.Fatalf("reader saw %d events, %d committed (rolled-back events visible?)", len(seen), n)
	}
	t.Logf("%d events from %d writers (%s)", n, writers, s.Catalog().Kind)
}

// SC-14: the transaction's read cache never hides the transaction's own
// writes, deletes or savepoint rollbacks, caches absent keys correctly,
// and stops caching past its bound without changing results.
func TestReadCacheKeepsOverlaySemantics(t *testing.T) {
	s := newEnv(t).open(t, nil)
	defer s.Close()
	s.Update(func(tx *Tx) error { return tx.PutRaw("rc", "k", []byte("committed")) })
	err := s.Update(func(tx *Tx) error {
		get := func(k string) string { return string(tx.GetRaw("rc", k)) }
		if get("k") != "committed" || get("k") != "committed" {
			return errors.New("committed value")
		}
		tx.PutRaw("rc", "k", []byte("mine"))
		if get("k") != "mine" {
			return errors.New("own write hidden by the cache")
		}
		sp := tx.Savepoint()
		tx.Delete("rc", "k")
		if tx.GetRaw("rc", "k") != nil {
			return errors.New("own delete hidden by the cache")
		}
		tx.RollbackTo(sp)
		if get("k") != "mine" {
			return errors.New("rollback to the savepoint not seen")
		}
		if tx.GetRaw("rc", "absent") != nil {
			return errors.New("absent key")
		}
		tx.PutRaw("rc", "absent", []byte("now"))
		if get("absent") != "now" {
			return errors.New("a cached absence hid a later write")
		}
		for i := 0; i < maxCachedReads+10; i++ {
			tx.GetRaw("rc", fmt.Sprintf("other-%d", i))
		}
		if get("k") != "mine" || get("absent") != "now" || tx.GetRaw("rc", "other-1") != nil {
			return errors.New("results changed past the cache bound")
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	s.View(func(tx *Tx) error {
		if string(tx.GetRaw("rc", "k")) != "mine" || string(tx.GetRaw("rc", "absent")) != "now" {
			t.Fatal("committed values")
		}
		return nil
	})
}

// SC-14: Prefetch (one round trip on PostgreSQL, nothing on bbolt) leaves
// every read's result unchanged: present, absent and already-written keys.
func TestPrefetchKeepsReads(t *testing.T) {
	s := newEnv(t).open(t, nil)
	defer s.Close()
	s.Update(func(tx *Tx) error {
		tx.PutRaw("pf", "a", []byte("1"))
		return tx.PutRaw("pf", "b", []byte("2"))
	})
	err := s.Update(func(tx *Tx) error {
		tx.PutRaw("pf", "b", []byte("mine"))
		tx.Prefetch("pf", []string{"a", "b", "missing"})
		if string(tx.GetRaw("pf", "a")) != "1" || string(tx.GetRaw("pf", "b")) != "mine" || tx.GetRaw("pf", "missing") != nil {
			return errors.New("prefetched reads differ")
		}
		tx.PutRaw("pf", "missing", []byte("later"))
		if string(tx.GetRaw("pf", "missing")) != "later" {
			return errors.New("a prefetched absence hid a later write")
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

func TestFenceReadFailureIsSticky(t *testing.T) {
	e := newEnv(t)
	s := e.open(t, nil)
	real := s.db
	s.db = failingBackend{real}
	defer func() { s.db = real; s.Close() }()
	err := s.Update(func(tx *Tx) error {
		var row map[string]any
		tx.GetForShare("leases", "worker", &row)
		return tx.PutRaw("effects", "never", []byte("unfenced"))
	})
	if !errors.Is(err, errBackend) {
		t.Fatalf("failed fence read was ignored: %v", err)
	}
	s.db = real
	if err := s.View(func(tx *Tx) error {
		if tx.GetRaw("effects", "never") != nil {
			t.Fatal("unfenced effect committed")
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}
