// Package catalogtest is the conformance suite every catalog backend
// passes (docs/e03-custody-contract.md section 5.1). Backend packages call
// Run from their tests with a factory that opens a fresh, empty catalog.
package catalogtest

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/drost-ai/sentry/internal/catalog"
)

// Factory opens a backend. reopen opens the same catalog again after the
// previous handle was closed (durability across restart).
type Factory struct {
	Open   func(t *testing.T) catalog.Backend
	Reopen func(t *testing.T) catalog.Backend
}

// Run runs the suite.
func Run(t *testing.T, f Factory) {
	t.Run("PointOperations", func(t *testing.T) { pointOperations(t, f) })
	t.Run("RollbackOnError", func(t *testing.T) { rollbackOnError(t, f) })
	t.Run("OrderedScans", func(t *testing.T) { orderedScans(t, f) })
	t.Run("ScanAllowsReadsInsideCallback", func(t *testing.T) { scanReads(t, f) })
	t.Run("Counters", func(t *testing.T) { counters(t, f) })
	t.Run("ReadOnlyRefusesWrites", func(t *testing.T) { readOnly(t, f) })
	t.Run("SnapshotIsolation", func(t *testing.T) { snapshotIsolation(t, f) })
	t.Run("NoLostUpdatesUnderConcurrency", func(t *testing.T) { concurrentIncrements(t, f) })
	t.Run("CancelledContextCommitsNothing", func(t *testing.T) { cancelled(t, f) })
	t.Run("DurableAcrossReopen", func(t *testing.T) { reopen(t, f) })
}

var ctx = context.Background()

func put(t *testing.T, b catalog.Backend, bucket, key, value string) {
	t.Helper()
	if err := b.Update(ctx, func(tx catalog.Tx) error { return tx.Put(bucket, []byte(key), []byte(value)) }); err != nil {
		t.Fatal(err)
	}
}

func get(t *testing.T, b catalog.Backend, bucket, key string) (string, bool) {
	t.Helper()
	var v []byte
	if err := b.View(ctx, func(tx catalog.Tx) error {
		var err error
		v, err = tx.Get(bucket, []byte(key))
		return err
	}); err != nil {
		t.Fatal(err)
	}
	return string(v), v != nil
}

func pointOperations(t *testing.T, f Factory) {
	b := f.Open(t)
	defer b.Close()
	if _, ok := get(t, b, "missing-bucket", "k"); ok {
		t.Fatal("absent bucket returned a value")
	}
	put(t, b, "b", "k", "v1")
	put(t, b, "b", "\x00binary\xffkey", "")
	if v, ok := get(t, b, "b", "k"); !ok || v != "v1" {
		t.Fatalf("get %q %v", v, ok)
	}
	if v, ok := get(t, b, "b", "\x00binary\xffkey"); !ok || v != "" {
		t.Fatalf("empty value at a binary key: %q %v", v, ok)
	}
	put(t, b, "b", "k", "v2")
	if v, _ := get(t, b, "b", "k"); v != "v2" {
		t.Fatalf("overwrite %q", v)
	}
	big := bytes.Repeat([]byte{0xa5}, 1<<20)
	if err := b.Update(ctx, func(tx catalog.Tx) error { return tx.Put("b", []byte("big"), big) }); err != nil {
		t.Fatal(err)
	}
	if v, _ := get(t, b, "b", "big"); v != string(big) {
		t.Fatal("1 MiB value changed")
	}
	if err := b.Update(ctx, func(tx catalog.Tx) error {
		if err := tx.Delete("b", []byte("k")); err != nil {
			return err
		}
		return tx.Delete("b", []byte("never-existed"))
	}); err != nil {
		t.Fatal(err)
	}
	if _, ok := get(t, b, "b", "k"); ok {
		t.Fatal("deleted key still present")
	}
	if d := b.Describe(); d.Kind == "" || d.Isolation == "" || d.Durability == "" {
		t.Fatalf("description %+v", d)
	}
}

func rollbackOnError(t *testing.T, f Factory) {
	b := f.Open(t)
	defer b.Close()
	put(t, b, "b", "keep", "old")
	boom := errors.New("abort")
	err := b.Update(ctx, func(tx catalog.Tx) error {
		tx.Put("b", []byte("keep"), []byte("new"))
		tx.Put("b", []byte("added"), []byte("x"))
		tx.Put("other", []byte("k"), []byte("x"))
		tx.SetCounter("b", 99)
		return boom
	})
	if !errors.Is(err, boom) {
		t.Fatalf("error %v", err)
	}
	if v, _ := get(t, b, "b", "keep"); v != "old" {
		t.Fatalf("rolled-back write visible: %q", v)
	}
	for _, k := range []string{"added"} {
		if _, ok := get(t, b, "b", k); ok {
			t.Fatalf("rolled-back key %s visible", k)
		}
	}
	if _, ok := get(t, b, "other", "k"); ok {
		t.Fatal("rolled-back bucket visible")
	}
	b.View(ctx, func(tx catalog.Tx) error {
		if n, _ := tx.Counter("b"); n != 0 {
			t.Fatalf("rolled-back counter %d", n)
		}
		return nil
	})
}

func keys(t *testing.T, b catalog.Backend, bucket string, o catalog.ScanOptions, limit int) []string {
	t.Helper()
	var out []string
	if err := b.View(ctx, func(tx catalog.Tx) error {
		return tx.Scan(bucket, o, func(k, _ []byte) error {
			out = append(out, string(k))
			if limit > 0 && len(out) == limit {
				return catalog.ErrStop
			}
			return nil
		})
	}); err != nil {
		t.Fatal(err)
	}
	return out
}

func orderedScans(t *testing.T, f Factory) {
	b := f.Open(t)
	defer b.Close()
	all := []string{"a", "a\x00", "a\x00x", "a\x01", "ab", "a\xff", "a\xff\xff", "b", "b\x00", "c"}
	if err := b.Update(ctx, func(tx catalog.Tx) error {
		for i := len(all) - 1; i >= 0; i-- {
			if err := tx.Put("s", []byte(all[i]), []byte(fmt.Sprint(i))); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name string
		o    catalog.ScanOptions
		want []string
	}{
		{"all", catalog.ScanOptions{}, all},
		{"prefix a", catalog.ScanOptions{Prefix: []byte("a")}, all[:7]},
		{"prefix a\\x00", catalog.ScanOptions{Prefix: []byte("a\x00")}, []string{"a\x00", "a\x00x"}},
		{"prefix a\\xff", catalog.ScanOptions{Prefix: []byte("a\xff")}, []string{"a\xff", "a\xff\xff"}},
		{"start inclusive", catalog.ScanOptions{Prefix: []byte("a"), Start: []byte("a\x01")}, []string{"a\x01", "ab", "a\xff", "a\xff\xff"}},
		{"start exclusive", catalog.ScanOptions{Prefix: []byte("a"), Start: []byte("a\x01"), Exclusive: true}, []string{"ab", "a\xff", "a\xff\xff"}},
		{"start between keys", catalog.ScanOptions{Prefix: []byte("a"), Start: []byte("a\x00y")}, []string{"a\x01", "ab", "a\xff", "a\xff\xff"}},
		{"start before prefix", catalog.ScanOptions{Prefix: []byte("b"), Start: []byte("a")}, []string{"b", "b\x00"}},
		{"reverse all", catalog.ScanOptions{Reverse: true}, reverse(all)},
		{"reverse prefix a", catalog.ScanOptions{Prefix: []byte("a"), Reverse: true}, reverse(all[:7])},
		{"reverse prefix a\\xff", catalog.ScanOptions{Prefix: []byte("a\xff"), Reverse: true}, []string{"a\xff\xff", "a\xff"}},
		{"reverse start inclusive", catalog.ScanOptions{Prefix: []byte("a"), Start: []byte("a\x01"), Reverse: true}, []string{"a\x01", "a\x00x", "a\x00", "a"}},
		{"reverse start exclusive", catalog.ScanOptions{Prefix: []byte("a"), Start: []byte("a\x01"), Exclusive: true, Reverse: true}, []string{"a\x00x", "a\x00", "a"}},
		{"reverse start between", catalog.ScanOptions{Prefix: []byte("a"), Start: []byte("a\x00y"), Reverse: true}, []string{"a\x00x", "a\x00", "a"}},
		{"reverse start past prefix", catalog.ScanOptions{Prefix: []byte("a"), Start: []byte("zz"), Reverse: true}, reverse(all[:7])},
		{"empty prefix range", catalog.ScanOptions{Prefix: []byte("d")}, nil},
	}
	for _, c := range cases {
		for _, hint := range []int{0, 1, 3, 1024, -1} {
			opts := c.o
			opts.PageRows = hint
			if got := keys(t, b, "s", opts, 0); fmt.Sprintf("%q", got) != fmt.Sprintf("%q", c.want) {
				t.Errorf("%s (page hint %d): got %q want %q", c.name, hint, got, c.want)
			}
		}
	}
	if got := keys(t, b, "s", catalog.ScanOptions{Prefix: []byte("a")}, 2); fmt.Sprintf("%q", got) != fmt.Sprintf("%q", all[:2]) {
		t.Errorf("stop: %q", got)
	}
	if got := keys(t, b, "absent", catalog.ScanOptions{}, 0); got != nil {
		t.Errorf("absent bucket scan %q", got)
	}
}

func reverse(in []string) []string {
	out := make([]string, len(in))
	for i, s := range in {
		out[len(in)-1-i] = s
	}
	return out
}

// scanReads checks paging: a scan longer than any internal page keeps its
// order and snapshot while the callback reads other keys.
func scanReads(t *testing.T, f Factory) {
	b := f.Open(t)
	defer b.Close()
	const n = 2500
	if err := b.Update(ctx, func(tx catalog.Tx) error {
		for i := 0; i < n; i++ {
			var k [8]byte
			binary.BigEndian.PutUint64(k[:], uint64(i))
			if err := tx.Put("idx", k[:], []byte(fmt.Sprintf("rec-%d", i))); err != nil {
				return err
			}
			if err := tx.Put("rec", []byte(fmt.Sprintf("rec-%d", i)), []byte(fmt.Sprint(i))); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	for _, rev := range []bool{false, true} {
		var seen int
		last := -1
		err := b.View(ctx, func(tx catalog.Tx) error {
			return tx.Scan("idx", catalog.ScanOptions{Reverse: rev}, func(k, v []byte) error {
				i := int(binary.BigEndian.Uint64(k))
				if last >= 0 && ((!rev && i != last+1) || (rev && i != last-1)) {
					return fmt.Errorf("order: %d after %d", i, last)
				}
				last = i
				r, err := tx.Get("rec", v)
				if err != nil || string(r) != fmt.Sprint(i) {
					return fmt.Errorf("nested read %q %v", r, err)
				}
				seen++
				return nil
			})
		})
		if err != nil || seen != n {
			t.Fatalf("reverse=%v: %v, %d of %d", rev, err, seen, n)
		}
	}
}

func counters(t *testing.T, f Factory) {
	b := f.Open(t)
	defer b.Close()
	if err := b.Update(ctx, func(tx catalog.Tx) error {
		if n, err := tx.Counter("journal"); err != nil || n != 0 {
			return fmt.Errorf("fresh counter %d %v", n, err)
		}
		return tx.SetCounter("journal", 41)
	}); err != nil {
		t.Fatal(err)
	}
	if err := b.Update(ctx, func(tx catalog.Tx) error {
		n, err := tx.Counter("journal")
		if err != nil || n != 41 {
			return fmt.Errorf("counter %d %v", n, err)
		}
		return tx.SetCounter("journal", n+1)
	}); err != nil {
		t.Fatal(err)
	}
	b.View(ctx, func(tx catalog.Tx) error {
		if n, _ := tx.Counter("journal"); n != 42 {
			t.Fatalf("counter %d", n)
		}
		if n, _ := tx.Counter("other"); n != 0 {
			t.Fatalf("independent counter %d", n)
		}
		return nil
	})
}

func readOnly(t *testing.T, f Factory) {
	b := f.Open(t)
	defer b.Close()
	put(t, b, "b", "k", "v")
	err := b.View(ctx, func(tx catalog.Tx) error {
		if tx.Writable() {
			return errors.New("view is writable")
		}
		if err := tx.Put("b", []byte("k"), []byte("x")); err == nil {
			return errors.New("put succeeded in a view")
		}
		if err := tx.SetCounter("b", 3); err == nil {
			return errors.New("counter set in a view")
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if v, _ := get(t, b, "b", "k"); v != "v" {
		t.Fatalf("view changed state: %q", v)
	}
	b.Update(ctx, func(tx catalog.Tx) error {
		if !tx.Writable() {
			t.Fatal("update not writable")
		}
		return nil
	})
}

// snapshotIsolation: a read transaction keeps seeing the state it started
// with while another transaction commits.
func snapshotIsolation(t *testing.T, f Factory) {
	b := f.Open(t)
	defer b.Close()
	// Grow the catalog first and free the space, so a file-backed backend
	// can commit the next write into free pages without growing its file
	// while the reader holds the old pages.
	put(t, b, "pad", "k", string(bytes.Repeat([]byte{1}, 4<<20)))
	b.Update(ctx, func(tx catalog.Tx) error { return tx.Delete("pad", []byte("k")) })
	put(t, b, "b", "k", "before")
	started := make(chan struct{})
	committed := make(chan error, 1)
	go func() {
		<-started
		committed <- b.Update(ctx, func(tx catalog.Tx) error {
			if err := tx.Put("b", []byte("k"), []byte("after")); err != nil {
				return err
			}
			return tx.Put("b", []byte("k2"), []byte("new"))
		})
	}()
	err := b.View(ctx, func(tx catalog.Tx) error {
		v, err := tx.Get("b", []byte("k"))
		if err != nil || string(v) != "before" {
			return fmt.Errorf("first read %q %v", v, err)
		}
		close(started)
		// bbolt lets a writer commit while readers hold old pages; a
		// database server commits concurrently. Either way the snapshot
		// must not change. Wait for the commit, or give up after a bound
		// if the backend makes writers wait for readers.
		select {
		case err := <-committed:
			if err != nil {
				return err
			}
			defer func() { committed <- nil }()
		case <-time.After(2 * time.Second):
			return nil
		}
		v, err = tx.Get("b", []byte("k"))
		if err != nil || string(v) != "before" {
			return fmt.Errorf("snapshot changed: %q %v", v, err)
		}
		if v, _ := tx.Get("b", []byte("k2")); v != nil {
			return fmt.Errorf("later key visible in snapshot")
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := <-committed; err != nil {
		t.Fatal(err)
	}
	if v, _ := get(t, b, "b", "k"); v != "after" {
		t.Fatalf("commit lost: %q", v)
	}
}

// concurrentIncrements: read-modify-write transactions from many
// goroutines lose no update (serializable writes, retried if the backend
// detects a conflict).
func concurrentIncrements(t *testing.T, f Factory) {
	b := f.Open(t)
	defer b.Close()
	const workers, each = 8, 40
	var wg sync.WaitGroup
	errs := make(chan error, workers)
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func(w int) {
			defer wg.Done()
			for i := 0; i < each; i++ {
				err := b.Update(ctx, func(tx catalog.Tx) error {
					raw, err := tx.Get("c", []byte("total"))
					if err != nil {
						return err
					}
					var n uint64
					if len(raw) == 8 {
						n = binary.BigEndian.Uint64(raw)
					}
					var out [8]byte
					binary.BigEndian.PutUint64(out[:], n+1)
					if err := tx.Put("c", []byte("total"), out[:]); err != nil {
						return err
					}
					seq, err := tx.Counter("c")
					if err != nil {
						return err
					}
					if err := tx.SetCounter("c", seq+1); err != nil {
						return err
					}
					return tx.Put("log", []byte(fmt.Sprintf("%08d", seq+1)), []byte(fmt.Sprint(w)))
				})
				if err != nil {
					errs <- err
					return
				}
			}
		}(w)
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatal(err)
	}
	b.View(ctx, func(tx catalog.Tx) error {
		raw, _ := tx.Get("c", []byte("total"))
		seq, _ := tx.Counter("c")
		if binary.BigEndian.Uint64(raw) != workers*each || seq != workers*each {
			t.Fatalf("total %d counter %d, want %d", binary.BigEndian.Uint64(raw), seq, workers*each)
		}
		n := 0
		tx.Scan("log", catalog.ScanOptions{}, func(k, _ []byte) error {
			n++
			if string(k) != fmt.Sprintf("%08d", n) {
				t.Fatalf("log gap at %d: %q", n, k)
			}
			return nil
		})
		if n != workers*each {
			t.Fatalf("log entries %d", n)
		}
		return nil
	})
}

func cancelled(t *testing.T, f Factory) {
	b := f.Open(t)
	defer b.Close()
	c, cancel := context.WithCancel(ctx)
	cancel()
	err := b.Update(c, func(tx catalog.Tx) error { return tx.Put("b", []byte("k"), []byte("v")) })
	if err == nil {
		t.Fatal("update with a cancelled context succeeded")
	}
	if _, ok := get(t, b, "b", "k"); ok {
		t.Fatal("cancelled update committed")
	}
	c2, cancel2 := context.WithCancel(ctx)
	err = b.Update(c2, func(tx catalog.Tx) error {
		tx.Put("b", []byte("k"), []byte("v"))
		cancel2()
		return nil
	})
	if err == nil {
		t.Fatal("update cancelled before commit succeeded")
	}
	if _, ok := get(t, b, "b", "k"); ok {
		t.Fatal("update cancelled before commit is visible")
	}
}

func reopen(t *testing.T, f Factory) {
	b := f.Open(t)
	put(t, b, "b", "k", "durable")
	b.Update(ctx, func(tx catalog.Tx) error { return tx.SetCounter("journal", 7) })
	if err := b.Close(); err != nil {
		t.Fatal(err)
	}
	b = f.Reopen(t)
	defer b.Close()
	if v, _ := get(t, b, "b", "k"); v != "durable" {
		t.Fatalf("after reopen %q", v)
	}
	b.View(ctx, func(tx catalog.Tx) error {
		if n, _ := tx.Counter("journal"); n != 7 {
			t.Fatalf("counter after reopen %d", n)
		}
		return nil
	})
}
