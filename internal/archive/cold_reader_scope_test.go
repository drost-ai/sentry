package archive_test

import (
	"bytes"
	"context"
	"errors"
	"io"
	"testing"
	"time"

	"github.com/drost-ai/sentry/internal/archive"
	"github.com/drost-ai/sentry/internal/archive/objstore"
	"github.com/drost-ai/sentry/internal/contract"
	"github.com/drost-ai/sentry/internal/store"
)

func TestColdStreamPinsCollectionUntilEOFOrClose(t *testing.T) {
	for _, finish := range []string{"eof", "close"} {
		t.Run(finish, func(t *testing.T) {
			e := newEnv(t, "local", archive.Config{SegmentMaxAge: time.Minute})
			id := e.commit("/pinned-stream", bytes.Repeat([]byte("sentry"), 10000))
			e.archiveAll()
			cold := archive.NewCold(e.st, e.reader, e.kp)
			r, err := cold.OpenPart(context.Background(), id, contract.PartRequestBody)
			if err != nil {
				t.Fatal(err)
			}
			defer r.Close()
			ctx, cancel := context.WithTimeout(context.Background(), 30*time.Millisecond)
			defer cancel()
			called := false
			err = e.st.CollectArchiveEffect(ctx, func(*store.Tx) error { return nil }, func() error { called = true; return nil })
			if !errors.Is(err, context.DeadlineExceeded) || called {
				t.Fatalf("collection passed open cold stream: %v %v", err, called)
			}
			if finish == "eof" {
				if _, err := io.Copy(io.Discard, r); err != nil {
					t.Fatal(err)
				}
			} else if err := r.Close(); err != nil {
				t.Fatal(err)
			}
			if err := e.st.CollectArchiveEffect(context.Background(), func(*store.Tx) error { return nil }, func() error { called = true; return nil }); err != nil || !called {
				t.Fatal("stream pin not released", err)
			}
		})
	}
}

func TestColdReadAfterRawExpiryDoesNotReachArchive(t *testing.T) {
	e := newEnv(t, "local", archive.Config{SegmentMaxAge: time.Minute})
	id := e.commit("/expired-routine", []byte("must not be read"))
	e.archiveAll()
	if err := e.st.Update(func(tx *store.Tx) error { _, err := tx.ExpireRaw(id, "test"); return err }); err != nil {
		t.Fatal(err)
	}
	reads := 0
	reader := faultyStore{Store: e.reader, getRange: func(_ string, r io.ReadCloser, err error) (io.ReadCloser, error) { reads++; return r, err }}
	cold := archive.NewCold(e.st, reader, e.kp)
	r, err := cold.OpenPart(context.Background(), id, contract.PartRequestBody)
	if r != nil {
		r.Close()
	}
	if !errors.Is(err, store.ErrExpired) || r != nil {
		t.Fatalf("expired read: %v", err)
	}
	if reads != 0 {
		t.Fatalf("expired read performed %d object reads", reads)
	}
}

func TestColdReaderFinishesAcrossRetirementWhileLateReaderIsRefused(t *testing.T) {
	e := newEnv(t, "local", archive.Config{SegmentMaxAge: time.Minute})
	body := bytes.Repeat([]byte("retiring-stream"), 10000)
	id := e.commit("/retire-reader", body)
	e.archiveAll()
	cold := archive.NewCold(e.st, e.reader, e.kp)
	r, err := cold.OpenPart(context.Background(), id, contract.PartRequestBody)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	var cu *archive.Custody
	var seg *archive.Segment
	if err := e.st.Update(func(tx *store.Tx) error {
		var err error
		cu, err = archive.GetCustody(tx, id)
		if err != nil {
			return err
		}
		seg, err = archive.GetSegment(tx, cu.SegmentID)
		if err != nil {
			return err
		}
		_, err = tx.ExpireRaw(id, "test")
		return err
	}); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	deleted := make(chan error, 1)
	go func() {
		deleted <- e.st.CollectArchiveEffect(ctx, func(tx *store.Tx) error {
			f, err := tx.RecordFacts(id)
			if err != nil {
				return err
			}
			if f.Tombstone == nil {
				return store.ErrIntegrity
			}
			return nil
		}, func() error { return e.deleter.DeleteVersion(ctx, seg.ObjectKey, seg.VersionID) })
	}()
	// A later reader is refused by the committed raw state, without waiting
	// behind the collector that the earlier stream is still pinning.
	late := make(chan error, 1)
	go func() {
		r, err := cold.OpenPart(ctx, id, contract.PartRequestBody)
		if r != nil {
			r.Close()
		}
		late <- err
	}()
	select {
	case err := <-late:
		if !errors.Is(err, store.ErrExpired) {
			t.Fatal(err)
		}
	case <-time.After(time.Second):
		t.Fatal("late reader blocked")
	}
	select {
	case err := <-deleted:
		t.Fatal("deleted before stream finished", err)
	default:
	}
	got, err := io.ReadAll(r)
	if err != nil || !bytes.Equal(got, body) {
		t.Fatalf("earlier stream corrupted: %v", err)
	}
	if err := <-deleted; err != nil {
		t.Fatal(err)
	}
	if _, err := e.reader.Head(ctx, seg.ObjectKey, seg.VersionID); !errors.Is(err, objstore.ErrNotFound) {
		t.Fatalf("exact version remains: %v", err)
	}
}
