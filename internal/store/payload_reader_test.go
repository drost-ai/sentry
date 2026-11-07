package store

import (
	"context"
	"errors"
	"testing"
	"time"
)

func TestPayloadReaderOutlivesItsCatalogSnapshot(t *testing.T) {
	e := newEnv(t)
	s := e.open(t, nil)
	release, err := s.ViewArchivePayload(context.Background(), func(*Tx) error { return nil })
	if err != nil {
		t.Fatal(err)
	}
	defer release()
	// The DB transaction is over; another writer can still enter.
	if err := s.Update(func(tx *Tx) error { return tx.PutRaw("test", "pin", []byte("ok")) }); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Millisecond)
	defer cancel()
	called := false
	err = s.CollectArchiveEffect(ctx, func(*Tx) error { return nil }, func() error { called = true; return nil })
	if !errors.Is(err, context.DeadlineExceeded) || called {
		t.Fatalf("collection crossed retained reader: %v, %v", err, called)
	}
	release()
	release()
	if err := s.CollectArchiveEffect(context.Background(), func(*Tx) error { return nil }, func() error { called = true; return nil }); err != nil || !called {
		t.Fatalf("reader did not release: %v", err)
	}
}

func TestPayloadResolverFailureReleasesReader(t *testing.T) {
	for _, panics := range []bool{false, true} {
		t.Run(map[bool]string{false: "error", true: "panic"}[panics], func(t *testing.T) {
			e := newEnv(t)
			s := e.open(t, nil)
			func() {
				defer func() {
					if panics && recover() == nil {
						t.Error("missing test panic")
					}
				}()
				release, err := s.ViewArchivePayload(context.Background(), func(*Tx) error {
					if panics {
						panic("resolver failed")
					}
					return ErrIntegrity
				})
				if release != nil || !errors.Is(err, ErrIntegrity) {
					t.Fatalf("resolver failure: %v %v", release != nil, err)
				}
			}()
			ctx, cancel := context.WithTimeout(context.Background(), time.Second)
			defer cancel()
			if err := s.CollectArchiveEffect(ctx, func(*Tx) error { return nil }, func() error { return nil }); err != nil {
				t.Fatal("leaked reader", err)
			}
		})
	}
}

func TestRemoteArchiveStreamDoesNotPinNativeCatalogCollection(t *testing.T) {
	e := newEnv(t)
	s := e.open(t, nil)
	release, err := s.ViewArchivePayload(context.Background(), func(*Tx) error { return nil })
	if err != nil {
		t.Fatal(err)
	}
	defer release()
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if err := s.withPayloadCollection(ctx, func() error { return nil }); err != nil {
		t.Fatal("closed catalog snapshot still pins native collection", err)
	}
	// This is the API pattern: a caller can open another metadata transaction
	// before finishing its external stream, without a circular wait.
	if err := s.View(func(*Tx) error { return nil }); err != nil {
		t.Fatal(err)
	}
}
