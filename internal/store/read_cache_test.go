package store

import (
	"errors"
	"testing"
)

func TestDiscardReadCachePreservesTransactionEffects(t *testing.T) {
	s := newEnv(t).open(t, nil)
	defer s.Close()
	if err := s.Update(func(tx *Tx) error { return tx.PutRaw("cache-window", "key", []byte("base")) }); err != nil {
		t.Fatal(err)
	}
	committed := false
	if err := s.Update(func(tx *Tx) error {
		if string(tx.GetRaw("cache-window", "key")) != "base" {
			return errors.New("base value")
		}
		sp := tx.Savepoint()
		tx.PutRaw("cache-window", "key", []byte("temporary"))
		tx.NextSequence("cache-counter")
		tx.DiscardReadCache()
		if string(tx.GetRaw("cache-window", "key")) != "temporary" || tx.Sequence("cache-counter") != 1 {
			return errors.New("cache reset discarded pending effects")
		}
		tx.RollbackTo(sp)
		tx.DiscardReadCache()
		if string(tx.GetRaw("cache-window", "key")) != "base" || tx.Sequence("cache-counter") != 0 {
			return errors.New("rollback lost its snapshot")
		}
		tx.OnCommit(func() { committed = true })
		tx.PutRaw("cache-window", "key", []byte("committed"))
		tx.DiscardReadCache()
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if !committed {
		t.Fatal("cache reset discarded the commit callback")
	}
	if err := s.View(func(tx *Tx) error {
		if string(tx.GetRaw("cache-window", "key")) != "committed" {
			return errors.New("write lost")
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}

func TestDiscardReadCachePreservesStickyFailure(t *testing.T) {
	s := newEnv(t).open(t, nil)
	real := s.db
	s.db = failingBackend{real}
	defer func() { s.db = real; s.Close() }()
	err := s.Update(func(tx *Tx) error {
		tx.GetRaw("b", "k")
		tx.DiscardReadCache()
		return tx.PutRaw("b", "k", []byte("must not commit"))
	})
	if !errors.Is(err, errBackend) {
		t.Fatalf("cache reset forgot backend failure: %v", err)
	}
}
