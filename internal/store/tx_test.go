package store

import (
	"errors"
	"strings"
	"sync"
	"testing"
)

func TestNestedTransactionsAreDetected(t *testing.T) {
	s := newEnv(t).open(t, nil)
	defer s.Close()
	var mu sync.Mutex
	var stacks []string
	s.DetectNestedTx(func(stack string) {
		mu.Lock()
		stacks = append(stacks, stack)
		mu.Unlock()
	})
	// Sequential and concurrent transactions on different goroutines are
	// not nesting.
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			s.View(func(*Tx) error { return nil })
			s.Update(func(tx *Tx) error { return tx.PutRaw("t", "k", []byte("v")) })
		}()
	}
	wg.Wait()
	if len(stacks) != 0 {
		t.Fatalf("false positive: %s", stacks[0])
	}
	s.View(func(*Tx) error {
		return s.View(func(*Tx) error { return nil })
	})
	if len(stacks) != 1 || !strings.Contains(stacks[0], "TestNestedTransactionsAreDetected") {
		t.Fatalf("nested View not reported: %d", len(stacks))
	}
	s.View(func(*Tx) error { return nil })
	if len(stacks) != 1 {
		t.Fatal("depth not restored after the nested transaction")
	}
}

func TestOnCommitRunsOnlyAfterCommit(t *testing.T) {
	s := newEnv(t).open(t, nil)
	defer s.Close()
	ran := 0
	var seen []byte
	if err := s.Update(func(tx *Tx) error {
		tx.OnCommit(func() {
			ran++
			s.View(func(tx *Tx) error { seen = append([]byte(nil), tx.GetRaw("t", "k")...); return nil })
		})
		return tx.PutRaw("t", "k", []byte("committed"))
	}); err != nil {
		t.Fatal(err)
	}
	if ran != 1 || string(seen) != "committed" {
		t.Fatalf("on-commit ran %d times and saw %q", ran, seen)
	}
	boom := errors.New("abort")
	if err := s.Update(func(tx *Tx) error {
		tx.OnCommit(func() { ran++ })
		return boom
	}); !errors.Is(err, boom) || ran != 1 {
		t.Fatalf("on-commit ran after rollback: %v %d", err, ran)
	}
}
