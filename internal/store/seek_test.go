package store

import (
	"fmt"
	"testing"
)

func TestSeekReverseSeesOverlayAndSavepoint(t *testing.T) {
	s := newEnv(t).open(t, nil)
	defer s.Close()
	if err := s.Update(func(tx *Tx) error {
		for _, k := range []string{"a1", "a3", "a5", "b1"} {
			if err := tx.PutRaw("seek", k, []byte(k)); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if err := s.Update(func(tx *Tx) error {
		check := func(at, want string) error {
			k, v, found, err := tx.SeekReverse("seek", "a", at)
			if err != nil {
				return err
			}
			if k != want || found != (want != "") || string(v) != want {
				return fmt.Errorf("seek %q: %q %q %v, want %q", at, k, v, found, want)
			}
			return nil
		}
		if err := check("a6", "a5"); err != nil {
			return err
		}
		if err := tx.Delete("seek", "a5"); err != nil {
			return err
		}
		if err := check("a6", "a3"); err != nil {
			return err
		}
		sp := tx.Savepoint()
		if err := tx.PutRaw("seek", "a4", []byte("a4")); err != nil {
			return err
		}
		if err := check("a6", "a4"); err != nil {
			return err
		}
		if err := check("a2", "a1"); err != nil {
			return err
		}
		if err := check("a0", ""); err != nil {
			return err
		}
		tx.RollbackTo(sp)
		return check("a6", "a3")
	}); err != nil {
		t.Fatal(err)
	}
}

func TestSeekAfterSeesOverlayAndSavepoint(t *testing.T) {
	s := newEnv(t).open(t, nil)
	defer s.Close()
	if err := s.Update(func(tx *Tx) error {
		for _, k := range []string{"a1", "a3", "a5", "b1"} {
			if err := tx.PutRaw("seek", k, []byte(k)); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if err := s.Update(func(tx *Tx) error {
		check := func(after, want string) error {
			k, v, found, err := tx.SeekAfter("seek", "a", after)
			if err != nil {
				return err
			}
			if k != want || found != (want != "") || string(v) != want {
				return fmt.Errorf("seek after %q: %q %q %v, want %q", after, k, v, found, want)
			}
			return nil
		}
		if err := check("a1", "a3"); err != nil {
			return err
		}
		if err := tx.Delete("seek", "a3"); err != nil {
			return err
		}
		if err := check("a1", "a5"); err != nil {
			return err
		}
		sp := tx.Savepoint()
		if err := tx.PutRaw("seek", "a2", []byte("a2")); err != nil {
			return err
		}
		if err := check("a1", "a2"); err != nil {
			return err
		}
		if err := check("a2", "a5"); err != nil {
			return err
		}
		if err := check("a5", ""); err != nil {
			return err
		}
		tx.RollbackTo(sp)
		return check("a1", "a5")
	}); err != nil {
		t.Fatal(err)
	}
}
