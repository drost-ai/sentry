package store

import (
	"context"
	"errors"
	"fmt"
	"reflect"
	"testing"

	"github.com/drost-ai/sentry/internal/catalog"
)

func TestGroupedStorePlacementSavepointReadAndRestart(t *testing.T) {
	e := newEnv(t)
	s := e.open(t, nil)
	if err := s.EnableGroupedCatalog(4); err != nil {
		t.Fatal(err)
	}
	if err := s.Update(func(tx *Tx) error {
		sp := tx.Savepoint()
		if err := tx.CreateCatalogGroup("discarded"); err != nil {
			return err
		}
		restore, err := tx.RouteGroup("discarded", "sensor_index")
		if err != nil {
			return err
		}
		if err := tx.PutRaw("sensor_index", "discarded", []byte("bad")); err != nil {
			return err
		}
		restore()
		tx.RollbackTo(sp)
		if err := tx.CreateCatalogGroup("live"); err != nil {
			return err
		}
		restore, err = tx.RouteGroup("live", "sensor_index")
		if err != nil {
			return err
		}
		defer restore()
		for i := 0; i < 400; i++ {
			if err := tx.PutRaw("sensor_index", fmt.Sprintf("p%04d", 2*i), []byte("grouped")); err != nil {
				return err
			}
		}
		if string(tx.GetRaw("sensor_index", "p0000")) != "grouped" {
			t.Fatal("own grouped write invisible")
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if err := s.Update(func(tx *Tx) error {
		for i := 0; i < 400; i++ {
			if err := tx.PutLegacyRaw("sensor_index", fmt.Sprintf("p%04d", 2*i+1), []byte("legacy")); err != nil {
				return err
			}
		}
		if err := tx.PutLegacyRaw("sensor_index", "p0000", []byte("exception")); err != nil {
			return err
		}
		tx.Prefetch("sensor_index", []string{"p0002", "missing"})
		sp := tx.Savepoint()
		if err := tx.PutRaw("sensor_index", "p0002", []byte("wrong")); err != nil {
			return err
		}
		tx.RollbackTo(sp)
		return tx.PutRaw("sensor_index", "p0004", []byte("updated"))
	}); err != nil {
		t.Fatal(err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	s = e.open(t, nil)
	defer s.Close()
	for _, reverse := range []bool{false, true} {
		var got []string
		if err := s.View(func(tx *Tx) error {
			if string(tx.GetRaw("sensor_index", "p0000")) != "exception" || string(tx.GetRaw("sensor_index", "p0002")) != "grouped" || string(tx.GetRaw("sensor_index", "p0004")) != "updated" {
				t.Fatal("placement/rollback/precedence failed")
			}
			if tx.GetRaw("sensor_index", "discarded") != nil {
				t.Fatal("savepoint leaked grouped data")
			}
			g, _ := tx.nativeGroups()
			if _, found, err := g.GroupState("discarded"); err != nil || found {
				t.Fatal("savepoint leaked native group", found, err)
			}
			if reverse {
				return tx.ForEachReverse("sensor_index", "p", func(k string, _ []byte) error { got = append(got, k); return nil })
			}
			return tx.ForEach("sensor_index", "p", "", func(k string, _ []byte) error { got = append(got, k); return nil })
		}); err != nil {
			t.Fatal(err)
		}
		var want []string
		for i := 0; i < 800; i++ {
			n := i
			if reverse {
				n = 799 - i
			}
			want = append(want, fmt.Sprintf("p%04d", n))
		}
		if !reflect.DeepEqual(got, want) {
			t.Fatal("legacy/native merge skipped/reordered data", len(got), len(want))
		}
	}
}
func TestGroupedStoreRetirementAndBackupPin(t *testing.T) {
	e := newEnv(t)
	s := e.open(t, nil)
	defer s.Close()
	if err := s.EnableGroupedCatalog(2); err != nil {
		t.Fatal(err)
	}
	if err := s.Update(func(tx *Tx) error {
		if err := tx.CreateCatalogGroup("pinned"); err != nil {
			return err
		}
		restore, err := tx.RouteGroup("pinned", "sensor_index")
		if err != nil {
			return err
		}
		defer restore()
		return tx.PutRaw("sensor_index", "live", []byte("before"))
	}); err != nil {
		t.Fatal(err)
	}
	entered, release := make(chan struct{}), make(chan struct{})
	end := closeOnce(release)
	defer end()
	done := make(chan error, 1)
	go func() {
		done <- s.Snapshot(context.Background(), func(tx *Tx, _ catalog.Tx, _ []string) error {
			if string(tx.GetRaw("sensor_index", "live")) != "before" {
				return errors.New("snapshot missing data")
			}
			close(entered)
			<-release
			if string(tx.GetRaw("sensor_index", "live")) != "before" {
				return errors.New("retirement rewrote old snapshot")
			}
			return nil
		})
	}()
	<-entered
	if err := s.Update(func(tx *Tx) error { return tx.RetireCatalogGroup("pinned") }); err != nil {
		t.Fatal(err)
	}
	if err := s.PhysicalGroupDrop(context.Background(), "pinned", func(*Tx) error { return nil }); !errors.Is(err, errPayloadScopeBusy) {
		t.Fatal("physical cleanup crossed backup", err)
	}
	if err := s.View(func(tx *Tx) error {
		if tx.GetRaw("sensor_index", "live") != nil {
			t.Fatal("new view saw retired data")
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	end()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if err := s.PhysicalGroupDrop(context.Background(), "pinned", func(*Tx) error { return nil }); err != nil {
		t.Fatal(err)
	}
}
