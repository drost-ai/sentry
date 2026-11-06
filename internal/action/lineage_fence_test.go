package action

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/drost-ai/sentry/internal/catalog"
	"github.com/drost-ai/sentry/internal/catalog/pgcat"
	"github.com/drost-ai/sentry/internal/contract"
	"github.com/drost-ai/sentry/internal/pgtest"
	"github.com/drost-ai/sentry/internal/seal"
	"github.com/drost-ai/sentry/internal/store"
)

func lineageFixture(t *testing.T) (*store.Store, func() *store.Store) {
	t.Helper()
	root := t.TempDir()
	key := filepath.Join(root, "key")
	if _, err := seal.GenerateKeyFile(key, "lineage-test"); err != nil {
		t.Fatal(err)
	}
	dsn := ""
	if os.Getenv("SENTRY_TEST_CATALOG") == "postgresql" {
		d := pgtest.Shared(t).NewDatabase(t)
		if _, err := pgcat.Migrate(context.Background(), pgcat.MigrateOptions{OwnerDSN: d.OwnerDSN, Schema: "lineage", RuntimeRole: "sentry_runtime", AllowInsecureLocal: true}); err != nil {
			t.Fatal(err)
		}
		dsn = d.RuntimeDSN
	}
	var current *store.Store
	open := func() *store.Store {
		var db catalog.Backend
		if dsn != "" {
			var err error
			db, err = pgcat.Open(context.Background(), pgcat.Options{DSN: dsn, Schema: "lineage", AllowInsecureLocal: true, ExperimentalWriterLanes: pgtest.WriterLanes()})
			if err != nil {
				t.Fatal(err)
			}
		}
		var err error
		current, err = store.Open(store.Options{Dir: filepath.Join(root, "state"), KeyFile: key, Installation: "lineage-test", Catalog: db})
		if err != nil {
			t.Fatal(err)
		}
		return current
	}
	t.Cleanup(func() {
		if current != nil {
			current.Close()
		}
	})
	return open(), open
}
func newLineage() string { return strings.TrimPrefix(contract.NewID("wk"), "wk_") }
func requireStaleLineage(t *testing.T, err error) {
	t.Helper()
	var apiErr *contract.APIError
	if !errors.As(err, &apiErr) || apiErr.Code != contract.ErrStaleRevision {
		t.Fatalf("wanted stale lineage, got %v", err)
	}
}
func TestExecutorLegacyLineageHistoryUpgrade(t *testing.T) {
	for _, n := range []int{0, 3, 8} {
		t.Run(fmt.Sprint(n), func(t *testing.T) {
			s, reopen := lineageFixture(t)
			cur := executorInstance{Lineage: newLineage(), Counter: 5}
			for i := 0; i < n; i++ {
				cur.Retired = append(cur.Retired, newLineage())
			}
			original := append([]string(nil), cur.Retired...)
			if err := s.Update(func(tx *store.Tx) error { return tx.Put(bucketInstances, "executor", cur) }); err != nil {
				t.Fatal(err)
			}
			if err := s.Update(func(tx *store.Tx) error {
				return fenceInstance(tx, "executor", contract.ExecutorInstance{Lineage: cur.Lineage, Counter: 6})
			}); err != nil {
				t.Fatal(err)
			}
			var migrated executorInstance
			if err := s.View(func(tx *store.Tx) error {
				_, err := tx.Get(bucketInstances, "executor", &migrated)
				for _, id := range original {
					var yes bool
					if found, e := tx.Get(bucketRetiredInstances, "executor\x00"+id, &yes); e != nil || !found || !yes {
						t.Fatalf("missing exact old fence %s: %v", id, e)
					}
				}
				return err
			}); err != nil {
				t.Fatal(err)
			}
			if migrated.HistoryVersion != 1 || len(migrated.Retired) != 0 || migrated.RetiredCount != uint64(n) || migrated.HistoryIncomplete != (n == 8) {
				t.Fatalf("bad migration %+v", migrated)
			}
			next := contract.ExecutorInstance{Lineage: newLineage(), Counter: 1}
			err := s.Update(func(tx *store.Tx) error { return fenceInstance(tx, "executor", next) })
			if n == 8 {
				requireStaleLineage(t, err)
				var e *contract.APIError
				errors.As(err, &e)
				if e.Details["reason"] != "executor_history_incomplete" {
					t.Fatal(e)
				}
				if err := s.Update(func(tx *store.Tx) error {
					return fenceInstance(tx, "executor", contract.ExecutorInstance{Lineage: cur.Lineage, Counter: 7})
				}); err != nil {
					t.Fatal("current process cannot continue", err)
				}
			} else if err != nil {
				t.Fatal(err)
			}
			if err := s.Close(); err != nil {
				t.Fatal(err)
			}
			s = reopen()
			for _, id := range original {
				requireStaleLineage(t, s.Update(func(tx *store.Tx) error {
					return fenceInstance(tx, "executor", contract.ExecutorInstance{Lineage: id, Counter: 999})
				}))
			}
		})
	}
}
func TestExecutorLineageFenceRollbackAndRestart(t *testing.T) {
	s, reopen := lineageFixture(t)
	first := contract.ExecutorInstance{Lineage: newLineage(), Counter: 1}
	next := contract.ExecutorInstance{Lineage: newLineage(), Counter: 1}
	if err := s.Update(func(tx *store.Tx) error { return fenceInstance(tx, "executor", first) }); err != nil {
		t.Fatal(err)
	}
	abort := errors.New("abort after fence")
	if err := s.Update(func(tx *store.Tx) error {
		if err := fenceInstance(tx, "executor", next); err != nil {
			return err
		}
		return abort
	}); !errors.Is(err, abort) {
		t.Fatal(err)
	}
	if err := s.View(func(tx *store.Tx) error {
		var cur executorInstance
		_, err := tx.Get(bucketInstances, "executor", &cur)
		if cur.Lineage != first.Lineage || tx.GetRaw(bucketRetiredInstances, "executor\x00"+first.Lineage) != nil {
			t.Fatal("aborted replacement leaked")
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if err := s.Update(func(tx *store.Tx) error { return fenceInstance(tx, "executor", next) }); err != nil {
		t.Fatal(err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	s = reopen()
	requireStaleLineage(t, s.Update(func(tx *store.Tx) error { return fenceInstance(tx, "executor", first) }))
	// Another executor's exact retired identity is not this principal's fence.
	if err := s.Update(func(tx *store.Tx) error { return fenceInstance(tx, "other-executor", first) }); err != nil {
		t.Fatal(err)
	}
}
func TestExecutorCorruptLineageHistoryFailsWithoutMutation(t *testing.T) {
	for _, kind := range []string{"invalid-lineage", "duplicate", "too-many-legacy", "unknown-version", "mixed", "current-retired"} {
		t.Run(kind, func(t *testing.T) {
			s, _ := lineageFixture(t)
			cur := executorInstance{Lineage: newLineage(), Counter: 1}
			switch kind {
			case "invalid-lineage":
				cur.Retired = []string{"invalid"}
			case "duplicate":
				cur.Retired = []string{cur.Lineage}
			case "too-many-legacy":
				for i := 0; i < 9; i++ {
					cur.Retired = append(cur.Retired, newLineage())
				}
			case "unknown-version":
				cur.HistoryVersion = 2
			case "mixed":
				cur.HistoryVersion = 1
				cur.Retired = []string{newLineage()}
			case "current-retired":
				cur.HistoryVersion = 1
			}
			if err := s.Update(func(tx *store.Tx) error {
				if kind == "current-retired" {
					if err := tx.Put(bucketRetiredInstances, "executor\x00"+cur.Lineage, true); err != nil {
						return err
					}
				}
				return tx.Put(bucketInstances, "executor", cur)
			}); err != nil {
				t.Fatal(err)
			}
			var before []byte
			s.View(func(tx *store.Tx) error {
				before = append([]byte(nil), tx.GetRaw(bucketInstances, "executor")...)
				return nil
			})
			err := s.Update(func(tx *store.Tx) error {
				return fenceInstance(tx, "executor", contract.ExecutorInstance{Lineage: newLineage(), Counter: 1})
			})
			if !errors.Is(err, store.ErrIntegrity) {
				t.Fatal("corrupt history accepted", err)
			}
			if err := s.View(func(tx *store.Tx) error {
				if !bytes.Equal(before, tx.GetRaw(bucketInstances, "executor")) {
					t.Fatal("failed check changed history")
				}
				return nil
			}); err != nil {
				t.Fatal(err)
			}
		})
	}
}
