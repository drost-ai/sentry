package store

import (
	"context"
	"errors"
	"net/url"
	"sync/atomic"
	"testing"
	"time"

	"github.com/drost-ai/sentry/internal/catalog"
	"github.com/drost-ai/sentry/internal/catalog/writerdiag"
	"github.com/jackc/pgx/v5"
)

func addNativeDropFixture(t *testing.T, s *Store) {
	t.Helper()
	if err := s.Update(func(tx *Tx) error {
		if err := tx.CreateCatalogGroup("drop_a"); err != nil {
			return err
		}
		end, err := tx.RouteGroup("drop_a", "sensor_index")
		if err != nil {
			return err
		}
		defer end()
		return tx.PutRaw("sensor_index", "a", []byte("actual A"))
	}); err != nil {
		t.Fatal(err)
	}
}

func TestPostgresNativeCollectionRechecksHistoryAfterReaderDrain(t *testing.T) {
	s := scopedStore(t)
	if !s.scopedPhysical {
		t.Skip("PostgreSQL scoped effect history fence")
	}
	entered, release := make(chan catalog.GroupState, 1), make(chan struct{})
	readerDone := make(chan error, 1)
	endReader := closeOnce(release)
	defer endReader()
	go func() {
		readerDone <- s.View(func(tx *Tx) error {
			g, err := tx.nativeGroups()
			if err != nil {
				return err
			}
			state, _, err := g.GroupState("reader_scope")
			if err != nil {
				return err
			}
			if _, err := g.GetGroup(state.ID, "sensor_index", []byte("key")); err != nil {
				return err
			}
			entered <- state
			<-release
			return nil
		})
	}()
	state := <-entered
	if err := s.Update(func(tx *Tx) error { return tx.RetireCatalogGroup(state.ID) }); err != nil {
		t.Fatal(err)
	}
	dropped := make(chan error, 1)
	go func() {
		dropped <- s.PhysicalGroupDrop(t.Context(), state.ID, func(tx *Tx) error { return tx.PutRaw("meta", "history-effect", []byte("wrong")) })
	}()
	waitNativeClosing(t, &s.nativeReaders, nativeResource{state.ID, state.Slot, state.Generation})
	if err := s.Update(func(tx *Tx) error {
		_, err := tx.BeginRestoreGeneration(RestorePoint{RestoreID: "rs_scopedhistorychange"})
		return err
	}); err != nil {
		t.Fatal(err)
	}
	endReader()
	if err := <-readerDone; err != nil {
		t.Fatal(err)
	}
	if err := <-dropped; !errors.Is(err, catalog.ErrGroupChanged) {
		t.Fatal("discarded-history collector reached physical effect", err)
	}
	if err := s.View(func(tx *Tx) error {
		g, err := tx.nativeGroups()
		if err != nil {
			return err
		}
		_, found, err := g.GroupState(state.ID)
		if !found || tx.GetRaw("meta", "history-effect") != nil {
			t.Error("stale history changed data or progress")
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
}

func TestNativePhysicalScopePreservesUnrelatedReaderAndBackendFallback(t *testing.T) {
	testNativePhysicalUnrelatedReader(t, scopedStore(t))
}

func TestPostgresNativePhysicalScopeWithGenericPlans(t *testing.T) {
	e := newEnv(t)
	if e.runtimeDSN == "" {
		t.Skip("PostgreSQL generic-plan lock qualification")
	}
	u, err := url.Parse(e.runtimeDSN)
	if err != nil {
		t.Fatal("invalid fixture connection URL")
	}
	q := u.Query()
	q.Set("options", "-cplan_cache_mode=force_generic_plan")
	u.RawQuery = q.Encode()
	e.runtimeDSN = u.String()
	s, _ := scopedStoreUsingEnv(t, e)
	testNativePhysicalUnrelatedReader(t, s)
}

func testNativePhysicalUnrelatedReader(t *testing.T, s *Store) {
	t.Helper()
	addNativeDropFixture(t, s)
	entered, release := make(chan struct{}), make(chan struct{})
	done := make(chan error, 1)
	go func() {
		done <- s.View(func(tx *Tx) error {
			g, err := tx.nativeGroups()
			if err != nil {
				return err
			}
			value, err := g.GetGroup("reader_scope", "sensor_index", []byte("key"))
			if err != nil {
				return err
			}
			if string(value) != "actual snapshot bytes" {
				t.Error("fixture reader has wrong value")
			}
			close(entered)
			<-release
			value, err = g.GetGroup("reader_scope", "sensor_index", []byte("key"))
			if err == nil && string(value) != "actual snapshot bytes" {
				t.Error("unrelated collection changed old snapshot")
			}
			return err
		})
	}()
	<-entered
	if err := s.Update(func(tx *Tx) error { return tx.RetireCatalogGroup("drop_a") }); err != nil {
		t.Fatal(err)
	}
	bounded, cancel := context.WithTimeout(t.Context(), time.Second)
	err := s.PhysicalGroupDrop(bounded, "drop_a", func(tx *Tx) error { return tx.PutRaw("meta", "physical-progress", []byte("done")) })
	cancel()
	if s.scopedPhysical {
		if err != nil {
			t.Error("PostgreSQL collection waited for an unrelated reader", err)
		}
	} else {
		// The conservative gate still excludes the physical effect, but its
		// own shorter drain budget yields a no-effect retry before this parent
		// deadline. An unrelated reader must not stop all new Store traffic.
		if !errors.Is(err, ErrPayloadScopeBusy) {
			t.Error("bbolt bypassed conservative mmap/snapshot gate", err)
		}
		if err := s.View(func(tx *Tx) error {
			if tx.GetRaw("meta", "physical-progress") != nil {
				t.Error("timed-out drain published physical progress")
			}
			return nil
		}); err != nil {
			t.Fatal(err)
		}
	}
	close(release)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if err := s.PhysicalGroupDrop(t.Context(), "drop_a", func(*Tx) error { return nil }); err != nil {
		t.Fatal(err)
	}
}

type nativeReplyFaultBackend struct {
	catalog.Backend
	armed    atomic.Bool
	rollback bool
	fault    error
}

func (b *nativeReplyFaultBackend) Update(ctx context.Context, fn func(catalog.Tx) error) error {
	if writerdiag.ClassOf(ctx) != writerdiag.ClassGroupPhysical || !b.armed.CompareAndSwap(true, false) {
		return b.Backend.Update(ctx, fn)
	}
	if b.rollback {
		return b.Backend.Update(ctx, func(tx catalog.Tx) error {
			if err := fn(tx); err != nil {
				return err
			}
			return b.fault // actual TRUNCATE and progress writes are rolled back
		})
	}
	err := b.Backend.Update(ctx, fn)
	if err == nil {
		return b.fault
	} // actual committed transaction, reply lost
	return err
}

func TestPostgresNativeCollectionFencesRealUnknownCommitAndRetries(t *testing.T) {
	for _, rollback := range []bool{false, true} {
		t.Run(map[bool]string{false: "committed_reply_lost", true: "rollback_after_effect"}[rollback], func(t *testing.T) {
			s, e := scopedStoreEnv(t)
			if !s.scopedPhysical {
				t.Skip("PostgreSQL scoped physical path; bbolt retains its global gate")
			}
			addNativeDropFixture(t, s)
			fault := errors.New("injected physical commit outcome unavailable")
			wrapped := &nativeReplyFaultBackend{Backend: s.db, rollback: rollback, fault: fault}
			s.db = wrapped // before the old reader starts; owned backend factory remains installed
			entered, proceed := make(chan catalog.GroupState, 1), make(chan struct{})
			done := make(chan error, 1)
			attempts := 0
			var refusal error
			go func() {
				done <- s.View(func(tx *Tx) error {
					attempts++
					g, err := tx.nativeGroups()
					if err != nil {
						return err
					}
					state, _, err := g.GroupState("drop_a")
					if err != nil {
						return err
					}
					if attempts > 1 {
						// Started over on a fresh snapshot, which sees the
						// group retired: nothing may be read from it.
						if tx.GetRaw("sensor_index", "a") != nil {
							t.Error("the fresh snapshot read the fenced slot")
						}
						return nil
					}
					entered <- state
					<-proceed
					if tx.GetRaw("sensor_index", "a") != nil {
						t.Error("ambiguous physical effect returned native data")
					}
					refusal = tx.err
					return nil
				})
			}()
			state := <-entered
			if err := s.Update(func(tx *Tx) error { return tx.RetireCatalogGroup("drop_a") }); err != nil {
				t.Fatal(err)
			}
			wrapped.armed.Store(true)
			err := s.PhysicalGroupDrop(t.Context(), "drop_a", func(tx *Tx) error { return tx.PutRaw("meta", "physical-progress", []byte("done")) })
			if !errors.Is(err, fault) {
				t.Error("fault did not reach caller", err)
			}
			// Independent SQL observes the ACTUAL database outcome, not a boolean
			// standing in for a commit. It is test-only and never serves evidence.
			conn, err := pgx.Connect(t.Context(), e.runtimeDSN)
			if err != nil {
				t.Fatal(err)
			}
			var remaining int
			err = conn.QueryRow(t.Context(), "SELECT count(*) FROM "+pgSchema+".catalog_group_entries WHERE slot=$1 AND bucket='sensor_index' AND key=$2", state.Slot, []byte("a")).Scan(&remaining)
			conn.Close(context.Background())
			if err != nil {
				t.Fatal(err)
			}
			if rollback && remaining != 1 || !rollback && remaining != 0 {
				t.Error("wrong independent physical outcome", remaining, rollback)
			}
			close(proceed)
			// The old snapshot is refused (sticky, whatever fn returns), and
			// View answers from a fresh snapshot instead.
			if err := <-done; err != nil || !errors.Is(refusal, errNativeSnapshotExpired) || attempts != 2 {
				t.Error("old snapshot escaped unknown-outcome fence", refusal, err, attempts)
			}
			if err := s.PhysicalGroupDrop(t.Context(), "drop_a", func(tx *Tx) error { return tx.PutRaw("meta", "physical-progress", []byte("recovered")) }); err != nil {
				t.Fatal("cleanup retry failed", err)
			}
			if err := s.View(func(tx *Tx) error {
				if string(tx.GetRaw("meta", "physical-progress")) != "recovered" {
					t.Error("missing-header retry lost progress callback")
				}
				return nil
			}); err != nil {
				t.Fatal(err)
			}
			s.nativeReaders.mu.Lock()
			n := len(s.nativeReaders.fences)
			s.nativeReaders.mu.Unlock()
			if n != 1 {
				t.Error("recovery duplicated or lost a fence", n)
			}
		})
	}
}
