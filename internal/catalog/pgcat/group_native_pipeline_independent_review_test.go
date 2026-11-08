package pgcat

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/drost-ai/sentry/internal/catalog"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

type reviewNativePipelineTx struct {
	pgx.Tx
	mode   string
	fault  error
	cancel context.CancelFunc
	sent   chan uint32
	batch  *reviewNativePipelineResults
}

func (t *reviewNativePipelineTx) SendBatch(ctx context.Context, input *pgx.Batch) pgx.BatchResults {
	b := &pgx.Batch{}
	for i, q := range input.QueuedQueries {
		if i == 1 && t.mode == "late_sql" {
			// Volatile expression prevents preparation-time constant folding: the
			// actual first SELECT succeeds before this execution returns 22012.
			b.Queue("SELECT 'late'::bytea AS key,(1/(random()*0)::int)::text::bytea AS value")
		} else if i == 1 && t.mode == "cancel_after_first" {
			b.Queue("SELECT 'late'::bytea AS key,''::bytea AS value FROM pg_sleep(10)")
		} else {
			b.Queue(q.SQL, q.Arguments...)
		}
	}
	t.batch = &reviewNativePipelineResults{BatchResults: t.Tx.SendBatch(ctx, b), owner: t, queued: len(input.QueuedQueries)}
	if t.sent != nil {
		t.sent <- t.Tx.Conn().PgConn().PID()
	}
	return t.batch
}

type reviewNativePipelineResults struct {
	pgx.BatchResults
	owner                                      *reviewNativePipelineTx
	queued, queries, scans, closedRows, closes int
}

func (r *reviewNativePipelineResults) Query() (pgx.Rows, error) {
	r.queries++
	rows, err := r.BatchResults.Query()
	if rows != nil {
		rows = &reviewNativePipelineRows{Rows: rows, batch: r, index: r.queries}
	}
	return rows, err
}
func (r *reviewNativePipelineResults) Close() error {
	r.closes++
	err := r.BatchResults.Close()
	if err == nil && r.owner.mode == "close_failure" {
		return r.owner.fault
	}
	return err
}

type reviewNativePipelineRows struct {
	pgx.Rows
	batch  *reviewNativePipelineResults
	index  int
	closed bool
}

func (r *reviewNativePipelineRows) Scan(dest ...any) error {
	if r.index == 2 && r.batch.owner.mode == "late_scan" {
		return r.batch.owner.fault
	}
	err := r.Rows.Scan(dest...)
	if err == nil {
		r.batch.scans++
	}
	return err
}
func (r *reviewNativePipelineRows) Close() {
	if !r.closed {
		r.closed = true
		r.batch.closedRows++
	}
	r.Rows.Close()
}

func reviewNativePipelineFixture(t *testing.T) *Backend {
	t.Helper()
	_, db := setup(t)
	b := open(t, db)
	t.Cleanup(func() { b.Close() })
	if err := b.Update(ctx, func(raw catalog.Tx) error {
		g := raw.(catalog.GroupTx)
		if err := g.PrepareGroupSlots(2); err != nil {
			return err
		}
		for _, id := range []string{"pipeline_a", "pipeline_b"} {
			if err := g.CreateGroup(id); err != nil {
				return err
			}
			if err := g.PutGroup(id, "records", []byte("key/"+id), []byte("actual "+id)); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	return b
}
func TestReviewNativePipelineLateFailuresCloseAndRemainSticky(t *testing.T) {
	for _, mode := range []string{"success", "late_sql", "late_scan", "close_failure", "cancel_after_first"} {
		t.Run(mode, func(t *testing.T) {
			b := reviewNativePipelineFixture(t)
			fault := errors.New("independent pipeline boundary fault")
			callCtx, cancel := context.WithCancel(t.Context())
			defer cancel()
			var sent chan uint32
			var observed chan error
			if mode == "cancel_after_first" {
				observer, err := pgx.ConnectConfig(t.Context(), b.pool.Config().ConnConfig.Copy())
				if err != nil {
					t.Fatal(err)
				}
				defer observer.Close(context.Background())
				sent = make(chan uint32, 1)
				observed = make(chan error, 1)
				go func() {
					bounded, stop := context.WithTimeout(t.Context(), 5*time.Second)
					defer stop()
					var pid uint32
					select {
					case pid = <-sent:
					case <-bounded.Done():
						cancel()
						observed <- bounded.Err()
						return
					}
					for {
						var wait string
						err := observer.QueryRow(bounded, "SELECT coalesce(wait_event,'') FROM pg_stat_activity WHERE pid=$1", pid).Scan(&wait)
						if err != nil {
							cancel()
							observed <- err
							return
						}
						if wait == "PgSleep" {
							cancel()
							observed <- nil
							return
						}
						select {
						case <-bounded.Done():
							cancel()
							observed <- bounded.Err()
							return
						case <-time.After(time.Millisecond):
						}
					}
				}()
			}
			var wrapped *reviewNativePipelineTx
			var callErr error
			run := b.Update
			if mode == "cancel_after_first" {
				run = b.View
			}
			err := run(callCtx, func(raw catalog.Tx) error {
				tx := raw.(*ptx)
				if mode != "cancel_after_first" {
					if err := raw.Put("review_pipeline", []byte(mode), []byte("must commit only for success")); err != nil {
						return err
					}
				}
				wrapped = &reviewNativePipelineTx{Tx: tx.tx, mode: mode, fault: fault, cancel: cancel, sent: sent}
				tx.tx = wrapped
				got, err := tx.GetGroupsMany("records", map[string][][]byte{"pipeline_a": {[]byte("key/pipeline_a")}, "pipeline_b": {[]byte("key/pipeline_b")}})
				callErr = err
				if wrapped.batch == nil || wrapped.batch.queued != 2 {
					t.Error("fixture did not send two actual indexed reads")
				}
				if wrapped.batch != nil && wrapped.batch.closes != 1 {
					t.Error("batch was not closed before helper returned", wrapped.batch.closes)
				}
				if wrapped.Tx.Conn().PgConn().IsBusy() {
					t.Error("helper returned before connection resynchronization")
				}
				if mode == "success" {
					if err != nil || len(got.Values) != 2 {
						t.Error("successful batch lost values", got, err)
					}
					// Connection reuse is in the SAME SQL transaction, before View/Update ends.
					v, err := raw.Get("records", []byte("ordinary_absent"))
					if err != nil || v != nil {
						t.Error("same-transaction ordinary query could not follow completed batch", v, err)
					}
				} else {
					if err == nil || len(got.Values) != 0 {
						t.Error("failed public batch exposed earlier positive results", got, err)
					}
					if mode == "close_failure" || mode == "late_scan" {
						if !errors.Is(err, fault) {
							t.Error("boundary failure hidden", err)
						}
						var one int
						if err := wrapped.Tx.QueryRow(ctx, "SELECT 1").Scan(&one); err != nil || one != 1 {
							t.Error("drained failure left otherwise valid transaction unusable", one, err)
						}
					}
					if mode == "late_sql" {
						var pe *pgconn.PgError
						if !errors.As(err, &pe) || pe.Code != "22012" || wrapped.batch.scans != 1 {
							t.Error("not a genuine late execution failure after first actual row", wrapped.batch.scans, err)
						}
					}
					if mode == "cancel_after_first" {
						if !errors.Is(err, context.Canceled) {
							t.Error("mid-batch cancellation misclassified", wrapped.batch.scans, err)
						}
					}
				}
				return nil // ignored method errors must still abort the outer transaction
			})
			if observed != nil {
				if err := <-observed; err != nil {
					t.Fatal("did not observe an actually executing later batch query before cancellation", err)
				}
			}
			if mode == "success" {
				if err != nil {
					t.Fatal(err)
				}
			} else if err == nil {
				t.Error("ignored pipeline failure reported successful transaction", callErr)
			}
			if mode == "close_failure" || mode == "late_scan" {
				if !errors.Is(err, fault) {
					t.Error("outer transaction lost sticky boundary failure", err)
				}
			}
			if mode == "cancel_after_first" && !errors.Is(err, context.Canceled) {
				t.Error("outer View lost cancellation", err)
			}
			if err := b.View(ctx, func(raw catalog.Tx) error {
				marker, err := raw.Get("review_pipeline", []byte(mode))
				if err != nil {
					return err
				}
				if (mode == "success") != (marker != nil) {
					t.Error("ignored batch failure committed unrelated writer state", mode, marker != nil)
				}
				got, err := raw.(catalog.MultiGroupBatchReader).GetGroupsMany("records", map[string][][]byte{"pipeline_a": {[]byte("key/pipeline_a")}, "pipeline_b": {[]byte("key/pipeline_b")}})
				if err != nil {
					return err
				}
				for _, id := range []string{"pipeline_a", "pipeline_b"} {
					if got.Values["key/"+id].Group != id {
						return fmt.Errorf("native key was labelled with wrong requested group: %s", id)
					}
					if string(got.Values["key/"+id].Value) != "actual "+id {
						return fmt.Errorf("later connection reuse changed %s", id)
					}
				}
				return nil
			}); err != nil {
				t.Fatal("fresh transaction after batch failure could not read exact native bytes", err)
			}
		})
	}
}
