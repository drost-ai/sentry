package lifecyclecohort

import (
	"bytes"
	"context"
	"errors"
	"reflect"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/drost-ai/sentry/internal/catalog"
	"github.com/drost-ai/sentry/internal/catalog/pgcat"
	"github.com/drost-ai/sentry/internal/contract"
)

type imageRow struct {
	bucket     string
	key, value []byte
}

var imageBuckets = []string{rootBucket, cohortBucket, locationBucket, outcomeBucket, exceptionBucket, retirementBucket, sourceBucket, guardBucket}

func snapshot(t *testing.T, db catalog.Backend) []imageRow {
	t.Helper()
	var rows []imageRow
	if err := db.View(testContext, func(tx catalog.Tx) error {
		for _, bucket := range imageBuckets {
			if err := tx.Scan(bucket, catalog.ScanOptions{}, func(k, v []byte) error {
				rows = append(rows, imageRow{bucket, bytes.Clone(k), bytes.Clone(v)})
				return nil
			}); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	return rows
}

// This fixture copies the full prototype snapshot atomically, validates it
// before publication, and assigns a new incarnation. It is not a production
// backup tool or a claim about external evidence object restoration.
func restoreImage(db catalog.Backend, rows []imageRow, old *Repository) (*Repository, error) {
	fresh := &Repository{db: db, installation: old.installation, history: contract.NewEpoch()}
	err := db.Update(testContext, func(tx catalog.Tx) error {
		if raw, err := tx.Get(rootBucket, []byte("root")); err != nil {
			return err
		} else if raw != nil {
			return ErrConflict
		}
		for _, row := range rows {
			if err := tx.Put(row.bucket, row.key, row.value); err != nil {
				return err
			}
		}
		prior := &Repository{db: db, installation: old.installation, history: old.history}
		if err := prior.validate(tx); err != nil {
			return err
		}
		if err := putJSON(tx, rootBucket, "root", rootState{Version: 1, Installation: fresh.installation, History: fresh.history}); err != nil {
			return err
		}
		return fresh.validate(tx)
	})
	if err != nil {
		return nil, err
	}
	return fresh, nil
}
func TestSnapshotRestoreAndMalformedImageRollback(t *testing.T) {
	for _, kind := range []string{"bbolt", "postgresql"} {
		t.Run(kind, func(t *testing.T) {
			f := database(t, kind)
			r := repository(t, f.db)
			s := sampleSource()
			ms := members(6)
			seed(t, f.db, s, ms)
			id, err := r.Publish(testContext, s, ms, claimSource)
			if err != nil {
				t.Fatal(err)
			}
			g := ready()
			g.Protected = true
			setGuard(t, f.db, s, ms[1].Sequence, g)
			setGuard(t, f.db, s, ms[4].Sequence, g)
			if _, err := r.Retire(testContext, id, currentDecisions); err != nil {
				t.Fatal(err)
			}
			if err := r.Validate(testContext); err != nil {
				t.Fatal(err)
			}
			image := snapshot(t, f.db)
			var histories []string
			for i := 0; i < 2; i++ {
				dst := database(t, kind)
				restored, err := restoreImage(dst.db, image, r)
				if err != nil {
					t.Fatal(err)
				}
				histories = append(histories, restored.History())
				if restored.History() == r.History() {
					t.Fatal("restore reused incarnation")
				}
				stale := *restored
				stale.history = r.history
				if _, err := stale.Retire(testContext, id, currentDecisions); !errors.Is(err, ErrHistory) {
					t.Fatal("old history accepted", err)
				}
				for _, index := range []int{1, 4} {
					got, err := restored.Read(testContext, s.identity(ms[index].Sequence))
					if err != nil || !reflect.DeepEqual(got, ms[index]) {
						t.Fatal("restored exception changed", err)
					}
				}
				if err := restored.Validate(testContext); err != nil {
					t.Fatal(err)
				}
			}
			if histories[0] == histories[1] {
				t.Fatal("same backup reused a history")
			}
			bad := append([]imageRow(nil), image...)
			for i := range bad {
				if bad[i].bucket == exceptionBucket {
					bad[i].value = bytes.Clone(bad[i].value)
					bad[i].value[len(bad[i].value)-1] ^= 1
					break
				}
			}
			dst := database(t, kind)
			if _, err := restoreImage(dst.db, bad, r); !errors.Is(err, ErrInvalid) {
				t.Fatal("corrupt image published", err)
			}
			if len(snapshot(t, dst.db)) != 0 {
				t.Fatal("failed restore left partial rows")
			}
		})
	}
}
func TestPostgreSQLCommitAbortRetriesWholeCohort(t *testing.T) {
	f := database(t, "postgresql")
	r := repository(t, f.db)
	s := sampleSource()
	ms := members(4)
	seed(t, f.db, s, ms)
	id, err := r.Publish(testContext, s, ms, claimSource)
	if err != nil {
		t.Fatal(err)
	}
	admin, err := pgx.Connect(testContext, f.server.SuperDSN(f.database.Name))
	if err != nil {
		t.Fatal(err)
	}
	defer admin.Close(testContext)
	_, err = admin.Exec(testContext, `CREATE SEQUENCE cohort_test.fail_once;
 GRANT USAGE ON SEQUENCE cohort_test.fail_once TO sentry_runtime;
 CREATE FUNCTION cohort_test.cohort_abort_once() RETURNS trigger LANGUAGE plpgsql AS $$
 BEGIN
  IF NEW.bucket='prototype_cohort_retirements' AND nextval('cohort_test.fail_once')=1 THEN
   RAISE EXCEPTION 'cohort test commit abort' USING ERRCODE='40001';
  END IF;
  RETURN NEW;
 END $$;
 CREATE CONSTRAINT TRIGGER cohort_abort_once AFTER INSERT OR UPDATE ON cohort_test.catalog_entries
 DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION cohort_test.cohort_abort_once();`)
	if err != nil {
		t.Fatal(err)
	}
	calls := 0
	result, err := r.Retire(catalog.WithWriteLane(testContext, catalog.LaneRetention), id, func(tx catalog.Tx, s Source, ms []Member) ([]bool, error) {
		calls++
		return currentDecisions(tx, s, ms)
	})
	if err != nil || calls < 2 || result.Retired != 4 || !result.Complete {
		t.Fatal("commit retry did not recheck/publish once", calls, result, err)
	}
	if err := r.Validate(testContext); err != nil {
		t.Fatal(err)
	}
	if replay, err := r.Retire(testContext, id, currentDecisions); err != nil || replay != result {
		t.Fatal("retry changed result", err)
	}
}
func TestPostgreSQLLostOwnerCannotRetireCohort(t *testing.T) {
	f := database(t, "postgresql")
	r := repository(t, f.db)
	s := sampleSource()
	ms := members(3)
	seed(t, f.db, s, ms)
	id, err := r.Publish(testContext, s, ms, claimSource)
	if err != nil {
		t.Fatal(err)
	}
	admin, err := pgx.Connect(testContext, f.server.SuperDSN(f.database.Name))
	if err != nil {
		t.Fatal(err)
	}
	defer admin.Close(testContext)
	// Only the advisory-lock holder inside this fresh test database is killed.
	// No production connection or another test database is selected.
	rows, err := admin.Query(testContext, `SELECT pg_terminate_backend(pid) FROM pg_locks WHERE locktype='advisory' AND granted AND database=(SELECT oid FROM pg_database WHERE datname=current_database())`)
	if err != nil {
		t.Fatal(err)
	}
	killed := 0
	for rows.Next() {
		var yes bool
		if err := rows.Scan(&yes); err != nil {
			t.Fatal(err)
		}
		if yes {
			killed++
		}
	}
	rows.Close()
	if rows.Err() != nil || killed != 1 {
		t.Fatalf("test owner loss: killed=%d err=%v", killed, rows.Err())
	}
	var newer *pgcat.Backend
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		newer, err = pgcat.Open(testContext, pgcat.Options{DSN: f.database.RuntimeDSN, Schema: "cohort_test", Owner: "replacement", AllowInsecureLocal: true, ExperimentalWriterLanes: 3})
		if !errors.Is(err, catalog.ErrLocked) {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if err != nil {
		t.Fatal(err)
	}
	defer newer.Close()
	calls := 0
	if result, err := r.Retire(testContext, id, func(tx catalog.Tx, s Source, ms []Member) ([]bool, error) {
		calls++
		return currentDecisions(tx, s, ms)
	}); !errors.Is(err, catalog.ErrFenced) || result != (Result{}) || calls != 0 {
		t.Fatal("stale owner reached retirement", calls, result, err)
	}
	current, err := Initialize(context.Background(), newer, s.Installation, r.History())
	if err != nil {
		t.Fatal(err)
	}
	if err := current.Validate(testContext); err != nil {
		t.Fatal("stale owner changed state", err)
	}
	if result, err := current.Retire(testContext, id, currentDecisions); err != nil || result.Retired != 3 {
		t.Fatal("replacement cannot retire", result, err)
	}
}
