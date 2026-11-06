package detect

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/drost-ai/sentry/internal/catalog/pgcat"
	"github.com/drost-ai/sentry/internal/contract"
	"github.com/drost-ai/sentry/internal/pgtest"
	"github.com/drost-ai/sentry/internal/seal"
	"github.com/drost-ai/sentry/internal/store"
	"github.com/jackc/pgx/v5"
)

// These fixtures exercise the journal consumer with stored projections. Ingest
// and archival integration remain covered by the live suites; no worker runs
// concurrently unless a test explicitly installs a PostgreSQL retry probe.
type batchEnv struct {
	st          *store.Store
	d           *Detector
	db          *pgtest.Database
	escalations int
}

func newBatchEnv(t *testing.T) *batchEnv {
	t.Helper()
	root := t.TempDir()
	key := filepath.Join(root, "key")
	if _, err := seal.GenerateKeyFile(key, "test"); err != nil {
		t.Fatal(err)
	}
	opts := store.Options{Dir: filepath.Join(root, "state"), KeyFile: key, Installation: "detector-batch", ProtectedConsumers: []string{CheckpointName}}
	e := &batchEnv{}
	if os.Getenv("SENTRY_TEST_CATALOG") == "postgresql" {
		e.db = pgtest.Shared(t).NewDatabase(t)
		if _, err := pgcat.Migrate(context.Background(), pgcat.MigrateOptions{OwnerDSN: e.db.OwnerDSN, Schema: "detect_batch", RuntimeRole: "sentry_runtime", AllowInsecureLocal: true}); err != nil {
			t.Fatal(err)
		}
		backend, err := pgcat.Open(context.Background(), pgcat.Options{DSN: e.db.RuntimeDSN, Schema: "detect_batch", AllowInsecureLocal: true, ExperimentalWriterLanes: pgtest.WriterLanes()})
		if err != nil {
			t.Fatal(err)
		}
		opts.Catalog = backend
	}
	st, err := store.Open(opts)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := st.Close(); err != nil {
			t.Error(err)
		}
	})
	e.st = st
	e.d = New(st, nil)
	e.d.OnEscalation = func(contract.EscalationEventData) { e.escalations++ }
	return e
}
func (e *batchEnv) write(t *testing.T, fn func(*store.Tx) error) {
	t.Helper()
	if err := e.st.Update(fn); err != nil {
		t.Fatal(err)
	}
}
func (e *batchEnv) checkpoint(t *testing.T) uint64 {
	t.Helper()
	var cp uint64
	if err := e.st.View(func(tx *store.Tx) error { cp = tx.Checkpoint(CheckpointName); return nil }); err != nil {
		t.Fatal(err)
	}
	return cp
}
func batchID(i int) string {
	return (contract.EvidenceIdentity{Installation: "detector-batch", Target: "demo-web", Producer: "sensor-batch", Epoch: "batchtest0001", Sequence: uint64(i + 1)}).EvidenceID()
}
func batchObservation(tx *store.Tx, i int, emit bool) (uint64, error) {
	id := batchID(i)
	at := time.Now()
	obs := contract.SensorObservation{EvidenceID: id, Target: "demo-web", Kind: contract.SensorProcessExec, Times: contract.SensorTimes{OccurredAt: &at, ObservedAt: at, SealedAt: at}, Workload: &contract.WorkloadRef{PodUID: fmt.Sprintf("pod-%d", i), Namespace: "app", Attribution: contract.AttributionMetadata}, Process: &contract.ProcessSummary{ExecID: fmt.Sprintf("exec-%d", i), Binary: "/bin/sh", BinaryName: "sh", Acquisition: contract.AcquireKernelEvent}}
	obs.Durability.Archive = contract.ArchiveCommitted
	if err := tx.Put("sensor_observations", id, obs); err != nil {
		return 0, err
	}
	if !emit {
		return 0, nil
	}
	data, _ := json.Marshal(contract.SensorEventData{Kind: contract.SensorProcessExec})
	ev, err := tx.AppendEvent(contract.Event{Type: contract.EventSensorRecorded, Target: "demo-web", Subject: contract.Subject{Kind: "evidence", ID: id}, Data: data})
	return ev.Sequence, err
}
func batchCustody(tx *store.Tx, i int) (uint64, error) {
	kind := contract.EventSensorCustody
	if i%2 == 0 {
		kind = contract.EventCustodyChanged
	}
	ev, err := tx.AppendEvent(contract.Event{Type: kind, Target: "demo-web", Subject: contract.Subject{Kind: "evidence", ID: batchID(i)}})
	return ev.Sequence, err
}
func batchIncident(tx *store.Tx, i int) error {
	id := batchID(i)
	inc := incidentState{IncidentID: fmt.Sprintf("incident-%d", i), Target: "demo-web", Evidence: []string{id}, Archive: contract.ArchivePending, Revision: 1, Envelope: 1}
	if err := tx.Put(bucketHead, inc.IncidentID, inc); err != nil {
		return err
	}
	return tx.PutRaw(bucketByEvidence, id, []byte(inc.IncidentID))
}

func TestDetectorCustodyBurstDoesNotStarveFollowingObservation(t *testing.T) {
	e := newBatchEnv(t)
	e.write(t, func(tx *store.Tx) error {
		for i := 0; i < 400; i++ {
			if _, err := batchCustody(tx, i); err != nil {
				return err
			}
		}
		_, err := batchObservation(tx, 900, true)
		return err
	})
	head := e.st.JournalHead()
	if n, err := e.d.ProcessAvailable(); err != nil || n != int(head) || e.checkpoint(t) != head || e.escalations != 1 {
		t.Fatalf("burst did not reach observation: progress=%d head=%d cp=%d escalations=%d err=%v", n, head, e.checkpoint(t), e.escalations, err)
	}
	// Even a page containing only cheap notifications has a finite bound.
	head = e.st.JournalHead()
	e.write(t, func(tx *store.Tx) error {
		if err := tx.SetCheckpoint(CheckpointName, head); err != nil {
			return err
		}
		for i := 1000; i < 1700; i++ {
			if _, err := batchCustody(tx, i); err != nil {
				return err
			}
		}
		return nil
	})
	before := e.checkpoint(t)
	if n, err := e.d.ProcessAvailable(); err != nil || n != eventBatchSize || e.checkpoint(t) != before+eventBatchSize {
		t.Fatalf("unbounded custody page: n=%d cp=%d err=%v", n, e.checkpoint(t), err)
	}
}

func TestDetectorPayloadBudgetStopsBeforeUnpreparedObservation(t *testing.T) {
	e := newBatchEnv(t)
	var final uint64
	var original []byte
	e.write(t, func(tx *store.Tx) error {
		for i := 0; i < 65; i++ {
			seq, err := batchObservation(tx, i, true)
			if err != nil {
				return err
			}
			final = seq
		}
		original = append([]byte(nil), tx.GetRaw("sensor_observations", batchID(64))...)
		return tx.PutRaw("sensor_observations", batchID(64), []byte("{"))
	})
	if n, err := e.d.ProcessAvailable(); err != nil || n != int(final-1) || e.escalations != 64 {
		t.Fatalf("prepared more than 64 observations: n=%d escalations=%d err=%v", n, e.escalations, err)
	}
	if e.checkpoint(t) != final-1 {
		t.Fatal("checkpoint passed unprepared record")
	}
	if n, err := e.d.ProcessAvailable(); err == nil || n != 0 || e.checkpoint(t) != final-1 {
		t.Fatalf("bad input advanced checkpoint: n=%d err=%v", n, err)
	}
	e.write(t, func(tx *store.Tx) error { return tx.PutRaw("sensor_observations", batchID(64), original) })
	if _, err := e.d.ProcessAvailable(); err != nil || e.escalations != 65 {
		t.Fatalf("retry failed: escalations=%d err=%v", e.escalations, err)
	}
}

func TestDetectorLinkedCustodyKeepsEffectBudgetAndContiguousCheckpoint(t *testing.T) {
	e := newBatchEnv(t)
	var stop uint64
	e.write(t, func(tx *store.Tx) error {
		for i := 0; i < 65; i++ {
			if _, err := batchObservation(tx, i, false); err != nil {
				return err
			}
			if err := batchIncident(tx, i); err != nil {
				return err
			}
			seq, err := batchCustody(tx, i)
			if err != nil {
				return err
			}
			stop = seq
		}
		return nil
	})
	if n, err := e.d.ProcessAvailable(); err != nil || n != int(stop-1) || e.checkpoint(t) != stop-1 {
		t.Fatalf("effect budget: n=%d cp=%d stop=%d err=%v", n, e.checkpoint(t), stop, err)
	}
	check := func(lastCommitted bool) {
		t.Helper()
		if err := e.st.View(func(tx *store.Tx) error {
			for i := 0; i < 65; i++ {
				var inc incidentState
				if _, err := tx.Get(bucketHead, fmt.Sprintf("incident-%d", i), &inc); err != nil {
					return err
				}
				want := contract.ArchiveCommitted
				if i == 64 && !lastCommitted {
					want = contract.ArchivePending
				}
				if inc.Archive != want {
					t.Fatalf("incident %d archive=%s want=%s", i, inc.Archive, want)
				}
			}
			return nil
		}); err != nil {
			t.Fatal(err)
		}
	}
	check(false)
	if _, err := e.d.ProcessAvailable(); err != nil {
		t.Fatal(err)
	}
	check(true)
	if e.escalations != 0 {
		t.Fatal("custody changes created new escalations")
	}
}

func TestDetectorBudgetSeesLinksCreatedEarlierInSameBatch(t *testing.T) {
	e := newBatchEnv(t)
	var custodySeq uint64
	e.write(t, func(tx *store.Tx) error {
		for i := 0; i < 64; i++ {
			if _, err := batchObservation(tx, i, true); err != nil {
				return err
			}
		}
		var err error
		custodySeq, err = batchCustody(tx, 0)
		return err
	})
	if _, err := e.d.ProcessAvailable(); err != nil {
		t.Fatal(err)
	}
	if e.escalations != 64 || e.checkpoint(t) != custodySeq-1 {
		t.Fatalf("same-transaction link ignored: cp=%d custody=%d escalations=%d", e.checkpoint(t), custodySeq, e.escalations)
	}
	if _, err := e.d.ProcessAvailable(); err != nil || e.checkpoint(t) < custodySeq || e.escalations != 64 {
		t.Fatalf("remaining custody: cp=%d err=%v", e.checkpoint(t), err)
	}
}

func TestDetectorBudgetFailureRollsBackConsequencesAndCheckpoint(t *testing.T) {
	e := newBatchEnv(t)
	e.write(t, func(tx *store.Tx) error {
		if _, err := batchObservation(tx, 1, true); err != nil {
			return err
		}
		if err := tx.PutRaw(bucketByEvidence, batchID(2), []byte("broken")); err != nil {
			return err
		}
		if err := tx.PutRaw(bucketHead, "broken", []byte("{")); err != nil {
			return err
		}
		_, err := batchCustody(tx, 2)
		return err
	})
	if n, err := e.d.ProcessAvailable(); err == nil || n != 0 || e.checkpoint(t) != 0 || e.escalations != 0 {
		t.Fatalf("aborted consequences escaped: n=%d cp=%d escalations=%d err=%v", n, e.checkpoint(t), e.escalations, err)
	}
	e.write(t, func(tx *store.Tx) error {
		if len(tx.GetRaw(bucketByEvidence, batchID(1))) != 0 {
			t.Fatal("aborted incident link committed")
		}
		return tx.Delete(bucketByEvidence, batchID(2))
	})
	if _, err := e.d.ProcessAvailable(); err != nil || e.escalations != 1 {
		t.Fatalf("repair/retry: escalations=%d err=%v", e.escalations, err)
	}
}

func TestDetectorRetryRecomputesBudgetFromCurrentIncidentLinks(t *testing.T) {
	e := newBatchEnv(t)
	if e.db == nil {
		t.Skip("real PostgreSQL commit retry")
	}
	e.write(t, func(tx *store.Tx) error {
		if _, err := batchObservation(tx, 1000, true); err != nil {
			return err
		}
		for i := 0; i < 100; i++ {
			if _, err := batchCustody(tx, i); err != nil {
				return err
			}
		}
		return nil
	})
	// First attempt sees no links and reaches the end. Between attempts the
	// fixture publishes links; the retry must recompute a smaller prefix and
	// must not publish the first attempt's escalation callback a second time.
	probe := e.db.FailCommitOnce(t, "detect_batch", "checkpoints", []byte(CheckpointName), func(ctx context.Context, c *pgx.Conn) error {
		for i := 0; i < 100; i++ {
			_, err := c.Exec(ctx, "INSERT INTO detect_batch.catalog_entries(bucket,key,value) VALUES ($1,$2,$3)", bucketByEvidence, []byte(batchID(i)), []byte(fmt.Sprintf("other-%d", i)))
			if err != nil {
				return err
			}
		}
		return nil
	})
	n, err := e.d.ProcessAvailable()
	probe.Wait(t)
	if err != nil || n != 64 || e.checkpoint(t) != 64 || e.escalations != 1 {
		t.Fatalf("retry reused stale budget/result: n=%d cp=%d escalations=%d err=%v", n, e.checkpoint(t), e.escalations, err)
	}
	if _, err := e.d.ProcessAvailable(); err != nil || e.escalations != 1 {
		t.Fatalf("continuation duplicated escalation: %d %v", e.escalations, err)
	}
}

func TestDetectorRetryDoesNotKeepAbortedShortPrefix(t *testing.T) {
	e := newBatchEnv(t)
	if e.db == nil {
		t.Skip("real PostgreSQL commit retry")
	}
	e.write(t, func(tx *store.Tx) error {
		if _, err := batchObservation(tx, 1000, true); err != nil {
			return err
		}
		for i := 0; i < 100; i++ {
			if err := tx.PutRaw(bucketByEvidence, batchID(i), []byte(fmt.Sprintf("other-%d", i))); err != nil {
				return err
			}
			if _, err := batchCustody(tx, i); err != nil {
				return err
			}
		}
		return nil
	})
	head := e.st.JournalHead()
	probe := e.db.FailCommitOnce(t, "detect_batch", "checkpoints", []byte(CheckpointName), func(ctx context.Context, c *pgx.Conn) error {
		_, err := c.Exec(ctx, "DELETE FROM detect_batch.catalog_entries WHERE bucket=$1", bucketByEvidence)
		return err
	})
	n, err := e.d.ProcessAvailable()
	probe.Wait(t)
	if err != nil || n != int(head) || e.checkpoint(t) != head || e.escalations != 1 {
		t.Fatalf("retry kept aborted short prefix: n=%d head=%d cp=%d escalations=%d err=%v", n, head, e.checkpoint(t), e.escalations, err)
	}
}

func TestDetectorCustodyFramesNeverPartiallyAdvanceCheckpoint(t *testing.T) {
	e := newBatchEnv(t)
	e.write(t, func(tx *store.Tx) error {
		for i := 0; i < 96; i++ {
			if _, err := batchObservation(tx, i, false); err != nil {
				return err
			}
			if err := batchIncident(tx, i); err != nil {
				return err
			}
		}
		for offset := 0; offset < 96; offset += 16 {
			data := contract.SensorCustodyBatchData{Format: contract.FormatSensorCustodyBatch, GroupID: "eg_0000000000000001", BatchKey: "fixture"}
			for i := offset; i < offset+16; i++ {
				data.Changes = append(data.Changes, contract.CustodyEventData{EvidenceID: batchID(i)})
			}
			raw, _ := json.Marshal(data)
			if _, err := tx.AppendEvent(contract.Event{Type: contract.EventSensorCustodyBatch, Target: "demo-web", Subject: contract.Subject{Kind: "evidence_group", ID: data.GroupID}, Data: raw}); err != nil {
				return err
			}
		}
		return nil
	})
	target := e.st.JournalHead()
	for i := 0; i < 10 && e.checkpoint(t) < target; i++ {
		if _, err := e.d.ProcessAvailable(); err != nil {
			t.Fatal(err)
		}
	}
	if e.checkpoint(t) < target {
		t.Fatal("consumer stuck repeating a frame", e.checkpoint(t), target)
	}
	if err := e.st.View(func(tx *store.Tx) error {
		for i := 0; i < 96; i++ {
			var inc incidentState
			found, err := tx.Get(bucketHead, fmt.Sprintf("incident-%d", i), &inc)
			if err != nil {
				return err
			}
			if !found || inc.Archive != contract.ArchiveCommitted || inc.Envelope != 2 {
				t.Fatal("frame skipped or repeated incident change", i, inc)
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}
