package archive_test

import (
	"errors"
	"fmt"
	"io"
	"log/slog"
	"testing"
	"time"

	"github.com/drost-ai/sentry/internal/archive"
	"github.com/drost-ai/sentry/internal/catalog/writerdiag"
	"github.com/drost-ai/sentry/internal/contract"
	"github.com/drost-ai/sentry/internal/detect"
	"github.com/drost-ai/sentry/internal/store"
	"github.com/drost-ai/sentry/internal/work"
)

// Copying a protected sensor record out of its retiring group once searched
// every live group for each time/dimension index key (aged run
// e10-aged-reserve-0588e65-a: 3,978 single-key searches held the writer 88 s).
// Those rows live in the record's own group; the copy must read them there.
func TestProtectedRecordCopyReadsIndexRowsInItsOwnGroup(t *testing.T) {
	var traces []archive.SegmentTrace
	e := mixedCostEnv(t, &traces)
	nativeReviewEnable(t, e, e.ar.Config().Class)
	b := mixedCostRegister(t, e)[0]
	var records []*contract.SensorRecord
	var ids []string
	for seq := 1; seq <= 3; seq++ {
		r := mixedCostSensor(b.Target, 0, seq, e.now())
		r.Kind = contract.SensorProcessExec
		r.LogFrag = nil
		r.Exec = &contract.ProcessExec{Process: contract.ProcessRef{ExecID: fmt.Sprint("probe-", seq), PID: 1, Binary: "/tmp/q01-probe"}, Parent: &contract.ProcessRef{ExecID: "parent", PID: 2, Binary: "/bin/sh"}, Argv: []byte("/tmp/q01-probe"), ArgvForm: contract.ArgvJoinedLossy, Acquisition: contract.AcquireKernelEvent}
		r.Workload.PodUID = fmt.Sprintf("%08d-4708-415c-bb8f-fd7322eb5a14", seq+100)
		if err := r.Validate(); err != nil {
			t.Fatal(err)
		}
		records = append(records, r)
		ids = append(ids, r.Identity.EvidenceID())
	}
	results, err := e.st.CommitSensorRecords(b, records, []store.SensorHook{e.ar.ExtendSensor})
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range results {
		if r.Err != nil {
			t.Fatal(r.Err)
		}
	}
	detector := detect.New(e.st, slog.New(slog.NewJSONHandler(io.Discard, nil)))
	process := func() {
		t.Helper()
		for range 16 {
			n, err := detector.ProcessAvailable()
			if errors.Is(err, work.ErrLeaseLost) {
				continue
			}
			if err != nil {
				t.Fatal(err)
			}
			if n == 0 {
				return
			}
		}
		t.Fatal("detector did not drain")
	}
	process()
	e.advance(31 * time.Second)
	lease := e.lease("exception-copy-cost")
	for range 3 {
		if err := e.ar.Step(ctx, lease); err != nil {
			t.Fatal(err)
		}
	}
	process()
	var group string
	if err := e.st.View(func(tx *store.Tx) error {
		g, err := tx.EvidenceGroupFor(ids[0])
		if err != nil {
			return err
		}
		group = g.ID
		if g.Exceptions != 3 {
			t.Fatal("fixture must protect three records", g.Exceptions)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	e.advance(70 * time.Second)
	wasEnabled := writerdiag.Enabled()
	writerdiag.Enable(true)
	defer writerdiag.Enable(wasEnabled)
	stop, err := writerdiag.StartBucketAudit([]string{"sensor_index", "sensor_by_time"}, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	retired := false
	for attempt := 0; attempt < 7 && !retired; attempt++ {
		if err := e.st.Update(func(tx *store.Tx) error {
			out, err := tx.RetireEvidenceGroup(group, func(*store.Tx) error { return nil })
			retired = err == nil && out.Raw == 3
			return err
		}); err != nil {
			t.Fatal(err)
		}
		process()
	}
	stop()
	audit := writerdiag.TakeBucketAudit()
	if !retired {
		t.Fatal("retirement did not copy the protected records")
	}
	scoped := uint64(0)
	for _, r := range audit.Reads {
		if r.Operation == "native_global" {
			t.Errorf("%s: %d all-group searches for %d keys", r.Bucket, r.Calls, r.Keys)
		}
		if r.Operation == "native_overlay" {
			scoped += r.Calls
		}
	}
	if e.st.Catalog().Kind == "postgresql" && scoped == 0 {
		t.Fatal("the audit observed no scoped index-row reads; the measurement is vacuous")
	}
	// The copied rows must be complete: every protected record stays readable
	// through its time index after its group retired.
	if err := e.st.View(func(tx *store.Tx) error {
		for _, id := range ids {
			if _, found, err := tx.SensorObservation(id); err != nil || !found {
				t.Fatal("copied projection", id, found, err)
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}
