package archive_test

import (
	"errors"
	"fmt"
	"github.com/drost-ai/sentry/internal/work"
	"io"
	"log/slog"
	"testing"
	"time"

	"github.com/drost-ai/sentry/internal/archive"
	"github.com/drost-ai/sentry/internal/contract"
	"github.com/drost-ai/sentry/internal/detect"
	"github.com/drost-ai/sentry/internal/store"
)

func TestDetectorFollowsNativeCitationPreparationAndGroupCollection(t *testing.T) {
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
	process := func(stage string) {
		t.Helper()
		for range 16 {
			n, err := detector.ProcessAvailable()
			if errors.Is(err, work.ErrLeaseLost) {
				continue
			} // simulated clock jump expires the prior lease; no consequence committed.
			if err != nil {
				t.Fatalf("detector %s: %T %v", stage, err, err)
			}
			if n == 0 {
				return
			}
		}
		t.Fatal("detector did not drain its bounded test journal")
	}
	process("initial admission")
	e.advance(31 * time.Second)
	lease := e.lease("detector-native-collection")
	for range 3 {
		if err := e.ar.Step(ctx, lease); err != nil {
			t.Fatal(err)
		}
	}
	process("archive completion")
	var group string
	if err := e.st.View(func(tx *store.Tx) error {
		g, err := tx.EvidenceGroupFor(ids[0])
		if err != nil {
			return err
		}
		group = g.ID
		if g.Exceptions != 3 {
			t.Fatal("detector did not create real citation owners", g.Exceptions)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	e.advance(70 * time.Second)
	retired := false
	for attempt := 0; attempt < 7; attempt++ {
		if err := e.st.Update(func(tx *store.Tx) error {
			out, err := tx.RetireEvidenceGroup(group, func(*store.Tx) error { return nil })
			retired = err == nil && out.Raw == 3
			return err
		}); err != nil {
			t.Fatal(err)
		}
		process(fmt.Sprint("metadata preparation ", attempt))
		if retired {
			break
		}
	}
	if !retired {
		t.Fatal("citation preparation did not finish")
	}
	if _, err := e.st.Settle(b, contract.ProducerSettlement{Format: contract.FormatProducerSettlement, Epoch: records[0].Identity.Epoch, SettledThrough: 3, RestoreIncarnation: e.st.Incarnation(), IdempotencyKey: "detector-retired-floor"}); err != nil {
		t.Fatal(err)
	}
	if err := e.st.Update(func(tx *store.Tx) error {
		_, err := tx.RetireEvidenceGroup(group, func(*store.Tx) error { return nil })
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if err := e.st.CollectEvidenceGroup(ctx, group, true, func(*store.Tx) error { return nil }); err != nil {
		t.Fatal(err)
	}
	if err := e.st.CollectEvidenceGroup(ctx, group, false, func(*store.Tx) error { return nil }); err != nil {
		t.Fatal(err)
	}
	process("raw/derived physical collection")
}
