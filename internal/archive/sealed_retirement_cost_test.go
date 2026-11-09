package archive_test

import (
	"github.com/drost-ai/sentry/internal/archive"
	"github.com/drost-ai/sentry/internal/contract"
	"github.com/drost-ai/sentry/internal/store"
	"os"
	"testing"
	"time"
)

func TestNativeRetirementWriterCostDoesNotReadOrdinaryMembers(t *testing.T) {
	if os.Getenv("SENTRY_E10_RETIRE_COST") != "1" {
		t.Skip("explicit native retirement cost gate")
	}
	var reference store.Cost
	for _, n := range []int{256, 2560} {
		var traces []archive.SegmentTrace
		e := mixedCostEnv(t, &traces)
		nativeReviewEnable(t, e, e.ar.Config().Class)
		// A single kind forms one physical lifecycle group in both sizes.
		b := mixedCostRegister(t, e)[0]
		var ids []string
		for start := 1; start <= n; start += 64 {
			var recs []*contract.SensorRecord
			for seq := start; seq < min(start+64, n+1); seq++ {
				r := mixedCostSensor(b.Target, 0, seq, e.now())
				r.Kind = contract.SensorProcessExec
				r.LogFrag = nil
				r.Socket = nil
				r.Exit = nil
				r.File = nil
				r.Heartbeat = nil
				r.Exec = &contract.ProcessExec{Process: contract.ProcessRef{ExecID: "cost", PID: 1, Binary: "/bin/true"}, Acquisition: contract.AcquireKernelEvent, Argv: []byte("fixed"), ArgvForm: contract.ArgvJoinedLossy}
				recs = append(recs, r)
				ids = append(ids, r.Identity.EvidenceID())
			}
			out, err := e.st.CommitSensorRecords(b, recs, []store.SensorHook{e.ar.ExtendSensor})
			if err != nil {
				t.Fatal(err)
			}
			for _, r := range out {
				if r.Err != nil {
					t.Fatal(r.Err)
				}
			}
		}
		e.advance(31 * time.Second)
		lease := e.lease("retirement-cost")
		for range 16 {
			if err := e.ar.Step(ctx, lease); err != nil {
				t.Fatal(err)
			}
		}
		var gid string
		if err := e.st.View(func(tx *store.Tx) error {
			g, err := tx.EvidenceGroupFor(ids[0])
			if err != nil {
				return err
			}
			gid = g.ID
			if g.Count != uint64(n) {
				t.Fatal("wrong group shape")
			}
			return nil
		}); err != nil {
			t.Fatal(err)
		}
		e.advance(70 * time.Second)
		cost, err := e.st.UpdateCost(func(tx *store.Tx) error {
			out, err := tx.RetireEvidenceGroup(gid, func(*store.Tx) error { return nil })
			if err != nil {
				return err
			}
			if out.Raw != uint64(n) {
				t.Fatal("raw retirement incomplete", out)
			}
			if tx.WritesIn("records") != 0 || tx.WritesIn("custody") != 0 {
				t.Fatal("retirement touched ordinary member rows")
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
		t.Logf("members=%d reads=%d writes=%d native_reads=%d native_writes=%d held=%s", n, cost.Reads, cost.Writes, cost.NativeGroups.Reads, cost.NativeGroups.Writes, cost.Hold)
		if n == 256 {
			reference = cost
		} else if cost.Reads > reference.Reads+2 || cost.Writes > reference.Writes+2 || cost.NativeGroups.Reads > reference.NativeGroups.Reads+2 {
			t.Fatal("serialized retirement operations grew with ordinary membership", reference, cost)
		}
	}
}
