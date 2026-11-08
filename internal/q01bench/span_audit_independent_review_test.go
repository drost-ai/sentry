package q01bench

import (
	"encoding/json"
	"github.com/drost-ai/sentry/internal/contract"
	"github.com/drost-ai/sentry/internal/retention"
	"github.com/drost-ai/sentry/internal/store"
	"github.com/drost-ai/sentry/internal/testenv"
	"testing"
	"time"
)

// Evidence witness for the two-snapshot audit/window gap, not acceptance.
func TestReviewSeparateAuditCanOmitCreditedSpan(t *testing.T) {
	start := time.Now()
	end := start.Add(time.Second)
	r := &retirementSpans{}
	audit := r.audit(start, end, end.Add(time.Second))
	// A delayed notification carries a real completion inside the interval.
	r.logicalCommit(retention.ExpiryCommit{Sequence: 1, StartedAt: start.Add(time.Millisecond), CompletedAt: end.Add(-time.Millisecond), Raw: 120, Derived: 120})
	w, err := r.window(start, end, end.Add(time.Second))
	if err != nil {
		t.Fatal(err)
	}
	if len(audit["logical_record_expiry"].([]logicalSpanAudit)) != 0 || w.LogicalRaw != 120 {
		t.Fatal("witness changed", audit, w)
	}
	t.Log("saved audit has zero logical rows; separately sampled credited window has120 raw/derived")
}

func TestReviewAtomicCaptureLedgerRecomputesSelectedCounts(t *testing.T) {
	start := time.Now()
	end := start.Add(time.Second)
	r := &retirementSpans{}
	r.logicalCommit(retention.ExpiryCommit{Sequence: 1, StartedAt: start, CompletedAt: end.Add(-time.Millisecond), Raw: 120, Derived: 121})
	r.logicalCommit(retention.ExpiryCommit{Sequence: 2, StartedAt: start.Add(-time.Millisecond), CompletedAt: end.Add(-time.Millisecond), Raw: 100, Derived: 100})
	r.logicalCommit(retention.ExpiryCommit{Sequence: 3, StartedAt: start.Add(time.Millisecond), CompletedAt: end, Raw: 100, Derived: 100})
	for _, raw := range []bool{false, true} {
		r.physicalCommit(store.EvidenceGroupPhysical{Group: "eg_inside", Target: testenv.Target, Kind: contract.SensorLogFragment, Raw: raw, Members: 96, Drops: 1, StartedAt: start, CompletedAt: end.Add(-time.Millisecond)})
	}
	ledger, selected, err := r.capture(start, end, end.Add(time.Second))
	if err != nil {
		t.Fatal(err)
	}
	encoded, err := json.Marshal(ledger)
	if err != nil {
		t.Fatal(err)
	}
	var decoded struct {
		Duration int64               `json:"planned_duration_ns"`
		Physical []physicalSpanAudit `json:"native_sensor_member_drops"`
		Logical  []logicalSpanAudit  `json:"logical_record_expiry"`
	}
	if err := json.Unmarshal(encoded, &decoded); err != nil {
		t.Fatal(err)
	}
	recomputed := retirementWindow{}
	for _, e := range decoded.Logical {
		if e.StartOffsetNanos >= 0 && e.EndOffsetNanos < decoded.Duration {
			recomputed.LogicalRaw += e.Raw
			recomputed.LogicalDerived += e.Derived
		} else if e.EndOffsetNanos > 0 && e.StartOffsetNanos < decoded.Duration {
			recomputed.CrossBoundary++
		}
	}
	for _, e := range decoded.Physical {
		if e.StartOffsetNanos >= 0 && e.EndOffsetNanos < decoded.Duration {
			if e.Raw {
				recomputed.NativeRaw += e.Members
			} else {
				recomputed.NativeDerived += e.Members
			}
		} else if e.EndOffsetNanos > 0 && e.StartOffsetNanos < decoded.Duration {
			recomputed.CrossBoundary++
		}
	}
	if selected != recomputed || selected.LogicalRaw != 120 || selected.NativeRaw != 96 || selected.CrossBoundary != 2 {
		t.Fatal("JSON ledger does not reproduce selected snapshot", selected, recomputed)
	}
	r.logicalCommit(retention.ExpiryCommit{Sequence: 4, StartedAt: start, CompletedAt: end.Add(-time.Millisecond), Raw: 17})
	_, later, err := r.capture(start, end, end.Add(time.Second))
	if err != nil || later.LogicalRaw != selected.LogicalRaw+17 {
		t.Fatal("late append not isolated", selected, later, err)
	}
	again, err := json.Marshal(ledger)
	if err != nil || string(again) != string(encoded) {
		t.Fatal("returned audit aliases live recorder")
	}
	r.logicalCommit(retention.ExpiryCommit{Sequence: 4, StartedAt: start, CompletedAt: end.Add(-time.Millisecond), Raw: 17})
	failed, _, err := r.capture(start, end, end.Add(time.Second))
	if err == nil || failed["error"] == nil {
		t.Fatal("new failure not attached to new capture", failed, err)
	}
}
