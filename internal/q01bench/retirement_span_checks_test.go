package q01bench

import (
	"github.com/drost-ai/sentry/internal/contract"
	"github.com/drost-ai/sentry/internal/retention"
	"github.com/drost-ai/sentry/internal/store"
	"github.com/drost-ai/sentry/internal/testenv"
	"testing"
	"time"
)

func TestRetirementSpansNeverCreditBoundaryOrLaterCollection(t *testing.T) {
	start := time.Now()
	end := start.Add(time.Second)
	r := &retirementSpans{}
	logical := func(seq uint64, a, b time.Time) {
		r.logicalCommit(retention.ExpiryCommit{Sequence: seq, StartedAt: a, CompletedAt: b, Raw: 120, Derived: 120})
	}
	physical := func(id string, raw bool, a, b time.Time) {
		r.physicalCommit(store.EvidenceGroupPhysical{Group: id, Target: testenv.Target, Kind: contract.SensorLogFragment, Raw: raw, Members: 96, Drops: 1, StartedAt: a, CompletedAt: b})
	}
	logical(1, start.Add(time.Millisecond), end.Add(-time.Millisecond))
	physical("eg_inside", true, start.Add(time.Millisecond), end.Add(-time.Millisecond))
	physical("eg_inside", false, start.Add(time.Millisecond), end.Add(-time.Millisecond))
	logical(2, start.Add(-time.Millisecond), end.Add(-time.Millisecond))
	logical(3, start.Add(time.Millisecond), end)
	physical("eg_before", true, start.Add(-time.Millisecond), end.Add(-time.Millisecond))
	physical("eg_after", true, start.Add(time.Millisecond), end.Add(time.Second))
	got, err := r.window(start, end, end.Add(2*time.Second))
	if err != nil {
		t.Fatal(err)
	}
	if got.LogicalRaw != 120 || got.LogicalDerived != 120 || got.NativeRaw != 96 || got.NativeDerived != 96 || got.CrossBoundary != 4 {
		t.Fatal("cross-boundary work credited", got)
	}
	// A later census would have said all groups collected, but it is not an
	// input to this count or to the native reserve population.
	if _, err := r.window(start, end, end.Add(-time.Millisecond)); err == nil {
		t.Fatal("early-terminated measurement accepted")
	}
}
func TestRetirementSpansRejectDuplicateAndNoopObservations(t *testing.T) {
	now := time.Now()
	event := store.EvidenceGroupPhysical{Group: "eg_one", Target: testenv.Target, Kind: contract.SensorLogFragment, Raw: true, Members: 1, Drops: 1, StartedAt: now, CompletedAt: now.Add(time.Millisecond)}
	r := &retirementSpans{}
	r.physicalCommit(event)
	r.physicalCommit(event)
	if r.err() == nil {
		t.Fatal("duplicate drop accepted")
	}
	for _, drops := range []uint64{0, 2} {
		r := &retirementSpans{}
		event.Drops = drops
		r.physicalCommit(event)
		if r.err() == nil {
			t.Fatal("non-single actual drop accepted", drops)
		}
	}
	r = &retirementSpans{}
	e := retention.ExpiryCommit{Sequence: 1, StartedAt: now, CompletedAt: now.Add(time.Millisecond), Raw: 1}
	r.logicalCommit(e)
	r.logicalCommit(e)
	if r.err() == nil {
		t.Fatal("logical commit counted twice")
	}
}

func TestRetirementSpanArtifactAndAssessmentShareOneSnapshot(t *testing.T) {
	start := time.Now()
	end := start.Add(time.Second)
	r := &retirementSpans{}
	event := store.EvidenceGroupPhysical{Group: "eg_first", Target: testenv.Target, Kind: contract.SensorLogFragment, Raw: true, Members: 95, Drops: 1, StartedAt: start.Add(time.Millisecond), CompletedAt: end.Add(-time.Millisecond)}
	r.physicalCommit(event)
	ledger, first, err := r.capture(start, end, end.Add(time.Second))
	if err != nil {
		t.Fatal(err)
	}
	event.Group = "eg_delayed"
	event.Members = 1
	r.physicalCommit(event)
	if first.NativeRaw != 95 || len(ledger["native_sensor_member_drops"].([]physicalSpanAudit)) != 1 {
		t.Fatal("late callback changed frozen evidence", first, ledger)
	}
	ledger2, second, err := r.capture(start, end, end.Add(time.Second))
	if err != nil {
		t.Fatal(err)
	}
	if second.NativeRaw != 96 || len(ledger2["native_sensor_member_drops"].([]physicalSpanAudit)) != 2 {
		t.Fatal("new snapshot omitted its credited callback", second, ledger2)
	}
}
