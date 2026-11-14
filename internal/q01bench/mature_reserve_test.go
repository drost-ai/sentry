package q01bench

import (
	"context"
	"encoding/json"
	"github.com/drost-ai/sentry/internal/contract"
	"github.com/drost-ai/sentry/internal/store"
	"github.com/drost-ai/sentry/internal/testenv"
	"reflect"
	"testing"
	"time"
)

// The seed must change the real policy twice. Fixture bookkeeping or the old
// applyRetention early return cannot establish a mature initial backlog.
func TestMatureReservePolicyToggleUsesPublicState(t *testing.T) {
	for key, value := range map[string]string{"SENTRY_TEST_CATALOG": "postgresql", "SENTRY_POSTGRES_REQUIRED": "1", "SENTRY_TEST_ARCHIVE": "local", "SENTRY_Q01_GROUP_RETENTION": "1", "SENTRY_Q01_INDEXED_ARCHIVE_WORK": "1", "SENTRY_Q01_METADATA": "1", "SENTRY_Q01_CUSTODY_RUNTIME": "grouped-v1"} {
		t.Setenv(key, value)
	}
	cfg, err := loadConfig()
	if err != nil {
		t.Fatal(err)
	}
	b := newBench(t, t.TempDir(), cfg)
	debt, err := b.matureDebtSnapshot()
	if err != nil {
		t.Fatal(err)
	}
	if debt.Capacity != cfg.GroupSlots {
		t.Fatal("seed census used a different capacity", debt)
	}
	last := 0
	for _, enabled := range []bool{true, false, true} {
		if err := b.transitionRetention(enabled); err != nil {
			t.Fatal(err)
		}
		var policy contract.RetentionPolicy
		if err := b.custodian.Do(context.Background(), "GET", "/v1/retention/policies/"+testenv.Target, nil, &policy); err != nil {
			t.Fatal(err)
		}
		if policy.Enabled != enabled || policy.Revision <= last || policy.RawSeconds != cfg.RetentionSeconds || policy.DerivedSeconds != cfg.RetentionSeconds || policy.Scope.CatalogID != b.env.Store().CatalogID() {
			t.Fatal("public policy did not make the exact transition", policy)
		}
		last = policy.Revision
	}
}

func TestMatureReserveRequiresBothPhasesAndPhysicalProgress(t *testing.T) {
	initial := matureDebt{RawReady: 100, DerivedReady: 100}
	good := retirementWindow{LogicalRaw: 120, LogicalDerived: 120, NativeRaw: 96, NativeDerived: 96}
	if _, err := assessMatureReserve(initial, 100, 80, good); err != nil {
		t.Fatal(err)
	}
	for _, done := range []retirementWindow{{LogicalRaw: 119, LogicalDerived: 120, NativeRaw: 96, NativeDerived: 96}, {LogicalRaw: 120, LogicalDerived: 119, NativeRaw: 96, NativeDerived: 96}, {LogicalRaw: 120, LogicalDerived: 120, NativeRaw: 95, NativeDerived: 96}, {LogicalRaw: 120, LogicalDerived: 120, NativeRaw: 96, NativeDerived: 95}} {
		if _, err := assessMatureReserve(initial, 100, 80, done); err == nil {
			t.Fatal("incomplete reserve accepted", done)
		}
	}
	initial.DerivedReady = 19
	if _, err := assessMatureReserve(initial, 100, 80, good); err == nil {
		t.Fatal("unproved derived initial stock accepted")
	}
}

func TestHTTPGroupReserveNeedsTwentyPercentOnBothSides(t *testing.T) {
	if _, err := assessHTTPGroupReserve(100, retirementWindow{NativeHTTPRaw: 120, NativeHTTPDerived: 120}); err != nil {
		t.Fatal(err)
	}
	for _, done := range []retirementWindow{{NativeHTTPRaw: 119, NativeHTTPDerived: 120}, {NativeHTTPRaw: 120, NativeHTTPDerived: 119}, {NativeRaw: 500, NativeDerived: 500, LogicalRaw: 500, LogicalDerived: 500}} {
		if _, err := assessHTTPGroupReserve(100, done); err == nil {
			t.Fatalf("accepted %+v", done)
		}
	}
	if _, err := assessHTTPGroupReserve(0, retirementWindow{}); err == nil {
		t.Fatal("accepted an empty population")
	}
}

func TestHTTPGroupDropsAreCountedApartFromSensorDrops(t *testing.T) {
	start := time.Now()
	end := start.Add(time.Minute)
	r := &retirementSpans{}
	for _, raw := range []bool{true, false} {
		r.physicalCommit(store.EvidenceGroupPhysical{Group: "eg_sensor", Target: testenv.Target, Kind: contract.SensorLogFragment, Raw: raw, Members: 96, Drops: 1, StartedAt: start.Add(time.Second), CompletedAt: start.Add(2 * time.Second)})
		r.physicalCommit(store.EvidenceGroupPhysical{Group: "eg_http", Target: testenv.Target, Kind: store.GroupKindHTTP, Raw: raw, Members: 40, Drops: 1, StartedAt: start.Add(time.Second), CompletedAt: start.Add(2 * time.Second)})
	}
	r.physicalCommit(store.EvidenceGroupPhysical{Group: "eg_http_late", Target: testenv.Target, Kind: store.GroupKindHTTP, Raw: true, Members: 7, Drops: 1, StartedAt: end.Add(-time.Second), CompletedAt: end})
	ledger, done, err := r.capture(start, end, end.Add(time.Second))
	if err != nil {
		t.Fatal(err)
	}
	if done.NativeRaw != 96 || done.NativeDerived != 96 || done.NativeHTTPRaw != 40 || done.NativeHTTPDerived != 40 || done.CrossBoundary != 1 {
		t.Fatalf("%+v", done)
	}
	if len(ledger["native_sensor_member_drops"].([]physicalSpanAudit)) != 2 || len(ledger["native_http_member_drops"].([]physicalSpanAudit)) != 3 {
		t.Fatal("the ledger does not keep the two populations apart")
	}
	r.physicalCommit(store.EvidenceGroupPhysical{Group: "eg_other", Target: testenv.Target, Kind: "unknown", Raw: true, Members: 1, Drops: 1, StartedAt: start, CompletedAt: end})
	if r.err() == nil {
		t.Fatal("accepted a drop of an unknown kind")
	}
}

// An ordinary run's summary of completed retirement work must have exactly
// the fields the independent assessor recomputes (tests/e05): it compares
// the two documents for equality.
func TestOrdinaryRetirementWindowHasOnlyTheAssessedFields(t *testing.T) {
	raw, err := json.Marshal(retirementWindow{LogicalRaw: 1, LogicalDerived: 2, NativeRaw: 3, NativeDerived: 4, CrossBoundary: 5})
	if err != nil {
		t.Fatal(err)
	}
	var got map[string]uint64
	if err := json.Unmarshal(raw, &got); err != nil {
		t.Fatal(err)
	}
	want := map[string]uint64{"logical_raw_completed": 1, "logical_derived_completed": 2, "native_sensor_raw_members_dropped": 3, "native_sensor_derived_members_dropped": 4, "excluded_cross_boundary_operations": 5}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("summary fields %v, the assessor recomputes %v", got, want)
	}
}
