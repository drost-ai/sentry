package q01bench

import (
	"context"
	"github.com/drost-ai/sentry/internal/contract"
	"github.com/drost-ai/sentry/internal/testenv"
	"testing"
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
