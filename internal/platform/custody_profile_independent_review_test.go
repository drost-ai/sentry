package platform_test

import (
	"testing"

	"github.com/drost-ai/sentry/internal/platform"
	"github.com/drost-ai/sentry/internal/retention"
	"github.com/drost-ai/sentry/internal/store"
	"github.com/drost-ai/sentry/internal/testenv"
)

func TestReviewCustodyRuntimeSelectionDoesNotPersistAfterRestart(t *testing.T) {
	for _, name := range []string{"SENTRY_TEST_INLINE_COMMIT", "SENTRY_TEST_ARCHIVE_PLACEMENTS", "SENTRY_TEST_INGEST_PRIORITY", "SENTRY_TEST_WRITER_LANES", "SENTRY_TEST_SHARED_PAYLOADS"} {
		t.Setenv(name, "")
	}
	e := testenv.Start(t, testenv.Options{NoGateway: true, Catalog: "postgresql", Archive: "local", CustodyRuntime: platform.GroupedCustodyV1,
		GroupRetention: &store.GroupRetention{BucketSeconds: 10, RawSeconds: 20, DerivedSeconds: 20, JournalSeconds: 600, HistorySeconds: 180, Slots: 16, MaxRecords: 1000, MaxSources: 32, MaxProtectedRecords: 128, MaxProtectedBytes: 16 << 20},
		Metadata:       &retention.MetadataConfig{Journal: store.JournalLimits{RetainSeconds: 600, HardCapBytes: 1 << 30, ControlReserveBytes: 8 << 20}},
		ArchiveTune:    func(a *platform.ArchiveConfig) { a.ExperimentalIndexedWork = true },
	})
	check := func(enabled bool) {
		t.Helper()
		if e.Store().GroupKeyRoutingEnabled() != enabled || e.Store().JournalRangeRoutingEnabled() != enabled || e.Platform.Archive.Archiver.GroupSummariesEnabled() != enabled {
			t.Fatalf("runtime activation did not follow current config: enabled=%v", enabled)
		}
		if stats, ok := e.Store().WriterLaneStats(); !ok || stats.Mode != 1 {
			t.Fatalf("writer composition changed: %v %v", stats, ok)
		}
	}
	check(true)
	e.StopPlatform()
	e.PlatformCfg.CustodyRuntime = ""
	e.StartPlatform()
	check(false)
	e.StopPlatform()
	e.PlatformCfg.CustodyRuntime = platform.GroupedCustodyV1
	e.StartPlatform()
	check(true)
}
