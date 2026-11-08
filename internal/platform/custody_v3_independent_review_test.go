package platform_test

import (
	"github.com/drost-ai/sentry/internal/platform"
	"github.com/drost-ai/sentry/internal/retention"
	"github.com/drost-ai/sentry/internal/store"
	"github.com/drost-ai/sentry/internal/testenv"
	"testing"
)

func TestReviewV3ActivationDoesNotSurviveDowngradeOrDefaultRestart(t *testing.T) {
	e := testenv.Start(t, testenv.Options{NoGateway: true, Catalog: "postgresql", Archive: "local", CustodyRuntime: platform.GroupedCustodyV3,
		GroupRetention: &store.GroupRetention{BucketSeconds: 10, RawSeconds: 20, DerivedSeconds: 20, JournalSeconds: 600, HistorySeconds: 180, Slots: 16, MaxRecords: 1000, MaxSources: 32, MaxProtectedRecords: 128, MaxProtectedBytes: 16 << 20},
		Metadata:       &retention.MetadataConfig{Journal: store.JournalLimits{RetainSeconds: 600, HardCapBytes: 1 << 30, ControlReserveBytes: 8 << 20}}, ArchiveTune: func(a *platform.ArchiveConfig) { a.ExperimentalIndexedWork = true }})
	check := func(runtime string) {
		t.Helper()
		if e.Store().MultiGroupPrefetchEnabled() != (runtime == platform.GroupedCustodyV3) {
			t.Fatal("multi-group activation leaked across current configuration", runtime)
		}
		wantFrames := runtime == platform.GroupedCustodyV2 || runtime == platform.GroupedCustodyV3
		if e.Platform.Archive.Archiver.NativeFramePublicationInfo()["enabled"] != wantFrames {
			t.Fatal("frame activation drift", runtime)
		}
	}
	check(platform.GroupedCustodyV3)
	for _, runtime := range []string{platform.GroupedCustodyV2, platform.GroupedCustodyV3, platform.GroupedCustodyV1, "", platform.GroupedCustodyV3, platform.GroupedCustodyV2} {
		e.StopPlatform()
		e.PlatformCfg.CustodyRuntime = runtime
		e.StartPlatform()
		check(runtime)
	}
}
