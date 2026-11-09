package platform_test

import (
	"context"
	"github.com/drost-ai/sentry/internal/contract"
	"github.com/drost-ai/sentry/internal/platform"
	"github.com/drost-ai/sentry/internal/retention"
	"github.com/drost-ai/sentry/internal/store"
	"github.com/drost-ai/sentry/internal/testenv"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"
)

func TestProductionCustodyRuntimeArchivesAndRestartsWithoutSetupSwitches(t *testing.T) {
	for _, runtime := range []string{platform.GroupedCustodyV1, platform.GroupedCustodyV2, platform.GroupedCustodyV3, platform.SealedCustodyV1} {
		t.Run(runtime, func(t *testing.T) { productionCustodyJourney(t, runtime) })
	}
}

func productionCustodyJourney(t *testing.T, runtime string) {
	e := testenv.Start(t, testenv.Options{Catalog: "postgresql", Archive: "local", CustodyRuntime: runtime,
		GroupRetention: &store.GroupRetention{BucketSeconds: 10, RawSeconds: 60, DerivedSeconds: 60, JournalSeconds: 600, HistorySeconds: 180, Slots: 256, MaxRecords: 100000, MaxSources: 32, MaxProtectedRecords: 128, MaxProtectedBytes: 16 << 20, ArchiveMaxRecords: 256},
		Metadata:       &retention.MetadataConfig{Journal: store.JournalLimits{RetainSeconds: 600, HardCapBytes: 1 << 30, ControlReserveBytes: 8 << 20}},
		ArchiveTune:    func(a *platform.ArchiveConfig) { a.ExperimentalIndexedWork = true },
	})
	check := func() {
		t.Helper()
		if !e.Store().GroupKeyRoutingEnabled() || !e.Store().JournalRangeRoutingEnabled() || !e.Platform.Archive.Archiver.GroupSummariesEnabled() {
			t.Fatal("production configuration did not activate the complete runtime")
		}
		if stats, ok := e.Store().WriterLaneStats(); !ok || stats.Mode != 1 {
			t.Fatal("profile changed writer count", stats, ok)
		}
		if e.Platform.Archive.Archiver.NativeFramePublicationInfo()["enabled"] != (runtime == platform.GroupedCustodyV2 || runtime == platform.GroupedCustodyV3 || runtime == platform.SealedCustodyV1) {
			t.Fatal("frame selection does not follow runtime config")
		}
		if e.Store().MultiGroupPrefetchEnabled() != (runtime == platform.GroupedCustodyV3) {
			t.Fatal("multi-group selection does not follow runtime config")
		}
	}
	check()
	if err := e.AdminClient().Do(context.Background(), "POST", "/v1/admin/grants", contract.GrantSpec{Principal: e.Principals["reader"].PrincipalID, Targets: []string{testenv.Target}, Capabilities: []string{}, Constraints: contract.GrantConstraints{MaxDurationSeconds: 60, MaxEvidenceAgeSeconds: 60, MaxPredicateConditions: 1, OnInsufficientBaseline: "deny", MinEvidenceDurability: contract.DurabilityLocalDurable}}, nil); err != nil {
		t.Fatal(err)
	}
	body := strings.Repeat("q", 4096)
	resp, err := http.Post(e.GatewayURL()+"/api/exchange", "application/octet-stream", strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	_, err = io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	if err != nil || resp.StatusCode != 200 {
		t.Fatal(err, resp.StatusCode)
	}
	ids := e.WaitTransactions(1, 15*time.Second)
	id := ids[0]
	e.WaitFor("archive commitment through configured runtime", 15*time.Second, func() bool {
		var c contract.CustodyStatus
		err := e.Client("reader").Do(context.Background(), "GET", "/v1/evidence/"+id+"/custody", nil, &c)
		if err != nil {
			t.Fatal("public custody read failed", err)
		}
		return c.Archive.State == contract.ArchiveCommitted
	})
	if string(e.Body(id, contract.PartRequestBody)) != body {
		t.Fatal("request body changed")
	}
	e.StopPlatform()
	e.StartPlatform()
	check()
	if string(e.Body(id, contract.PartRequestBody)) != body {
		t.Fatal("request body changed on restart")
	}
}
