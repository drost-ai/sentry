package platform_test

import (
	"os"
	"testing"

	"github.com/drost-ai/sentry/internal/contract"
	"github.com/drost-ai/sentry/internal/platform"
	"github.com/drost-ai/sentry/internal/refprofile"
	"github.com/drost-ai/sentry/internal/store"
	"github.com/drost-ai/sentry/internal/testenv"
)

func TestProtectionHealthSeparatesAdmissionFromCurrentGrowth(t *testing.T) {
	reference := refprofile.Reference()
	cfg := reference.GroupRetention
	options := testenv.Options{NoGateway: true, GroupRetention: &cfg,
		IncidentProtectionSeconds: reference.IncidentProtectionSeconds}
	if os.Getenv("SENTRY_TEST_CATALOG") == "postgresql" {
		options.Catalog = "postgresql"
		options.CustodyRuntime = reference.CustodyRuntime
		options.Metadata = &reference.Metadata
		options.Archive = "local"
		options.ArchiveTune = func(a *platform.ArchiveConfig) {
			a.ExperimentalIndexedWork = true
			a.SegmentMaxAgeSeconds = reference.Archive.SegmentMaxAgeSeconds
		}
	} else {
		cfg.CustodyMode, cfg.ArchiveClass = "", ""
	}
	env := testenv.Start(t, options)
	const growth = 4096
	// Model a stored accounting sample after a long archive fault. The
	// archive lifecycle tests independently drive and release that growth.
	err := env.Store().Update(func(tx *store.Tx) error {
		return tx.Put("evidence_group_protected_usage", "current", map[string]any{
			"records": 2048, "reserved_bytes": cfg.MaxProtectedBytes + growth, "grown_bytes": growth,
		})
	})
	if err != nil {
		t.Fatal(err)
	}
	var health contract.Health
	if err := env.AdminClient().Do(t.Context(), "GET", "/v1/health", nil, &health); err != nil {
		t.Fatal(err)
	}
	for _, component := range health.Components {
		if component.Component == "detector" {
			want := contract.ProtectionBudget{Records: 2048, MaxRecords: 2048, ReservedBytes: cfg.MaxProtectedBytes + growth, MaxBytes: cfg.MaxProtectedBytes, GrownBytes: growth}
			if p := component.ProtectionBudget; p == nil || *p != want || component.Status != "degraded" {
				t.Fatalf("detector did not expose the admission and growth values: %+v", component)
			}
			return
		}
	}
	t.Fatal("missing detector health")
}
