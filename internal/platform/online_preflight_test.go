package platform_test

import (
	"testing"

	"github.com/drost-ai/sentry/internal/platform"
	"github.com/drost-ai/sentry/internal/store"
	"github.com/drost-ai/sentry/internal/testenv"
)

func TestArchivePreflightLeavesServingCatalogOwnerUsable(t *testing.T) {
	e := testenv.Start(t, testenv.Options{NoGateway: true, Catalog: "postgresql", Archive: "local"})
	before := e.Store().Catalog()
	report := platform.PreflightArchive(e.PlatformCfg)
	if err := report.Err(); err != nil {
		t.Fatal("online dependency preflight tried to acquire the live catalog", err)
	}
	if report.Archive == "" || len(report.Keys) == 0 {
		t.Fatal("archive/key prerequisites were silently skipped", report)
	}
	if e.Store().Catalog() != before {
		t.Fatal("archive preflight replaced the serving catalog identity")
	}
	if err := e.Store().Update(func(tx *store.Tx) error {
		return tx.Put("online_preflight_test", "sentinel", "same owner still writes")
	}); err != nil {
		t.Fatal("preflight fenced the serving owner", err)
	}
}
