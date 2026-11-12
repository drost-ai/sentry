package platform_test

import (
	"strings"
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

func TestS3PreflightReportsConfigurationAndRefusesUnreadableSettings(t *testing.T) {
	e := testenv.Start(t, testenv.Options{NoGateway: true, Catalog: "bbolt", Archive: "s3"})
	before := e.Store().Catalog()
	report := platform.PreflightArchive(e.PlatformCfg)
	if err := report.Err(); err != nil {
		t.Fatal(err)
	}
	if report.ArchiveBucket == nil || !report.ArchiveBucket.EncryptionKnown || len(report.ArchiveBucket.Encryption) != 1 || report.ArchiveBucket.Encryption[0].Algorithm != "AES256" {
		t.Fatal("operator preflight omitted provider encryption settings", report)
	}
	if err := e.ObjectStore.Fault("GetBucketEncryption", "fail", 1, 403, "AccessDenied"); err != nil {
		t.Fatal(err)
	}
	rejected := platform.PreflightArchive(e.PlatformCfg)
	if rejected.Err() == nil || !strings.Contains(rejected.Err().Error(), "GetBucketEncryption") || rejected.ArchiveBucket != nil {
		t.Fatal("unreadable dependency configuration was accepted", rejected)
	}
	if e.Store().Catalog() != before {
		t.Fatal("dependency preflight replaced catalog identity")
	}
	if err := e.Store().Update(func(tx *store.Tx) error {
		return tx.Put("online_preflight_test", "after_dependency_denial", "same owner still writes")
	}); err != nil {
		t.Fatal("failed dependency preflight fenced the serving owner", err)
	}
}
